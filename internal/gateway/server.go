package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
	"github.com/mobiusmesh/mobiusmesh/internal/models"
	"github.com/mobiusmesh/mobiusmesh/internal/scheduler"
	"github.com/mobiusmesh/mobiusmesh/internal/security"
)

type Server struct {
	mu      sync.Mutex
	ln      net.Listener
	srv     *http.Server
	scanner *models.Scanner
	coord   *scheduler.Coordinator
	audit   *security.AuditLogger
}

func NewServer(scanner *models.Scanner, coord *scheduler.Coordinator, audit *security.AuditLogger) *Server {
	return &Server{
		scanner: scanner,
		coord:   coord,
		audit:   audit,
	}
}

func (s *Server) Start(cfg config.Config) (string, error) {
	addr := cfg.GatewayAddr
	if !cfg.AllowLANGateway && !strings.HasPrefix(addr, "127.0.0.1:") {
		addr = "127.0.0.1:11435"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", s.handleOpenAIModels)
	mux.HandleFunc("/v1/chat/completions", s.handleOpenAIProxy)
	mux.HandleFunc("/v1/completions", s.handleOpenAIProxy)
	mux.HandleFunc("/v1/embeddings", s.handleOpenAIProxy)
	mux.HandleFunc("/api/tags", s.handleOllamaTags)
	mux.HandleFunc("/api/ps", s.handleOllamaPS)
	mux.HandleFunc("/api/chat", s.handleOllamaChat)
	mux.HandleFunc("/api/generate", s.handleOllamaChat)

	handler := security.LoopbackGuardMiddleware(security.HTTPGuardOptions{
		ExpectedPort:   port,
		AllowLAN:       cfg.AllowLANGateway,
		GatewayKeyHash: cfg.GatewayAPIKeyHash,
	}, mux)

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.mu.Lock()
	s.ln = ln
	s.srv = srv
	s.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

func (s *Server) Close() {
	s.mu.Lock()
	srv := s.srv
	ln := s.ln
	s.srv = nil
	s.ln = nil
	s.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
}

func (s *Server) handleOpenAIModels(w http.ResponseWriter, r *http.Request) {
	list := s.scanner.List()
	type item struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		OwnedBy string `json:"owned_by"`
	}
	data := make([]item, 0, len(list)+1)
	data = append(data, item{ID: "auto", Object: "model", OwnedBy: "mobiusmesh"})
	for _, m := range list {
		data = append(data, item{ID: m.ID, Object: "model", OwnedBy: m.Source})
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": data})
}

func (s *Server) handleOpenAIProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	dep := s.coord.Current()
	if dep == nil || dep.Endpoint == "" {
		http.Error(w, "no model loaded in cluster", http.StatusServiceUnavailable)
		return
	}
	targetURL := dep.Endpoint + r.URL.Path
	proxyReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, targetURL, r.Body)
	if err != nil {
		http.Error(w, "bad gateway request", http.StatusBadGateway)
		return
	}
	proxyReq.Header.Set("Content-Type", "application/json")

	start := time.Now()
	resp, err := (&http.Client{Timeout: 0}).Do(proxyReq)
	if err != nil {
		http.Error(w, "upstream inference unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	w.Header().Set("X-MobiusMesh-Route", string(dep.Plan.Mode))
	w.Header().Set("X-MobiusMesh-Nodes", strconv.Itoa(len(dep.Plan.Nodes)))
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)

	// Stream response directly without buffering or logging prompt/token payloads.
	streamFlush(w, resp.Body)
	s.audit.Log(security.AuditEvent{
		Event:     "gateway_infer",
		Transport: string(dep.Plan.Mode),
		DurMS:     time.Since(start).Milliseconds(),
		ModelHash: dep.Model.SHA256,
	})
}

func (s *Server) handleOllamaTags(w http.ResponseWriter, r *http.Request) {
	list := s.scanner.List()
	modelsOut := make([]map[string]any, 0, len(list))
	for _, m := range list {
		modelsOut = append(modelsOut, map[string]any{
			"name": m.ID,
			"size": m.SizeBytes,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"models": modelsOut})
}

func (s *Server) handleOllamaPS(w http.ResponseWriter, r *http.Request) {
	dep := s.coord.Current()
	if dep == nil {
		writeJSON(w, http.StatusOK, map[string]any{"models": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"models": []map[string]any{{
			"name":  dep.Model.ID,
			"route": dep.Plan.Mode,
			"nodes": dep.Plan.Nodes,
		}},
	})
}

func (s *Server) handleOllamaChat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	dep := s.coord.Current()
	if dep == nil || dep.Endpoint == "" {
		http.Error(w, "no model loaded in cluster", http.StatusServiceUnavailable)
		return
	}
	// Translate Ollama /api/chat -> OpenAI /v1/chat/completions
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
	if err != nil {
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}
	var req map[string]any
	if json.Unmarshal(raw, &req) != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if _, hasPrompt := req["prompt"]; hasPrompt && req["messages"] == nil {
		req["messages"] = []map[string]any{{"role": "user", "content": req["prompt"]}}
		delete(req, "prompt")
	}
	req["stream"] = false
	bodyBytes, _ := json.Marshal(req)

	proxyReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, dep.Endpoint+"/v1/chat/completions", bytes.NewReader(bodyBytes))
	if err != nil {
		http.Error(w, "proxy error", http.StatusBadGateway)
		return
	}
	proxyReq.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 120 * time.Second}).Do(proxyReq)
	if err != nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.CopyBuffer(w, resp.Body, make([]byte, 32*1024))
}

func streamFlush(w http.ResponseWriter, r io.Reader) {
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 16*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			_, _ = w.Write(buf[:n])
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			break
		}
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
