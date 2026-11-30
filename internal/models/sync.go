package models

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/security"
)

// ModelSyncServer serves local GGUF models over SPKI-pinned mTLS 1.3 with HTTP Range resume.
type ModelSyncServer struct {
	mu       sync.Mutex
	ln       net.Listener
	srv      *http.Server
	addr     string
	identity *security.Identity
	scanner  *Scanner
	audit    *security.AuditLogger
}

func NewModelSyncServer(identity *security.Identity, scanner *Scanner, audit *security.AuditLogger) *ModelSyncServer {
	return &ModelSyncServer{
		identity: identity,
		scanner:  scanner,
		audit:    audit,
	}
}

func (ms *ModelSyncServer) Start(listenAddr string) (string, error) {
	baseLn, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", err
	}
	tlsCfg := ms.identity.ServerTLSConfig(true, "http/1.1")
	tlsLn := tls.NewListener(baseLn, tlsCfg)

	mux := http.NewServeMux()
	mux.HandleFunc("/sync/models", ms.handleServeModel)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
		TLSNextProto:      make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
	}

	ms.mu.Lock()
	ms.ln = tlsLn
	ms.srv = srv
	ms.addr = baseLn.Addr().String()
	ms.mu.Unlock()

	go func() {
		_ = srv.Serve(tlsLn)
	}()
	return ms.addr, nil
}

func (ms *ModelSyncServer) Addr() string {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	return ms.addr
}

func (ms *ModelSyncServer) Close() {
	ms.mu.Lock()
	srv := ms.srv
	ln := ms.ln
	ms.srv = nil
	ms.ln = nil
	ms.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
}

func (ms *ModelSyncServer) handleServeModel(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
		http.Error(w, "mTLS required", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	modelID := strings.TrimSpace(r.URL.Query().Get("id"))
	if modelID == "" {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}
	entry, ok := ms.scanner.Get(modelID)
	if !ok && strings.HasSuffix(strings.ToLower(modelID), ".gguf") {
		entry, ok = ms.scanner.Get(strings.TrimSuffix(modelID, filepath.Ext(modelID)))
	}
	if !ok || entry.Path == "" {
		http.Error(w, "model not found", http.StatusNotFound)
		return
	}
	safePath, err := security.SafeJoin(filepath.Dir(entry.Path), filepath.Base(entry.Path))
	if err != nil {
		http.Error(w, "invalid model path", http.StatusForbidden)
		return
	}
	sha := entry.SHA256
	if sha == "" {
		sha, err = ComputeFileSHA256(safePath)
		if err != nil {
			http.Error(w, "failed to hash model", http.StatusInternalServerError)
			return
		}
	}
	f, err := os.Open(safePath)
	if err != nil {
		http.Error(w, "open failed", http.StatusNotFound)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		http.Error(w, "invalid model file", http.StatusNotFound)
		return
	}

	w.Header().Set("X-Mobius-SHA256", sha)
	w.Header().Set("X-Mobius-Filename", filepath.Base(safePath))
	w.Header().Set("ETag", `"`+sha+`"`)
	if ms.audit != nil {
		ms.audit.Log(security.AuditEvent{
			Event:     "model_sync_serve",
			ModelHash: sha,
			Transport: "mtls-http-range",
			Dir:       "out",
			Bytes:     st.Size(),
		})
	}
	http.ServeContent(w, r, filepath.Base(safePath), st.ModTime(), f)
}

type SyncResult struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
	Resumed   bool   `json:"resumed"`
}

var syncFileLocks sync.Mutex
var activeSyncPaths = make(map[string]struct{})

func acquireSyncPath(p string) (func(), error) {
	syncFileLocks.Lock()
	defer syncFileLocks.Unlock()
	if _, busy := activeSyncPaths[p]; busy {
		return nil, errors.New("concurrent sync already in progress for this model")
	}
	activeSyncPaths[p] = struct{}{}
	return func() {
		syncFileLocks.Lock()
		delete(activeSyncPaths, p)
		syncFileLocks.Unlock()
	}, nil
}

// PullModelFromPeer downloads or resumes a GGUF model from a trusted peer over mTLS 1.3 HTTP Range.
func PullModelFromPeer(
	ctx context.Context,
	identity *security.Identity,
	expectedPeerID string,
	syncAddr string,
	modelID string,
	destDir string,
	onProgress func(downloaded, total int64),
) (SyncResult, error) {
	if identity == nil || expectedPeerID == "" || syncAddr == "" || modelID == "" {
		return SyncResult{}, errors.New("missing sync parameters")
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(syncAddr))
	if err != nil || host == "" || port == "" {
		return SyncResult{}, errors.New("invalid sync_addr (expected host:port)")
	}
	syncAddr = net.JoinHostPort(host, port)
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return SyncResult{}, err
	}

	safeName := filepath.Base(strings.TrimSpace(modelID))
	if safeName == "." || safeName == "/" || safeName == "" {
		return SyncResult{}, errors.New("invalid model id")
	}
	if !strings.HasSuffix(strings.ToLower(safeName), ".gguf") {
		safeName += ".gguf"
	}
	destPath, err := security.SafeJoin(destDir, safeName)
	if err != nil {
		return SyncResult{}, err
	}
	releaseLock, err := acquireSyncPath(destPath)
	if err != nil {
		return SyncResult{}, err
	}
	defer releaseLock()
	partPath := destPath + ".part"

	var existing int64
	if st, err := os.Stat(partPath); err == nil && !st.IsDir() {
		existing = st.Size()
	}

	endpoint := fmt.Sprintf("https://%s/sync/models?id=%s", syncAddr, url.QueryEscape(modelID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return SyncResult{}, err
	}
	if existing > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", existing))
	}

	client := &http.Client{
		Timeout: 0,
		Transport: &http.Transport{
			TLSClientConfig:       identity.ClientTLSConfig(expectedPeerID, true, "http/1.1"),
			TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper),
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       30 * time.Second,
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return SyncResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && existing > 0 {
		// Re-fetch from scratch if remote size shrank or range mismatched.
		_ = resp.Body.Close()
		_ = os.Remove(partPath)
		existing = 0
		req2, rErr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if rErr != nil {
			return SyncResult{}, rErr
		}
		resp, err = client.Do(req2)
		if err != nil {
			return SyncResult{}, err
		}
		defer resp.Body.Close()
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return SyncResult{}, fmt.Errorf("peer sync returned HTTP %d", resp.StatusCode)
	}

	expectedSHA := strings.TrimSpace(resp.Header.Get("X-Mobius-SHA256"))
	if expectedSHA == "" {
		return SyncResult{}, errors.New("peer response missing X-Mobius-SHA256")
	}

	resumed := resp.StatusCode == http.StatusPartialContent && existing > 0
	if resumed {
		cr := resp.Header.Get("Content-Range")
		wantPrefix := fmt.Sprintf("bytes %d-", existing)
		if !strings.HasPrefix(cr, wantPrefix) {
			return SyncResult{}, fmt.Errorf("unexpected Content-Range %q for offset %d", cr, existing)
		}
	}
	var out *os.File
	if resumed {
		out, err = os.OpenFile(partPath, os.O_WRONLY|os.O_APPEND, 0o600)
	} else {
		existing = 0
		out, err = os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	}
	if err != nil {
		return SyncResult{}, err
	}

	total := existing + resp.ContentLength
	if cr := resp.Header.Get("Content-Range"); cr != "" {
		if idx := strings.LastIndex(cr, "/"); idx > 0 {
			if parsed, pErr := strconv.ParseInt(cr[idx+1:], 10, 64); pErr == nil {
				total = parsed
			}
		}
	}

	buf := make([]byte, 64*1024)
	downloaded := existing
	for {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			if _, wErr := out.Write(buf[:n]); wErr != nil {
				_ = out.Close()
				return SyncResult{}, wErr
			}
			downloaded += int64(n)
			if onProgress != nil {
				onProgress(downloaded, total)
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			_ = out.Close()
			return SyncResult{}, rErr
		}
	}
	if err := out.Close(); err != nil {
		return SyncResult{}, err
	}

	actualSHA, err := ComputeFileSHA256(partPath)
	if err != nil {
		return SyncResult{}, err
	}
	if !strings.EqualFold(actualSHA, expectedSHA) {
		_ = os.Remove(partPath)
		return SyncResult{}, fmt.Errorf("sha256 mismatch: got %s want %s", actualSHA, expectedSHA)
	}

	if _, err := ParseGGUFHeader(partPath); err != nil {
		_ = os.Remove(partPath)
		return SyncResult{}, fmt.Errorf("invalid gguf header after sync: %w", err)
	}

	if err := os.Rename(partPath, destPath); err != nil {
		return SyncResult{}, err
	}

	return SyncResult{
		Path:      destPath,
		SHA256:    actualSHA,
		SizeBytes: downloaded,
		Resumed:   resumed,
	}, nil
}
