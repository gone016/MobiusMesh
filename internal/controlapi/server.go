package controlapi

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
	"github.com/mobiusmesh/mobiusmesh/internal/executor"
	"github.com/mobiusmesh/mobiusmesh/internal/fabric"
	"github.com/mobiusmesh/mobiusmesh/internal/gateway"
	"github.com/mobiusmesh/mobiusmesh/internal/guard"
	"github.com/mobiusmesh/mobiusmesh/internal/models"
	"github.com/mobiusmesh/mobiusmesh/internal/runtime"
	"github.com/mobiusmesh/mobiusmesh/internal/scheduler"
	"github.com/mobiusmesh/mobiusmesh/internal/security"
	"github.com/mobiusmesh/mobiusmesh/internal/telemetry"
	"github.com/coder/websocket"
	"golang.org/x/time/rate"
)

type App struct {
	DataDir   string
	Config    config.Config
	ConfigMu  sync.Mutex
	Identity  *security.Identity
	Trust     *security.TrustStore
	Revoked   *security.RevocationStore
	Pairing   *security.PairingManager
	Audit     *security.AuditLogger
	Panic     *security.PanicController
	Probe     *telemetry.Probe
	Guard     *guard.StateMachine
	Mesh      *fabric.MeshNode
	Runtime   *runtime.Manager
	Scanner   *models.Scanner
	Registry  *executor.Registry
	Coord      *scheduler.Coordinator
	GatewaySrv *gateway.Server
	ModelSync  *models.ModelSyncServer
	Gateway    string
	Token      string
	wsMu      sync.Mutex
	wsClients map[*websocket.Conn]struct{}
}

func (a *App) StartControlServer(listenAddr string) (string, error) {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", err
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	a.wsClients = make(map[*websocket.Conn]struct{})

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/status", a.handleStatus)
	mux.HandleFunc("/api/v1/peers", a.handlePeers)
	mux.HandleFunc("/api/v1/peers/role", a.handlePeerRole)
	mux.HandleFunc("/api/v1/peers/revoke", a.handlePeerRevoke)
	mux.HandleFunc("/api/v1/peers/pin", a.handlePeerPin)
	mux.HandleFunc("/api/v1/pair/start", a.handlePairStart)
	mux.HandleFunc("/api/v1/pair/regenerate", a.handlePairRegen)
	mux.HandleFunc("/api/v1/pair/join", a.handlePairJoin)
	mux.HandleFunc("/api/v1/runtime/status", a.handleRuntimeStatus)
	mux.HandleFunc("/api/v1/runtime/install", a.handleRuntimeInstall)
	mux.HandleFunc("/api/v1/models", a.handleModels)
	mux.HandleFunc("/api/v1/models/scan", a.handleModelsScan)
	mux.HandleFunc("/api/v1/models/download", a.handleModelsDownload)
	mux.HandleFunc("/api/v1/models/plan", a.handleModelPlan)
	mux.HandleFunc("/api/v1/models/load", a.handleModelLoad)
	mux.HandleFunc("/api/v1/models/unload", a.handleModelUnload)
	mux.HandleFunc("/api/v1/models/sync", a.handleModelSync)
	mux.HandleFunc("/api/v1/guard", a.handleGuard)
	mux.HandleFunc("/api/v1/guard/simulate", a.handleGuardSimulate)
	mux.HandleFunc("/api/v1/security/mode", a.handleSecurityMode)
	mux.HandleFunc("/api/v1/security/panic", a.handlePanic)
	mux.HandleFunc("/api/v1/security/unpanic", a.handleUnpanic)
	mux.HandleFunc("/api/v1/security/audit", a.handleAudit)
	mux.HandleFunc("/api/v1/config/split-policy", a.handleSplitPolicy)
	mux.HandleFunc("/api/v1/config/relays", a.handleRelays)
	mux.HandleFunc("/api/v1/plugins", a.handlePlugins)
	mux.HandleFunc("/api/v1/plugins/probe", a.handlePluginProbe)
	mux.HandleFunc("/api/v1/events", a.handleWS)

	panicGate := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.Panic.IsActive() {
			switch r.URL.Path {
			case "/api/v1/status", "/api/v1/security/audit", "/api/v1/security/unpanic", "/api/v1/events":
			default:
				http.Error(w, "node in panic quarantine", http.StatusLocked)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})

	guarded := security.LoopbackGuardMiddleware(security.HTTPGuardOptions{
		ExpectedPort:  port,
		BearerToken:   a.Token,
		RequireBearer: true,
		RatePerSecond: rate.Limit(30),
		RateBurst:     60,
	}, panicGate)

	srv := &http.Server{Handler: guarded, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return "http://" + ln.Addr().String(), nil
}

func (a *App) BroadcastEvent(kind string, data any) {
	b, _ := json.Marshal(map[string]any{"type": kind, "data": data, "ts": config.NowUTC()})
	a.wsMu.Lock()
	defer a.wsMu.Unlock()
	for c := range a.wsClients {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = c.Write(ctx, websocket.MessageText, b)
		cancel()
	}
}

func (a *App) handleWS(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	a.wsMu.Lock()
	a.wsClients[c] = struct{}{}
	a.wsMu.Unlock()
	defer func() {
		a.wsMu.Lock()
		delete(a.wsClients, c)
		a.wsMu.Unlock()
		_ = c.Close(websocket.StatusNormalClosure, "")
	}()
	for {
		if _, _, err := c.Read(r.Context()); err != nil {
			return
		}
	}
}

func (a *App) handleStatus(w http.ResponseWriter, r *http.Request) {
	a.ConfigMu.Lock()
	cfg := a.Config
	a.ConfigMu.Unlock()

	rt := a.Runtime.Status()
	hw := a.Probe.Collect(r.Context(), a.Identity.PeerID(), cfg.NodeName, rt.BuildTag)
	g := a.Guard.Evaluate(hw)
	pairActive, pairExp := a.Pairing.ActiveStatus()
	meshAddrs := telemetry.AdvertisedAddrs(a.Mesh.ListenAddr(), hw.Interfaces)
	primaryMesh := a.Mesh.ListenAddr()
	if len(meshAddrs) > 0 {
		primaryMesh = meshAddrs[0]
	}
	var syncAddr string
	if a.ModelSync != nil && a.ModelSync.Addr() != "" {
		syncAddrs := telemetry.AdvertisedAddrs(a.ModelSync.Addr(), hw.Interfaces)
		if len(syncAddrs) > 0 {
			syncAddr = syncAddrs[0]
		} else {
			syncAddr = a.ModelSync.Addr()
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"peer_id":                  a.Identity.PeerID(),
		"spki_sha256":              a.Identity.SPKISHA256(),
		"node_name":                cfg.NodeName,
		"mesh_addr":                primaryMesh,
		"mesh_addrs":               meshAddrs,
		"sync_addr":                syncAddr,
		"custom_relays":            cfg.CustomRelays,
		"gateway_url":              "http://" + a.Gateway,
		"security_mode":            cfg.SecurityMode,
		"allow_cross_vendor_split": cfg.SplitPolicy.AllowCrossVendorSplit,
		"panic":         a.Panic.Status(),
		"hardware":      hw,
		"guard":         g,
		"runtime":       rt,
		"deployment":    a.Coord.Current(),
		"pairing": map[string]any{
			"active":     pairActive,
			"expires_at": pairExp,
		},
		"download_mirror": cfg.DownloadMirror,
	})
}

func (a *App) handlePeers(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"trusted":        a.Mesh.PeerStates(),
		"discovered_lan": a.Mesh.DiscoveredLAN(),
		"revoked":        a.Revoked.List(),
	})
}

func (a *App) handlePeerRole(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PeerID string          `json:"peer_id"`
		Role   config.PeerRole `json:"role"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if err := config.ValidateRole(req.Role); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	tp, ok := a.Trust.Get(req.PeerID)
	if !ok {
		http.Error(w, "peer not found", http.StatusNotFound)
		return
	}
	tp.Role = req.Role
	if err := a.Trust.Upsert(tp); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	a.Audit.Log(security.AuditEvent{Event: "role_updated", Peer: req.PeerID, Role: string(req.Role)})
	writeJSON(w, http.StatusOK, tp)
}

func (a *App) handlePeerRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PeerID string `json:"peer_id"`
		Reason string `json:"reason"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.PeerID == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.Reason == "" {
		req.Reason = "manual_revoke"
	}
	if err := a.Mesh.RevokePeer(req.PeerID, req.Reason); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handlePeerPin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PeerID string `json:"peer_id"`
		Addr   string `json:"addr"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.PeerID == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	a.Mesh.Selector().PinAddress(req.PeerID, req.Addr)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handlePairStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	code, exp, err := a.Pairing.GenerateCode()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	hw := a.Probe.Collect(r.Context(), a.Identity.PeerID(), a.Config.NodeName, "")
	addrs := telemetry.AdvertisedAddrs(a.Mesh.ListenAddr(), hw.Interfaces)
	primary := a.Mesh.ListenAddr()
	if len(addrs) > 0 {
		primary = addrs[0]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":       code,
		"expires_at": exp,
		"mesh_addr":  primary,
		"mesh_addrs": addrs,
	})
}

func (a *App) handlePairRegen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	code, exp, err := a.Pairing.RegenerateCode()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	hw := a.Probe.Collect(r.Context(), a.Identity.PeerID(), a.Config.NodeName, "")
	addrs := telemetry.AdvertisedAddrs(a.Mesh.ListenAddr(), hw.Interfaces)
	primary := a.Mesh.ListenAddr()
	if len(addrs) > 0 {
		primary = addrs[0]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":       code,
		"expires_at": exp,
		"mesh_addr":  primary,
		"mesh_addrs": addrs,
	})
}

func (a *App) handlePairJoin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Addr string          `json:"addr"`
		Code string          `json:"code"`
		Role config.PeerRole `json:"role"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.Addr == "" || req.Code == "" {
		http.Error(w, "addr and code required", http.StatusBadRequest)
		return
	}
	if req.Role == "" {
		req.Role = config.RoleWorker
	}
	a.ConfigMu.Lock()
	name := a.Config.NodeName
	a.ConfigMu.Unlock()

	tp, err := a.Mesh.PairWithPeer(r.Context(), req.Addr, req.Code, name, req.Role)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Kick an immediate heartbeat to populate peer telemetry.
	rt := a.Runtime.Status()
	hw := a.Probe.Collect(r.Context(), a.Identity.PeerID(), name, rt.BuildTag)
	g := a.Guard.Evaluate(hw)
	_ = a.Mesh.SendHeartbeat(r.Context(), tp.PeerID, req.Addr, fabric.HeartbeatPayload{
		PeerID:        a.Identity.PeerID(),
		NodeName:      name,
		GuardState:    string(g.State),
		VRAMCapRatio:  g.VRAMCapRatio,
		LlamaBuildTag: rt.BuildTag,
		OS:            hw.OS,
		Backend:       hw.BestBackend(),
		VRAMTotalMB:   hw.TotalVRAMFreeMB(),
		VRAMFreeMB:    hw.TotalVRAMFreeMB(),
		TempC:         hw.MaxTempC(),
		OnACPower:     hw.OnACPower,
		Addrs:         []string{a.Mesh.ListenAddr()},
	})
	writeJSON(w, http.StatusOK, tp)
}

func (a *App) handleRuntimeStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.Runtime.Status())
}

func (a *App) handleRuntimeInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Backend string `json:"backend"`
		Force   bool   `json:"force"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.Backend == "" {
		hw := a.Probe.Collect(r.Context(), a.Identity.PeerID(), a.Config.NodeName, "")
		req.Backend = hw.BestBackend()
	}
	if !req.Force {
		if cur := a.Runtime.Status(); cur.Installed && cur.Verified && cur.Backend == req.Backend {
			writeJSON(w, http.StatusOK, cur)
			return
		}
	}
	st, err := a.Runtime.Install(r.Context(), req.Backend, func(asset string, done, total int64) {
		a.BroadcastEvent("runtime_progress", map[string]any{"asset": asset, "done": done, "total": total})
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (a *App) handleModels(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"models": a.Scanner.List()})
}

func (a *App) handleModelsScan(w http.ResponseWriter, r *http.Request) {
	a.ConfigMu.Lock()
	dirs := append([]string(nil), a.Config.ModelDirs...)
	a.ConfigMu.Unlock()
	list := a.Scanner.Scan(dirs)
	writeJSON(w, http.StatusOK, map[string]any{"models": list})
}

func (a *App) handleModelsDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		RepoID   string `json:"repo_id"`
		Filename string `json:"filename"`
		Mirror   string `json:"mirror"`
		SHA256   string `json:"sha256"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.RepoID == "" || req.Filename == "" {
		http.Error(w, "repo_id and filename required", http.StatusBadRequest)
		return
	}
	if req.Mirror == "" {
		a.ConfigMu.Lock()
		req.Mirror = a.Config.DownloadMirror
		a.ConfigMu.Unlock()
	}
	modelsDir := a.DataDir + "/models"
	dst, err := models.DownloadGGUF(r.Context(), modelsDir, req.Mirror, req.RepoID, req.Filename, req.SHA256, func(done, total int64) {
		a.BroadcastEvent("model_download_progress", map[string]any{"filename": req.Filename, "done": done, "total": total})
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	a.ConfigMu.Lock()
	dirs := append([]string(nil), a.Config.ModelDirs...)
	a.ConfigMu.Unlock()
	a.Scanner.Scan(dirs)
	writeJSON(w, http.StatusOK, map[string]any{"path": dst})
}

func (a *App) handleModelPlan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ModelID          string `json:"model_id"`
		ForceDistributed bool   `json:"force_distributed"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	m, ok := a.Scanner.Get(req.ModelID)
	if !ok {
		http.Error(w, "model not found", http.StatusNotFound)
		return
	}
	a.ConfigMu.Lock()
	cfg := a.Config
	a.ConfigMu.Unlock()
	rt := a.Runtime.Status()
	hw := a.Probe.Collect(r.Context(), a.Identity.PeerID(), cfg.NodeName, rt.BuildTag)
	g := a.Guard.Evaluate(hw)
	plan, err := scheduler.BuildPlan(m, hw, g, a.Mesh.PeerStates(), cfg.SplitPolicy, req.ForceDistributed)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

func (a *App) handleModelLoad(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.Panic.IsActive() {
		http.Error(w, "node in panic quarantine", http.StatusLocked)
		return
	}
	var req struct {
		ModelID          string `json:"model_id"`
		ForceDistributed bool   `json:"force_distributed"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.ModelID == "" {
		http.Error(w, "model_id required", http.StatusBadRequest)
		return
	}
	m, ok := a.Scanner.Get(req.ModelID)
	if !ok {
		http.Error(w, "model not found", http.StatusNotFound)
		return
	}
	a.ConfigMu.Lock()
	cfg := a.Config
	a.ConfigMu.Unlock()
	rt := a.Runtime.Status()
	hw := a.Probe.Collect(r.Context(), a.Identity.PeerID(), cfg.NodeName, rt.BuildTag)
	g := a.Guard.Evaluate(hw)
	plan, err := scheduler.BuildPlan(m, hw, g, a.Mesh.PeerStates(), cfg.SplitPolicy, req.ForceDistributed)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	dep, err := a.Coord.Deploy(r.Context(), m, plan)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, dep)
}

func (a *App) handleModelUnload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.Coord.Unload()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleGuard(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, a.Guard.Snapshot())
		return
	}
	var req struct {
		Mode         config.GuardMode `json:"mode"`
		VRAMCapRatio float64          `json:"vram_cap_ratio"`
		Paused       *bool            `json:"paused"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if req.Paused != nil {
		a.Guard.SetManualPause(*req.Paused)
		if *req.Paused {
			a.Coord.Unload()
		}
	}
	if req.Mode != "" {
		a.Guard.SetMode(req.Mode, req.VRAMCapRatio)
		a.ConfigMu.Lock()
		a.Config.GuardMode = req.Mode
		if req.VRAMCapRatio >= 0.1 && req.VRAMCapRatio <= 0.95 {
			a.Config.VRAMCapRatio = req.VRAMCapRatio
		}
		_ = config.SaveConfig(a.DataDir, a.Config)
		a.ConfigMu.Unlock()
	}
	hw := a.Probe.Collect(r.Context(), a.Identity.PeerID(), a.Config.NodeName, a.Runtime.Status().BuildTag)
	writeJSON(w, http.StatusOK, a.Guard.Evaluate(hw))
}

func (a *App) handleGuardSimulate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Clear bool               `json:"clear"`
		Sim   *guard.SimOverride `json:"sim"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if req.Clear {
		a.Guard.SetOverride(nil)
	} else {
		a.Guard.SetOverride(req.Sim)
	}
	hw := a.Probe.Collect(r.Context(), a.Identity.PeerID(), a.Config.NodeName, a.Runtime.Status().BuildTag)
	writeJSON(w, http.StatusOK, a.Guard.Evaluate(hw))
}

func (a *App) handleSecurityMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Mode config.SecurityMode `json:"mode"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if req.Mode != config.SecurityZeroTrust && req.Mode != config.SecurityStealth {
		http.Error(w, "invalid security mode", http.StatusBadRequest)
		return
	}
	_ = a.Mesh.SetStealth(req.Mode == config.SecurityStealth)
	a.ConfigMu.Lock()
	a.Config.SecurityMode = req.Mode
	_ = config.SaveConfig(a.DataDir, a.Config)
	a.ConfigMu.Unlock()
	a.Audit.Log(security.AuditEvent{Event: "security_mode_changed", Transport: string(req.Mode)})
	writeJSON(w, http.StatusOK, map[string]any{"security_mode": req.Mode})
}

func (a *App) handlePanic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	_ = a.Panic.Trigger("user_panic_switch")
	writeJSON(w, http.StatusOK, a.Panic.Status())
}

func (a *App) handleUnpanic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := a.Panic.Unpanic(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Re-start mesh listener and gateway after unpanic
	a.ConfigMu.Lock()
	cfg := a.Config
	a.ConfigMu.Unlock()
	_ = a.Mesh.Start(cfg.MeshListenAddr, cfg.SecurityMode)
	if a.GatewaySrv != nil {
		if bound, err := a.GatewaySrv.Start(cfg); err == nil {
			a.Gateway = bound
		}
	}
	if a.ModelSync != nil && a.ModelSync.Addr() == "" {
		_, _ = a.ModelSync.Start("0.0.0.0:0")
	}
	for _, rAddr := range cfg.CustomRelays {
		a.Mesh.ConnectRelay(context.Background(), rAddr)
	}
	writeJSON(w, http.StatusOK, a.Panic.Status())
}

func (a *App) handleAudit(w http.ResponseWriter, r *http.Request) {
	events := a.Audit.Recent(80)
	if events == nil {
		events = []security.AuditEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (a *App) handleSplitPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AllowCrossVendorSplit *bool `json:"allow_cross_vendor_split"`
		AllowWANSplit         *bool `json:"allow_wan_split"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	a.ConfigMu.Lock()
	if req.AllowCrossVendorSplit != nil {
		a.Config.SplitPolicy.AllowCrossVendorSplit = *req.AllowCrossVendorSplit
	}
	if req.AllowWANSplit != nil {
		a.Config.SplitPolicy.AllowWANSplit = *req.AllowWANSplit
	}
	_ = config.SaveConfig(a.DataDir, a.Config)
	policy := a.Config.SplitPolicy
	a.ConfigMu.Unlock()
	writeJSON(w, http.StatusOK, policy)
}

func (a *App) handleRelays(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		CustomRelays []string `json:"custom_relays"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	cleaned := make([]string, 0, len(req.CustomRelays))
	for _, raw := range req.CustomRelays {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		h, p, err := net.SplitHostPort(s)
		if err != nil || h == "" || p == "" {
			http.Error(w, "invalid relay address (expected host:port)", http.StatusBadRequest)
			return
		}
		cleaned = append(cleaned, net.JoinHostPort(h, p))
		if len(cleaned) > 8 {
			http.Error(w, "too many custom relays (max 8)", http.StatusBadRequest)
			return
		}
	}
	a.ConfigMu.Lock()
	a.Config.CustomRelays = cleaned
	_ = config.SaveConfig(a.DataDir, a.Config)
	a.ConfigMu.Unlock()

	a.Mesh.DisconnectAllRelays()
	if !a.Panic.IsActive() {
		for _, rAddr := range cleaned {
			a.Mesh.ConnectRelay(context.Background(), rAddr)
		}
	}
	a.Audit.Log(security.AuditEvent{Event: "relays_updated", Transport: strings.Join(cleaned, ",")})
	writeJSON(w, http.StatusOK, map[string]any{"custom_relays": cleaned})
}

func (a *App) handleModelSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PeerID   string `json:"peer_id"`
		SyncAddr string `json:"sync_addr"`
		ModelID  string `json:"model_id"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	req.SyncAddr = strings.TrimSpace(req.SyncAddr)
	req.ModelID = strings.TrimSpace(req.ModelID)
	if req.ModelID == "" || req.SyncAddr == "" {
		http.Error(w, "missing sync_addr or model_id", http.StatusBadRequest)
		return
	}
	if _, ok := a.Trust.Get(req.PeerID); !ok {
		http.Error(w, "untrusted or unknown peer_id", http.StatusForbidden)
		return
	}
	destDir := filepath.Join(a.DataDir, "models")
	res, err := models.PullModelFromPeer(r.Context(), a.Identity, req.PeerID, req.SyncAddr, req.ModelID, destDir, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	a.ConfigMu.Lock()
	dirs := append([]string{}, a.Config.ModelDirs...)
	a.ConfigMu.Unlock()
	dirs = append(dirs, destDir)
	a.Scanner.Scan(dirs)
	writeJSON(w, http.StatusOK, res)
}

func (a *App) handlePlugins(w http.ResponseWriter, r *http.Request) {
	hw := a.Probe.Collect(r.Context(), a.Identity.PeerID(), a.Config.NodeName, a.Runtime.Status().BuildTag)
	writeJSON(w, http.StatusOK, map[string]any{"plugins": a.Registry.List(hw)})
}

func (a *App) handlePluginProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ex, err := a.Registry.Get("exec-probe")
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	ch := make(chan executor.TaskEvent, 2)
	if err := ex.Run(r.Context(), executor.TaskSpec{ID: "probe-1", Kind: "exec-probe"}, ch); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	ev := <-ch
	writeJSON(w, http.StatusOK, ev)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func init() {
	_ = strings.TrimSpace
}
