package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
	"github.com/mobiusmesh/mobiusmesh/internal/controlapi"
	"github.com/mobiusmesh/mobiusmesh/internal/executor"
	"github.com/mobiusmesh/mobiusmesh/internal/fabric"
	"github.com/mobiusmesh/mobiusmesh/internal/gateway"
	"github.com/mobiusmesh/mobiusmesh/internal/guard"
	"github.com/mobiusmesh/mobiusmesh/internal/models"
	"github.com/mobiusmesh/mobiusmesh/internal/runtime"
	"github.com/mobiusmesh/mobiusmesh/internal/scheduler"
	"github.com/mobiusmesh/mobiusmesh/internal/security"
	"github.com/mobiusmesh/mobiusmesh/internal/telemetry"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "serve", "--headless":
			runDaemon(os.Args[1] == "serve", os.Args[2:])
			return
		case "doctor":
			runDoctor(os.Args[2:])
			return
		case "panic":
			runPanicCmd(true, os.Args[2:])
			return
		case "unpanic":
			runPanicCmd(false, os.Args[2:])
			return
		case "install-runtime":
			runInstallRuntimeCmd(os.Args[2:])
			return
		case "relay":
			runRelayCmd(os.Args[2:])
			return
		}
	}
	runDaemon(false, os.Args[1:])
}

func runDaemon(isServe bool, args []string) {
	fs := flag.NewFlagSet("mobiusd", flag.ExitOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "state directory")
	nodeName := fs.String("node-name", "", "override node name")
	meshAddr := fs.String("mesh-addr", "", "mesh listen address (default 0.0.0.0:0)")
	gwAddr := fs.String("gateway-addr", "", "gateway listen address (default 127.0.0.1:11435)")
	ctrlAddr := fs.String("control-addr", "127.0.0.1:0", "control API listen address")
	guardMode := fs.String("guard-mode", "", "full|balanced|idle_only")
	stealth := fs.Bool("stealth", false, "start in stealth mode (disable LAN mDNS)")
	autoInstall := fs.Bool("auto-install-runtime", false, "auto install/verify llama.cpp runtime on startup")
	backend := fs.String("backend", "auto", "preferred runtime backend: auto|cuda|vulkan|rocm|cpu")
	autoPair := fs.Bool("auto-pair", false, "generate a 6-digit SPAKE2 pairing code on startup")
	acceptWorker := fs.Bool("accept-worker", false, "grant worker role to peers paired during this session")
	_ = fs.Parse(args)

	if err := config.EnsureDataDir(*dataDir); err != nil {
		fmt.Fprintf(os.Stderr, "init data dir: %v\n", err)
		os.Exit(1)
	}
	cfg, err := config.LoadConfig(*dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}
	if *nodeName != "" {
		cfg.NodeName = *nodeName
	}
	if *meshAddr != "" {
		cfg.MeshListenAddr = *meshAddr
	}
	if *gwAddr != "" {
		cfg.GatewayAddr = *gwAddr
	}
	if *guardMode != "" {
		cfg.GuardMode = config.GuardMode(*guardMode)
	}
	if *stealth {
		cfg.SecurityMode = config.SecurityStealth
	}

	audit := security.NewAuditLogger(*dataDir)
	trust, err := security.LoadTrustStore(*dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "trust store: %v\n", err)
		os.Exit(1)
	}
	revoked, err := security.LoadRevocationStore(*dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "revoked store: %v\n", err)
		os.Exit(1)
	}
	id, err := security.LoadOrCreateIdentity(*dataDir, trust, revoked)
	if err != nil {
		fmt.Fprintf(os.Stderr, "identity: %v\n", err)
		os.Exit(1)
	}

	panicCtrl := security.NewPanicController(*dataDir, audit)
	pairing := security.NewPairingManager()
	penalty := security.NewPenaltyTracker(revoked)
	isolator := security.NewProcessIsolator()

	rtMgr := runtime.NewManager(*dataDir)
	scanner := models.NewScanner()
	scanner.Scan(cfg.ModelDirs)

	rpcWorker := executor.NewLlamaRPCWorker(*dataDir, rtMgr, isolator)
	llamaSrv := executor.NewLlamaServer(*dataDir, rtMgr, isolator)
	reg := executor.NewRegistry()
	reg.Register(rpcWorker)
	reg.Register(llamaSrv)
	reg.Register(executor.NewBenchmarkProbeExecutor())

	guardSM := guard.NewStateMachine(cfg.GuardMode, cfg.VRAMCapRatio, cfg.DrainGraceSec)
	probe := telemetry.NewProbe()

	if *autoInstall {
		ensureRuntimeInstalled(rtMgr, probe, id.PeerID(), cfg.NodeName, *backend)
	}

	var mesh *fabric.MeshNode
	var coord *scheduler.Coordinator

	guardSM.OnEvict(func(reason string) {
		audit.Log(security.AuditEvent{Event: "guard_evicted", Err: reason})
		rpcWorker.KillAll()
		if coord != nil {
			coord.Unload()
		}
	})

	buildLocalHB := func() fabric.HeartbeatPayload {
		rt := rtMgr.Status()
		hw := probe.Collect(context.Background(), id.PeerID(), cfg.NodeName, rt.BuildTag)
		g := guardSM.Evaluate(hw)
		return fabric.HeartbeatPayload{
			PeerID:        id.PeerID(),
			NodeName:      cfg.NodeName,
			GuardState:    string(g.State),
			VRAMCapRatio:  g.VRAMCapRatio,
			LlamaBuildTag: rt.BuildTag,
			OS:            hw.OS,
			Backend:       hw.BestBackend(),
			VRAMTotalMB:   hw.TotalVRAMTotalMB(),
			VRAMFreeMB:    hw.TotalVRAMFreeMB(),
			TempC:         hw.MaxTempC(),
			OnACPower:     hw.OnACPower,
			Addrs:         telemetry.AdvertisedAddrs(mesh.ListenAddr(), hw.Interfaces),
		}
	}

	mesh = fabric.NewMeshNode(fabric.MeshDeps{
		Identity:       id,
		Trust:          trust,
		Revoked:        revoked,
		Pairing:        pairing,
		Penalty:        penalty,
		Audit:          audit,
		PanicCtrl:      panicCtrl,
		GuardSM:        guardSM,
		LocalGWAddr:    cfg.GatewayAddr,
		LocalHeartbeat: buildLocalHB,
		OnRPCAlloc: func(req fabric.RPCAllocRequest) fabric.RPCAllocResponse {
			if !guardSM.AcquireBusy() {
				return fabric.RPCAllocResponse{OK: false, Error: "node not ready"}
			}
			port, err := rpcWorker.StartWorker(req.TaskID, req.MaxMemMB)
			if err != nil {
				guardSM.ReleaseBusy()
				return fabric.RPCAllocResponse{OK: false, Error: err.Error()}
			}
			return fabric.RPCAllocResponse{OK: true, Port: port}
		},
		OnRPCRelease: func(req fabric.RPCReleaseRequest) {
			_ = rpcWorker.Cleanup(req.TaskID)
			guardSM.ReleaseBusy()
		},
		OnWANInfer: func(wCtx context.Context, rawBody []byte) (int, []byte, error) {
			if coord == nil {
				return 503, nil, errors.New("coordinator not ready")
			}
			dep := coord.Current()
			if dep == nil || dep.Endpoint == "" {
				return 503, nil, errors.New("no active model loaded")
			}
			req, err := http.NewRequestWithContext(wCtx, http.MethodPost, dep.Endpoint+"/v1/chat/completions", bytes.NewReader(rawBody))
			if err != nil {
				return 400, nil, err
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := (&http.Client{Timeout: 120 * time.Second}).Do(req)
			if err != nil {
				return 502, nil, err
			}
			defer resp.Body.Close()
			out, err := io.ReadAll(io.LimitReader(resp.Body, fabric.MaxControlFrameBytes-2048))
			if err != nil {
				return 502, nil, err
			}
			return resp.StatusCode, out, nil
		},
	})

	coord = scheduler.NewCoordinator(mesh, llamaSrv, audit)
	gw := gateway.NewServer(scanner, coord, audit)
	syncSrv := models.NewModelSyncServer(id, scanner, audit)

	panicCtrl.RegisterCloser(func() {
		coord.Unload()
		rpcWorker.KillAll()
		llamaSrv.KillAll()
		isolator.KillAll()
		syncSrv.Close()
		gw.Close()
	})

	token, err := security.GenerateTokenHex(32)
	if err != nil {
		fmt.Fprintf(os.Stderr, "token: %v\n", err)
		os.Exit(1)
	}
	panicCtrl.RegisterSecret([]byte(token))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	actualGW := cfg.GatewayAddr
	if *acceptWorker {
		mesh.SetAcceptWorkerPairing(true)
	}
	if !panicCtrl.IsActive() {
		if err := mesh.Start(cfg.MeshListenAddr, cfg.SecurityMode); err != nil {
			fmt.Fprintf(os.Stderr, "mesh start: %v\n", err)
			os.Exit(1)
		}
		for _, rAddr := range cfg.CustomRelays {
			mesh.ConnectRelay(ctx, rAddr)
		}
		if _, sErr := syncSrv.Start("0.0.0.0:0"); sErr != nil {
			fmt.Fprintf(os.Stderr, "model sync start warning: %v\n", sErr)
		}
		if boundGW, err := gw.Start(cfg); err == nil {
			actualGW = boundGW
		} else {
			fmt.Fprintf(os.Stderr, "gateway start warning: %v\n", err)
		}
	}

	app := &controlapi.App{
		DataDir:  *dataDir,
		Config:   cfg,
		Identity: id,
		Trust:    trust,
		Revoked:  revoked,
		Pairing:  pairing,
		Audit:    audit,
		Panic:    panicCtrl,
		Probe:    probe,
		Guard:    guardSM,
		Mesh:     mesh,
		Runtime:  rtMgr,
		Scanner:  scanner,
		Registry: reg,
		Coord:      coord,
		GatewaySrv: gw,
		ModelSync:  syncSrv,
		Gateway:    actualGW,
		Token:      token,
	}

	ctrlURL, err := app.StartControlServer(*ctrlAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "control server: %v\n", err)
		os.Exit(1)
	}

	// Background heartbeat & guard evaluation loop

	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if panicCtrl.IsActive() {
					continue
				}
				hb := buildLocalHB()
				g := guardSM.Snapshot()
				for _, tp := range trust.List() {
					if tp.Role == config.RoleWorker || len(tp.Addresses) > 0 {
						if best, ok := mesh.Selector().Best(tp.PeerID, tp.Addresses); ok {
							_ = mesh.SendHeartbeat(ctx, tp.PeerID, best.Addr, hb)
						}
					}
				}
				app.BroadcastEvent("tick", map[string]any{"guard": g, "peers": mesh.PeerStates()})
			}
		}
	}()

	// Print single-line JSON handshake for Electron sidecar (or headless operator).
	hwNow := probe.Collect(context.Background(), id.PeerID(), cfg.NodeName, rtMgr.Status().BuildTag)
	meshAddrs := telemetry.AdvertisedAddrs(mesh.ListenAddr(), hwNow.Interfaces)
	primaryMesh := mesh.ListenAddr()
	if len(meshAddrs) > 0 {
		primaryMesh = meshAddrs[0]
	}
	bootstrapMap := map[string]any{
		"control_url": ctrlURL,
		"token":       token,
		"gateway_url": "http://" + actualGW,
		"mesh_addr":   primaryMesh,
		"mesh_addrs":  meshAddrs,
		"peer_id":     id.PeerID(),
		"panicked":    panicCtrl.IsActive(),
	}
	if *autoPair && !panicCtrl.IsActive() {
		if code, exp, pErr := pairing.GenerateCode(); pErr == nil {
			bootstrapMap["pair_code"] = code
			bootstrapMap["pair_expires_at"] = exp.Format(time.RFC3339)
			fmt.Fprintf(os.Stderr, "\n=== 莫比乌斯 MobiusMesh 无头节点已就绪 ===\n")
			fmt.Fprintf(os.Stderr, "节点名称: %s | PeerID: %s\n", cfg.NodeName, id.PeerID())
			fmt.Fprintf(os.Stderr, "可直连地址: %v\n", meshAddrs)
			fmt.Fprintf(os.Stderr, "6位配对码: %s (10分钟内有效, accept-worker=%v)\n", code, *acceptWorker)
			fmt.Fprintf(os.Stderr, "==========================================\n\n")
		}
	}
	bootstrap, _ := json.Marshal(bootstrapMap)
	fmt.Println(string(bootstrap))
	_ = isServe

	<-ctx.Done()
	coord.Unload()
	rpcWorker.KillAll()
	llamaSrv.KillAll()
	isolator.KillAll()
	syncSrv.Close()
	gw.Close()
	mesh.Close()
}

func runRelayCmd(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	listen := fs.String("listen", ":4001", "relay listen address")
	_ = fs.Parse(args)

	rs, err := fabric.NewRelayServer()
	if err != nil {
		fmt.Fprintf(os.Stderr, "relay init: %v\n", err)
		os.Exit(1)
	}
	addr, err := rs.Start(*listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "relay start: %v\n", err)
		os.Exit(1)
	}
	out, _ := json.Marshal(map[string]any{"relay_addr": addr})
	fmt.Println(string(out))
	fmt.Fprintf(os.Stderr, "[MobiusMesh Relay] Zero-plaintext TLS 1.3 circuit relay listening on %s\n", addr)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	rs.Close()
}

func runInstallRuntimeCmd(args []string) {
	fs := flag.NewFlagSet("install-runtime", flag.ExitOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "state directory")
	backend := fs.String("backend", "auto", "auto|cuda|vulkan|rocm|cpu")
	_ = fs.Parse(args)
	_ = config.EnsureDataDir(*dataDir)
	rtMgr := runtime.NewManager(*dataDir)
	probe := telemetry.NewProbe()
	st := ensureRuntimeInstalled(rtMgr, probe, "local", "install-runtime", *backend)
	out, _ := json.MarshalIndent(st, "", "  ")
	fmt.Println(string(out))
}

func ensureRuntimeInstalled(rtMgr *runtime.Manager, probe *telemetry.Probe, peerID, nodeName, preferred string) runtime.Status {
	cur := rtMgr.Status()
	if cur.Installed && cur.Verified && cur.RPCSupported {
		return cur
	}
	if preferred == "" || preferred == "auto" {
		hw := probe.Collect(context.Background(), peerID, nodeName, "")
		preferred = hw.BestBackend()
	}
	candidates := []string{preferred}
	if preferred != "cpu" {
		candidates = append(candidates, "cpu")
	}
	for _, b := range candidates {
		fmt.Fprintf(os.Stderr, "[MobiusMesh] 正在准备 llama.cpp %s (%s) 运行时...\n", runtime.PinnedBuildTag, b)
		st, err := rtMgr.Install(context.Background(), b, nil)
		if err == nil && st.Installed && st.Verified && st.RPCSupported {
			fmt.Fprintf(os.Stderr, "[MobiusMesh] 运行时校验通过 (%s)\n", st.Backend)
			return st
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "[MobiusMesh] %s 运行时安装失败: %v\n", b, err)
		}
	}
	return rtMgr.Status()
}

func runDoctor(args []string) {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "state directory")
	_ = fs.Parse(args)
	probe := telemetry.NewProbe()
	rt := runtime.NewManager(*dataDir).Status()
	hw := probe.Collect(context.Background(), "local", "doctor", rt.BuildTag)
	out, _ := json.MarshalIndent(map[string]any{"hardware": hw, "runtime": rt}, "", "  ")
	fmt.Println(string(out))
}

func runPanicCmd(activate bool, args []string) {
	fs := flag.NewFlagSet("panic", flag.ExitOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "state directory")
	_ = fs.Parse(args)
	pc := security.NewPanicController(*dataDir, security.NewAuditLogger(*dataDir))
	if activate {
		_ = pc.Trigger("cli_panic")
		fmt.Println("PANIC LOCK ACTIVATED")
	} else {
		_ = pc.Unpanic()
		fmt.Println("PANIC LOCK CLEARED")
	}
}
