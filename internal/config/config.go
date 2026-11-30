package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// SecurityMode controls network discoverability.
type SecurityMode string

const (
	SecurityZeroTrust SecurityMode = "zero-trust"
	SecurityStealth   SecurityMode = "stealth"
)

// GuardMode controls resource protection and anti-disturbance behavior.
type GuardMode string

const (
	GuardFull     GuardMode = "full"
	GuardBalanced GuardMode = "balanced"
	GuardIdleOnly GuardMode = "idle_only"
)

// PeerRole defines what a paired remote peer is allowed to do.
// Note: "admin" is strictly local-only and forbidden for remote peers.
type PeerRole string

const (
	RoleWorker     PeerRole = "worker"
	RoleClientOnly PeerRole = "client-only"
)

type SplitPolicy struct {
	MaxRTTMs              float64 `json:"max_rtt_ms"`
	MinBandwidthMbps      float64 `json:"min_bandwidth_mbps"`
	AllowCrossVendorSplit bool    `json:"allow_cross_vendor_split"`
	AllowWANSplit         bool    `json:"allow_wan_split"`
	AllowLocalLoopback    bool    `json:"allow_local_loopback_split"`
}

type Config struct {
	NodeName         string       `json:"node_name"`
	SecurityMode     SecurityMode `json:"security_mode"`
	GuardMode        GuardMode    `json:"guard_mode"`
	VRAMCapRatio     float64      `json:"vram_cap_ratio"`
	DrainGraceSec    int          `json:"drain_grace_sec"`
	GatewayAddr      string       `json:"gateway_addr"`
	AllowLANGateway  bool         `json:"allow_lan_gateway"`
	GatewayAPIKeyHash string      `json:"gateway_api_key_hash,omitempty"`
	MeshListenAddr   string       `json:"mesh_listen_addr"`
	DownloadMirror   string       `json:"download_mirror"`
	ModelDirs        []string     `json:"model_dirs"`
	PinnedLlamaBuild string       `json:"pinned_llama_build"`
	SplitPolicy      SplitPolicy  `json:"split_policy"`
	CustomRelays     []string     `json:"custom_relays"`
}

type TrustedPeer struct {
	PeerID       string   `json:"peer_id"`
	SPKISHA256   string   `json:"spki_sha256"`
	DisplayName  string   `json:"display_name"`
	Role         PeerRole `json:"role"`
	Addresses    []string `json:"addresses"`
	PreferredNIC string   `json:"preferred_nic,omitempty"`
	AddedAt      string   `json:"added_at"`
	LastSeenAt   string   `json:"last_seen_at,omitempty"`
}

type RevokedPeer struct {
	PeerID     string `json:"peer_id"`
	SPKISHA256 string `json:"spki_sha256"`
	Reason     string `json:"reason"`
	RevokedAt  string `json:"revoked_at"`
}

func DefaultDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".", ".mobiusmesh")
	}
	return filepath.Join(home, ".mobiusmesh")
}

func DefaultConfig() Config {
	host, _ := os.Hostname()
	if host == "" {
		host = "mobius-node"
	}
	home, _ := os.UserHomeDir()
	var modelDirs []string
	if home != "" {
		modelDirs = append(modelDirs,
			filepath.Join(home, ".mobiusmesh", "models"),
			filepath.Join(home, ".lmstudio", "models"),
			filepath.Join(home, ".cache", "lm-studio", "models"),
		)
	}
	return Config{
		NodeName:         host,
		SecurityMode:     SecurityZeroTrust,
		GuardMode:        GuardBalanced,
		VRAMCapRatio:     0.70,
		DrainGraceSec:    10,
		GatewayAddr:      "127.0.0.1:11435",
		AllowLANGateway:  false,
		MeshListenAddr:   "0.0.0.0:0",
		DownloadMirror:   "https://hf-mirror.com",
		ModelDirs:        modelDirs,
		PinnedLlamaBuild: "",
		SplitPolicy: SplitPolicy{
			MaxRTTMs:              5.0,
			MinBandwidthMbps:      500,
			AllowCrossVendorSplit: false,
			AllowWANSplit:         false,
			AllowLocalLoopback:    true,
		},
		CustomRelays: []string{},
	}
}

func EnsureDataDir(dataDir string) error {
	if dataDir == "" {
		return errors.New("empty data dir")
	}
	dirs := []string{
		dataDir,
		filepath.Join(dataDir, "runtime"),
		filepath.Join(dataDir, "models"),
		filepath.Join(dataDir, "sandboxes"),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("mkdir %s: %w", d, err)
		}
		if runtime.GOOS != "windows" {
			_ = os.Chmod(d, 0o700)
		}
	}
	return nil
}

func ValidateRole(role PeerRole) error {
	switch role {
	case RoleWorker, RoleClientOnly:
		return nil
	default:
		return fmt.Errorf("invalid remote peer role %q (admin is local-only)", role)
	}
}

func LoadConfig(dataDir string) (Config, error) {
	cfg := DefaultConfig()
	path := filepath.Join(dataDir, "config.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			ensureDataModelsDir(dataDir, &cfg)
			if saveErr := SaveConfig(dataDir, cfg); saveErr != nil {
				return cfg, saveErr
			}
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config.json: %w", err)
	}
	if cfg.VRAMCapRatio <= 0.1 || cfg.VRAMCapRatio > 0.95 {
		cfg.VRAMCapRatio = 0.70
	}
	if cfg.DrainGraceSec < 3 || cfg.DrainGraceSec > 60 {
		cfg.DrainGraceSec = 10
	}
	if cfg.SecurityMode != SecurityZeroTrust && cfg.SecurityMode != SecurityStealth {
		cfg.SecurityMode = SecurityZeroTrust
	}
	if cfg.GuardMode != GuardFull && cfg.GuardMode != GuardBalanced && cfg.GuardMode != GuardIdleOnly {
		cfg.GuardMode = GuardBalanced
	}
	if cfg.GatewayAddr == "" {
		cfg.GatewayAddr = "127.0.0.1:11435"
	}
	if !cfg.AllowLANGateway && !strings.HasPrefix(cfg.GatewayAddr, "127.0.0.1:") {
		cfg.GatewayAddr = "127.0.0.1:11435"
	}
	ensureDataModelsDir(dataDir, &cfg)
	return cfg, nil
}

func ensureDataModelsDir(dataDir string, cfg *Config) {
	dataModelsDir := filepath.Join(dataDir, "models")
	for _, d := range cfg.ModelDirs {
		if filepath.Clean(d) == filepath.Clean(dataModelsDir) {
			return
		}
	}
	cfg.ModelDirs = append([]string{dataModelsDir}, cfg.ModelDirs...)
}

func SaveConfig(dataDir string, cfg Config) error {
	if err := EnsureDataDir(dataDir); err != nil {
		return err
	}
	return WriteAtomicJSON(filepath.Join(dataDir, "config.json"), cfg, 0o600)
}

func WriteAtomicJSON(path string, v any, mode os.FileMode) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil && runtime.GOOS != "windows" {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func NowUTC() string {
	return time.Now().UTC().Format(time.RFC3339)
}
