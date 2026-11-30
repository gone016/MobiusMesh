package runtime

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/security"
)

type Status struct {
	Installed      bool   `json:"installed"`
	BuildTag       string `json:"build_tag"`
	Backend        string `json:"backend"`
	LlamaServerBin string `json:"llama_server_bin,omitempty"`
	RPCServerBin   string `json:"rpc_server_bin,omitempty"`
	RPCSupported   bool   `json:"rpc_supported"`
	Verified       bool   `json:"verified"`
	Error          string `json:"error,omitempty"`
}

type binaryRecord struct {
	BuildTag string            `json:"build_tag"`
	Backend  string            `json:"backend"`
	Hashes   map[string]string `json:"hashes"` // relpath -> sha256
}

type Manager struct {
	mu      sync.Mutex
	baseDir string
}

func NewManager(dataDir string) *Manager {
	return &Manager{
		baseDir: filepath.Join(dataDir, "runtime", PinnedBuildTag),
	}
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked()
}

func (m *Manager) statusLocked() Status {
	st := Status{BuildTag: PinnedBuildTag}
	rec, err := m.loadRecordLocked()
	if err != nil {
		st.Error = "runtime not installed"
		return st
	}
	st.Backend = rec.Backend
	lsPath := m.findBinLocked("llama-server")
	rpcPath := m.findBinLocked("rpc-server", "ggml-rpc-server")
	if lsPath == "" || rpcPath == "" {
		st.Error = "missing llama-server or rpc-server binary"
		return st
	}
	st.Installed = true
	st.LlamaServerBin = lsPath
	st.RPCServerBin = rpcPath
	if m.verifyFileLocked(lsPath, rec) && m.verifyFileLocked(rpcPath, rec) {
		st.Verified = true
	} else {
		st.Error = "binary integrity check failed"
		return st
	}
	st.RPCSupported = checkHelpSupportsRPC(lsPath)
	return st
}

func (m *Manager) VerifyBeforeSpawn(binPath string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.loadRecordLocked()
	if err != nil {
		return errors.New("runtime manifest missing")
	}
	if !m.verifyFileLocked(binPath, rec) {
		return fmt.Errorf("binary integrity mismatch for %s", filepath.Base(binPath))
	}
	return nil
}

func (m *Manager) Install(ctx context.Context, preferredBackend string, onProgress func(asset string, done, total int64)) (Status, error) {
	bundle, ok := ResolveBundle(preferredBackend)
	if !ok {
		return Status{}, fmt.Errorf("no pinned llama.cpp bundle for %s/%s/%s", goruntime.GOOS, goruntime.GOARCH, preferredBackend)
	}
	if err := os.MkdirAll(m.baseDir, 0o700); err != nil {
		return Status{}, err
	}

	tmpDir, err := os.MkdirTemp(filepath.Dir(m.baseDir), "dl-*")
	if err != nil {
		return Status{}, err
	}
	defer os.RemoveAll(tmpDir)

	for _, asset := range bundle.Assets {
		archivePath := filepath.Join(tmpDir, asset.Name)
		if err := downloadAndVerify(ctx, asset.URL, archivePath, asset.SHA256, func(d, tot int64) {
			if onProgress != nil {
				onProgress(asset.Name, d, tot)
			}
		}); err != nil {
			return Status{}, fmt.Errorf("download %s: %w", asset.Name, err)
		}
		if strings.HasSuffix(asset.Name, ".zip") {
			if err := extractZipSafe(archivePath, m.baseDir); err != nil {
				return Status{}, fmt.Errorf("extract %s: %w", asset.Name, err)
			}
		} else if strings.HasSuffix(asset.Name, ".tar.gz") {
			if err := extractTarGzSafe(archivePath, m.baseDir); err != nil {
				return Status{}, fmt.Errorf("extract %s: %w", asset.Name, err)
			}
		}
	}

	// Record local SHA-256 of extracted llama-server and rpc-server for pre-spawn verification.
	lsPath := m.findBinLocked("llama-server")
	rpcPath := m.findBinLocked("rpc-server", "ggml-rpc-server")
	if lsPath == "" || rpcPath == "" {
		return Status{}, errors.New("extracted archive missing llama-server or rpc-server")
	}
	rec := binaryRecord{
		BuildTag: bundle.BuildTag,
		Backend:  bundle.Backend,
		Hashes:   make(map[string]string),
	}
	for _, p := range []string{lsPath, rpcPath} {
		h, err := fileSHA256(p)
		if err != nil {
			return Status{}, err
		}
		rel, _ := filepath.Rel(m.baseDir, p)
		rec.Hashes[rel] = h
	}
	b, _ := json.MarshalIndent(rec, "", "  ")
	if err := os.WriteFile(filepath.Join(m.baseDir, "manifest.lock.json"), b, 0o600); err != nil {
		return Status{}, err
	}
	return m.Status(), nil
}

func (m *Manager) loadRecordLocked() (binaryRecord, error) {
	var rec binaryRecord
	raw, err := os.ReadFile(filepath.Join(m.baseDir, "manifest.lock.json"))
	if err != nil {
		return rec, err
	}
	err = json.Unmarshal(raw, &rec)
	return rec, err
}

func (m *Manager) verifyFileLocked(binPath string, rec binaryRecord) bool {
	rel, err := filepath.Rel(m.baseDir, binPath)
	if err != nil {
		return false
	}
	want, ok := rec.Hashes[rel]
	if !ok || want == "" {
		return false
	}
	got, err := fileSHA256(binPath)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (m *Manager) findBinLocked(bases ...string) string {
	targets := make([]string, 0, len(bases))
	for _, b := range bases {
		if goruntime.GOOS == "windows" {
			targets = append(targets, b+".exe")
		} else {
			targets = append(targets, b)
		}
	}
	var found string
	_ = filepath.WalkDir(m.baseDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		for _, target := range targets {
			if strings.EqualFold(d.Name(), target) {
				found = p
				return filepath.SkipAll
			}
		}
		return nil
	})
	return found
}

// RuntimeLibEnv returns shared-library path overrides needed on Linux/macOS under SanitizedEnv.
func RuntimeLibEnv(binPath string) []string {
	dir := filepath.Dir(binPath)
	switch goruntime.GOOS {
	case "linux":
		return []string{"LD_LIBRARY_PATH=" + dir}
	case "darwin":
		return []string{"DYLD_LIBRARY_PATH=" + dir}
	default:
		return nil
	}
}

func checkHelpSupportsRPC(llamaServerBin string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, llamaServerBin, "--help")
	cmd.Env = security.SanitizedEnv(RuntimeLibEnv(llamaServerBin)...)
	out, _ := cmd.CombinedOutput()
	return strings.Contains(string(out), "--rpc")
}

func downloadAndVerify(ctx context.Context, url, dst, wantSHA256 string, onProg func(done, total int64)) error {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * time.Second):
			}
		}
		if err := downloadAndVerifyOnce(ctx, url, dst, wantSHA256, onProg); err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	return lastErr
}

func downloadAndVerifyOnce(ctx context.Context, url, dst, wantSHA256 string, onProg func(done, total int64)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "MobiusMesh/1.0")
	resp, err := (&http.Client{Timeout: 0}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	var written int64
	buf := make([]byte, 128*1024)
	for {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			if _, wErr := f.Write(buf[:n]); wErr != nil {
				_ = f.Close()
				return wErr
			}
			h.Write(buf[:n])
			written += int64(n)
			if onProg != nil {
				onProg(written, resp.ContentLength)
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			_ = f.Close()
			return rErr
		}
	}
	_ = f.Close()
	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(wantSHA256))) != 1 {
		return fmt.Errorf("sha256 mismatch: got %s want %s", got, wantSHA256)
	}
	return nil
}

func extractZipSafe(srcZip, dstDir string) error {
	zr, err := zip.OpenReader(srcZip)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, f := range zr.File {
		target, err := security.SafeJoin(dstDir, f.Name)
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			_ = rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, io.LimitReader(rc, 2<<30))
		_ = out.Close()
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
	}
	return nil
}

func extractTarGzSafe(srcTarGz, dstDir string) error {
	f, err := os.Open(srcTarGz)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		target, err := security.SafeJoin(dstDir, hdr.Name)
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0o755)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(out, io.LimitReader(tr, 2<<30))
			_ = out.Close()
			if copyErr != nil {
				return copyErr
			}
		case tar.TypeSymlink:
			if filepath.IsAbs(hdr.Linkname) {
				return fmt.Errorf("absolute symlink rejected: %s", hdr.Linkname)
			}
			relFromDst, relErr := filepath.Rel(dstDir, filepath.Join(filepath.Dir(target), hdr.Linkname))
			if relErr != nil {
				return relErr
			}
			if _, safeErr := security.SafeJoin(dstDir, relFromDst); safeErr != nil {
				return fmt.Errorf("escaping symlink rejected: %s -> %s", hdr.Name, hdr.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return err
			}
		}
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
