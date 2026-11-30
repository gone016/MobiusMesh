package security

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// ZeroBytes overwrites a sensitive byte slice and keeps it alive past dead-store elimination.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// SafeJoin resolves root and rel, ensuring rel cannot escape root via ".." or symlinks.
func SafeJoin(root, rel string) (string, error) {
	if root == "" {
		return "", errors.New("empty root path")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if evalRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = evalRoot
	}
	joined := filepath.Join(absRoot, rel)
	absTarget, err := filepath.Abs(joined)
	if err != nil {
		return "", err
	}
	if evalTarget, err := filepath.EvalSymlinks(absTarget); err == nil {
		absTarget = evalTarget
	} else if errors.Is(err, os.ErrNotExist) {
		// Walk up to nearest existing ancestor and verify it does not escape absRoot via symlinks.
		cur := absTarget
		var tail []string
		for {
			parent := filepath.Dir(cur)
			tail = append([]string{filepath.Base(cur)}, tail...)
			if evalP, pErr := filepath.EvalSymlinks(parent); pErr == nil {
				absTarget = filepath.Join(append([]string{evalP}, tail...)...)
				break
			}
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	r, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return "", err
	}
	if r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) || filepath.IsAbs(r) {
		return "", errors.New("path traversal rejected")
	}
	return absTarget, nil
}

// SanitizedEnv constructs a minimal allowlist environment, stripping tokens, secrets, and preloaders.
func SanitizedEnv(extra ...string) []string {
	var allow []string
	if runtime.GOOS == "windows" {
		allow = []string{
			"SystemRoot", "WINDIR", "PATH", "TEMP", "TMP", "LOCALAPPDATA",
			"CUDA_PATH", "CUDA_VISIBLE_DEVICES", "HIP_VISIBLE_DEVICES", "GGML_VK_VISIBLE_DEVICES",
		}
	} else {
		allow = []string{
			"PATH", "HOME", "TMPDIR", "LANG", "USER",
			"CUDA_VISIBLE_DEVICES", "HIP_VISIBLE_DEVICES", "GGML_VK_VISIBLE_DEVICES",
		}
	}
	var out []string
	for _, k := range allow {
		if v, ok := os.LookupEnv(k); ok {
			out = append(out, k+"="+v)
		}
	}
	out = append(out, extra...)
	return out
}

// RingBuffer stores bounded in-memory logs (zero disk writes for inference output).
type RingBuffer struct {
	mu   sync.Mutex
	buf  []byte
	max  int
}

func NewRingBuffer(maxBytes int) *RingBuffer {
	if maxBytes <= 0 {
		maxBytes = 64 * 1024
	}
	return &RingBuffer{max: maxBytes}
}

func (rb *RingBuffer) Write(p []byte) (int, error) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if len(p) >= rb.max {
		rb.buf = append([]byte(nil), p[len(p)-rb.max:]...)
		return len(p), nil
	}
	rb.buf = append(rb.buf, p...)
	if len(rb.buf) > rb.max {
		rb.buf = append([]byte(nil), rb.buf[len(rb.buf)-rb.max:]...)
	}
	return len(p), nil
}

func (rb *RingBuffer) String() string {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return string(rb.buf)
}
