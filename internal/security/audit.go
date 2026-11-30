package security

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

const (
	auditMaxBytes = 10 * 1024 * 1024 // 10 MiB
	auditMaxFiles = 5
)

// AuditEvent is strictly bounded and NEVER contains prompts, responses, tokens, or full user paths.
type AuditEvent struct {
	TS        string `json:"ts"`
	Event     string `json:"ev"`
	Peer      string `json:"peer,omitempty"`
	Role      string `json:"role,omitempty"`
	Transport string `json:"transport,omitempty"`
	Dir       string `json:"dir,omitempty"`
	Bytes     int64  `json:"bytes,omitempty"`
	DurMS     int64  `json:"dur_ms,omitempty"`
	Err       string `json:"err,omitempty"`
	ModelHash string `json:"model_hash,omitempty"`
}

type AuditLogger struct {
	mu   sync.Mutex
	path string
}

func NewAuditLogger(dataDir string) *AuditLogger {
	return &AuditLogger{
		path: filepath.Join(dataDir, "audit.jsonl"),
	}
}

func ShortID(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:12]
}

func (al *AuditLogger) Log(ev AuditEvent) {
	if al == nil {
		return
	}
	ev.TS = time.Now().UTC().Format(time.RFC3339Nano)
	ev.Peer = ShortID(ev.Peer)
	ev.ModelHash = ShortID(ev.ModelHash)
	if len(ev.Err) > 120 {
		ev.Err = ev.Err[:120]
	}

	line, err := json.Marshal(ev)
	if err != nil {
		return
	}

	al.mu.Lock()
	defer al.mu.Unlock()
	al.rotateIfNeededLocked()
	f, err := os.OpenFile(al.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	if runtime.GOOS != "windows" {
		_ = f.Chmod(0o600)
	}
	_, _ = f.Write(append(line, '\n'))
	_ = f.Close()
}

func (al *AuditLogger) Recent(limit int) []AuditEvent {
	if al == nil {
		return nil
	}
	if limit <= 0 {
		limit = 50
	}
	al.mu.Lock()
	defer al.mu.Unlock()
	f, err := os.Open(al.path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var all []AuditEvent
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev AuditEvent
		if json.Unmarshal(sc.Bytes(), &ev) == nil {
			all = append(all, ev)
		}
	}
	if len(all) <= limit {
		return all
	}
	return all[len(all)-limit:]
}

func (al *AuditLogger) rotateIfNeededLocked() {
	info, err := os.Stat(al.path)
	if err != nil || info.Size() < auditMaxBytes {
		return
	}
	for i := auditMaxFiles - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", al.path, i)
		dst := fmt.Sprintf("%s.%d", al.path, i+1)
		if i == auditMaxFiles-1 {
			_ = os.Remove(dst)
		}
		_ = os.Rename(src, dst)
	}
	_ = os.Rename(al.path, al.path+".1")
}
