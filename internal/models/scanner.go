package models

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/mobiusmesh/mobiusmesh/internal/security"
)

type ModelEntry struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Path            string   `json:"path"`
	Source          string   `json:"source"` // "local" | "lmstudio" | "ollama"
	SizeBytes       int64    `json:"size_bytes"`
	EstimatedVRAMMB uint64   `json:"estimated_vram_mb"`
	Architecture    string   `json:"architecture,omitempty"`
	BlockCount      uint64   `json:"block_count,omitempty"`
	SHA256          string   `json:"sha256,omitempty"`
}

type Scanner struct {
	mu      sync.RWMutex
	models  map[string]ModelEntry
}

func NewScanner() *Scanner {
	return &Scanner{models: make(map[string]ModelEntry)}
}

func (s *Scanner) Scan(dirs []string) []ModelEntry {
	found := make(map[string]ModelEntry)

	for _, root := range dirs {
		if root == "" {
			continue
		}
		source := "local"
		lower := strings.ToLower(root)
		if strings.Contains(lower, "lmstudio") || strings.Contains(lower, "lm-studio") {
			source = "lmstudio"
		}
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(strings.ToLower(d.Name()), ".gguf") {
				return nil
			}
			safePath, sErr := security.SafeJoin(root, mustRel(root, p))
			if sErr != nil {
				return nil
			}
			info, gErr := ParseGGUFHeader(safePath)
			if gErr != nil {
				return nil
			}
			id := strings.TrimSuffix(d.Name(), filepath.Ext(d.Name()))
			name := info.Name
			if name == "" {
				name = id
			}
			found[safePath] = ModelEntry{
				ID:              id,
				Name:            name,
				Path:            safePath,
				Source:          source,
				SizeBytes:       info.FileSizeBytes,
				EstimatedVRAMMB: info.EstimatedVRAMMB,
				Architecture:    info.Architecture,
				BlockCount:      info.BlockCount,
			}
			return nil
		})
	}

	// Scan Ollama manifests if present
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		ollamaRoot := filepath.Join(home, ".ollama", "models")
		s.scanOllama(ollamaRoot, found)
	}

	s.mu.Lock()
	s.models = make(map[string]ModelEntry, len(found))
	out := make([]ModelEntry, 0, len(found))
	for _, m := range found {
		s.models[m.ID] = m
		out = append(out, m)
	}
	s.mu.Unlock()
	return out
}

func (s *Scanner) scanOllama(ollamaRoot string, found map[string]ModelEntry) {
	manifestsDir := filepath.Join(ollamaRoot, "manifests")
	blobsDir := filepath.Join(ollamaRoot, "blobs")
	_ = filepath.WalkDir(manifestsDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		var mf struct {
			Layers []struct {
				MediaType string `json:"mediaType"`
				Digest    string `json:"digest"`
			} `json:"layers"`
		}
		if json.Unmarshal(raw, &mf) != nil {
			return nil
		}
		for _, layer := range mf.Layers {
			if !strings.Contains(layer.MediaType, "model") {
				continue
			}
			blobName := strings.ReplaceAll(layer.Digest, ":", "-")
			blobPath, err := security.SafeJoin(blobsDir, blobName)
			if err != nil {
				continue
			}
			info, err := ParseGGUFHeader(blobPath)
			if err != nil {
				continue
			}
			rel, _ := filepath.Rel(manifestsDir, p)
			id := "ollama:" + strings.ReplaceAll(filepath.ToSlash(rel), "/", ":")
			found[blobPath] = ModelEntry{
				ID:              id,
				Name:            id,
				Path:            blobPath,
				Source:          "ollama",
				SizeBytes:       info.FileSizeBytes,
				EstimatedVRAMMB: info.EstimatedVRAMMB,
				Architecture:    info.Architecture,
				BlockCount:      info.BlockCount,
			}
		}
		return nil
	})
}

func (s *Scanner) List() []ModelEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ModelEntry, 0, len(s.models))
	for _, m := range s.models {
		out = append(out, m)
	}
	return out
}

func (s *Scanner) Get(idOrName string) (ModelEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if m, ok := s.models[idOrName]; ok {
		return m, true
	}
	for _, m := range s.models {
		if strings.EqualFold(m.Name, idOrName) {
			return m, true
		}
	}
	return ModelEntry{}, false
}

func mustRel(base, target string) string {
	r, err := filepath.Rel(base, target)
	if err != nil {
		return ""
	}
	return r
}

func ComputeFileSHA256(path string) (string, error) {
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
