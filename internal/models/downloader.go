package models

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/mobiusmesh/mobiusmesh/internal/security"
)

// DownloadGGUF supports resumable HTTP Range downloads from HuggingFace or hf-mirror.com.
func DownloadGGUF(ctx context.Context, modelsDir, mirrorBase, repoID, filename, wantSHA256 string, onProgress func(done, total int64)) (string, error) {
	if mirrorBase == "" {
		mirrorBase = "https://hf-mirror.com"
	}
	mirrorBase = strings.TrimRight(mirrorBase, "/")
	safeDst, err := security.SafeJoin(modelsDir, filepath.Base(filename))
	if err != nil {
		return "", err
	}
	partPath := safeDst + ".part"

	var existing int64
	if st, err := os.Stat(partPath); err == nil {
		existing = st.Size()
	}

	url := fmt.Sprintf("%s/%s/resolve/main/%s", mirrorBase, strings.Trim(repoID, "/"), filename)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "MobiusMesh/1.0")
	if existing > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", existing))
	}

	resp, err := (&http.Client{Timeout: 0}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	flags := os.O_CREATE | os.O_WRONLY
	var total int64
	if resp.StatusCode == http.StatusPartialContent {
		flags |= os.O_APPEND
		total = existing + resp.ContentLength
	} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		flags |= os.O_TRUNC
		existing = 0
		total = resp.ContentLength
	} else {
		return "", fmt.Errorf("download failed HTTP %d", resp.StatusCode)
	}

	f, err := os.OpenFile(partPath, flags, 0o600)
	if err != nil {
		return "", err
	}
	done := existing
	buf := make([]byte, 256*1024)
	for {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			if _, wErr := f.Write(buf[:n]); wErr != nil {
				_ = f.Close()
				return "", wErr
			}
			done += int64(n)
			if onProgress != nil {
				onProgress(done, total)
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			_ = f.Close()
			return "", rErr
		}
	}
	_ = f.Close()

	if wantSHA256 != "" {
		got, err := ComputeFileSHA256(partPath)
		if err != nil {
			return "", err
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(wantSHA256))) != 1 {
			_ = os.Remove(partPath)
			return "", fmt.Errorf("model sha256 mismatch: got %s", got)
		}
	}
	if _, err := ParseGGUFHeader(partPath); err != nil {
		_ = os.Remove(partPath)
		return "", fmt.Errorf("invalid GGUF downloaded: %w", err)
	}
	if err := os.Rename(partPath, safeDst); err != nil {
		return "", err
	}
	_ = sha256.New()
	_ = hex.EncodeToString
	return safeDst, nil
}
