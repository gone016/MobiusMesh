package runtime

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
)

func TestExtractTarGzSafeSymlinks(t *testing.T) {
	// Escaping symlink must ALWAYS be rejected on every OS
	var badBuf bytes.Buffer
	bgz := gzip.NewWriter(&badBuf)
	btw := tar.NewWriter(bgz)
	_ = btw.WriteHeader(&tar.Header{Name: "evil", Linkname: "../../../etc/passwd", Typeflag: tar.TypeSymlink})
	_ = btw.Close()
	_ = bgz.Close()

	badTar := filepath.Join(t.TempDir(), "bad.tar.gz")
	_ = os.WriteFile(badTar, badBuf.Bytes(), 0o600)
	if err := extractTarGzSafe(badTar, t.TempDir()); err == nil {
		t.Fatal("expected escaping symlink to be rejected")
	}

	// Valid relative symlink inside archive
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "lib/libllama.so.1", Mode: 0o755, Size: 2, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("ok"))
	_ = tw.WriteHeader(&tar.Header{Name: "lib/libllama.so", Linkname: "libllama.so.1", Typeflag: tar.TypeSymlink})
	_ = tw.Close()
	_ = gz.Close()

	tmpTar := filepath.Join(t.TempDir(), "valid.tar.gz")
	_ = os.WriteFile(tmpTar, buf.Bytes(), 0o600)
	dst := t.TempDir()
	if err := extractTarGzSafe(tmpTar, dst); err != nil {
		if goruntime.GOOS == "windows" && strings.Contains(err.Error(), "privilege") {
			t.Skip("skipping valid symlink creation on Windows without Developer Mode")
		}
		t.Fatalf("expected valid relative symlink to succeed, got: %v", err)
	}
}
