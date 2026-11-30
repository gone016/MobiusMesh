package models

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
	"github.com/mobiusmesh/mobiusmesh/internal/security"
)

func writeMinimalGGUF(t *testing.T, path string, extraBytes int) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	// GGUF v3 header: magic("GGUF"), version(3), tensor_count(0), kv_count(0)
	_, _ = f.Write([]byte("GGUF"))
	_ = binary.Write(f, binary.LittleEndian, uint32(3))
	_ = binary.Write(f, binary.LittleEndian, uint64(0))
	_ = binary.Write(f, binary.LittleEndian, uint64(0))

	pad := make([]byte, extraBytes)
	for i := range pad {
		pad[i] = byte(i % 251)
	}
	_, _ = f.Write(pad)
}

func TestModelSyncHTTPRangeAndMTLS(t *testing.T) {
	dirA := t.TempDir()
	trustA, _ := security.LoadTrustStore(dirA)
	revA, _ := security.LoadRevocationStore(dirA)
	idA, err := security.LoadOrCreateIdentity(dirA, trustA, revA)
	if err != nil {
		t.Fatal(err)
	}

	dirB := t.TempDir()
	trustB, _ := security.LoadTrustStore(dirB)
	revB, _ := security.LoadRevocationStore(dirB)
	idB, err := security.LoadOrCreateIdentity(dirB, trustB, revB)
	if err != nil {
		t.Fatal(err)
	}

	dirUntrusted := t.TempDir()
	trustU, _ := security.LoadTrustStore(dirUntrusted)
	revU, _ := security.LoadRevocationStore(dirUntrusted)
	idU, err := security.LoadOrCreateIdentity(dirUntrusted, trustU, revU)
	if err != nil {
		t.Fatal(err)
	}

	// Mutual trust between A and B
	_ = trustA.Upsert(config.TrustedPeer{PeerID: idB.PeerID(), SPKISHA256: idB.SPKISHA256(), Role: config.RoleWorker})
	_ = trustB.Upsert(config.TrustedPeer{PeerID: idA.PeerID(), SPKISHA256: idA.SPKISHA256(), Role: config.RoleWorker})

	srcModelsDir := filepath.Join(dirA, "models")
	_ = os.MkdirAll(srcModelsDir, 0o700)
	srcModel := filepath.Join(srcModelsDir, "tiny-test.gguf")
	writeMinimalGGUF(t, srcModel, 128*1024)

	scanner := NewScanner()
	scanner.Scan([]string{srcModelsDir})

	srv := NewModelSyncServer(idA, scanner, security.NewAuditLogger(dirA))
	syncAddr, err := srv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Pre-populate half of the file as .part to verify HTTP 206 resume
	destModelsDir := filepath.Join(dirB, "models")
	_ = os.MkdirAll(destModelsDir, 0o700)
	fullBytes, err := os.ReadFile(srcModel)
	if err != nil {
		t.Fatal(err)
	}
	halfLen := len(fullBytes) / 2
	partFile := filepath.Join(destModelsDir, "tiny-test.gguf.part")
	if err := os.WriteFile(partFile, fullBytes[:halfLen], 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	res, err := PullModelFromPeer(ctx, idB, idA.PeerID(), syncAddr, "tiny-test", destModelsDir, nil)
	if err != nil {
		t.Fatalf("PullModelFromPeer failed: %v", err)
	}
	if !res.Resumed {
		t.Fatalf("expected HTTP 206 resume to be true")
	}
	if res.SizeBytes != int64(len(fullBytes)) {
		t.Fatalf("expected %d bytes, got %d", len(fullBytes), res.SizeBytes)
	}

	// Untrusted peer must be rejected by mTLS
	if _, err := PullModelFromPeer(ctx, idU, idA.PeerID(), syncAddr, "tiny-test.gguf", filepath.Join(dirUntrusted, "models"), nil); err == nil {
		t.Fatalf("expected untrusted peer sync to fail at mTLS")
	}
}
