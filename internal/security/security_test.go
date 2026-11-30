package security

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
)

func TestIdentityMTLSPinningAndRevocation(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()

	trustA, _ := LoadTrustStore(dirA)
	revA, _ := LoadRevocationStore(dirA)
	idA, err := LoadOrCreateIdentity(dirA, trustA, revA)
	if err != nil {
		t.Fatalf("idA: %v", err)
	}

	trustB, _ := LoadTrustStore(dirB)
	revB, _ := LoadRevocationStore(dirB)
	idB, err := LoadOrCreateIdentity(dirB, trustB, revB)
	if err != nil {
		t.Fatalf("idB: %v", err)
	}

	// Untrusted peer should fail mTLS when requireTrusted=true.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", idA.ServerTLSConfig(true))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()

	if _, err := tls.Dial("tcp", ln.Addr().String(), idB.ClientTLSConfig(idA.PeerID(), true)); err == nil {
		t.Fatal("expected untrusted peer to be rejected")
	}

	// Add mutual trust and verify success.
	_ = trustA.Upsert(config.TrustedPeer{PeerID: idB.PeerID(), SPKISHA256: idB.SPKISHA256(), Role: config.RoleWorker})
	_ = trustB.Upsert(config.TrustedPeer{PeerID: idA.PeerID(), SPKISHA256: idA.SPKISHA256(), Role: config.RoleWorker})

	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		done <- c.(*tls.Conn).Handshake()
	}()

	c, err := tls.Dial("tcp", ln.Addr().String(), idB.ClientTLSConfig(idA.PeerID(), true))
	if err != nil {
		t.Fatalf("trusted dial failed: %v", err)
	}
	_ = c.Close()
	if err := <-done; err != nil {
		t.Fatalf("server handshake failed: %v", err)
	}

	// Revoke B on A and verify immediate rejection (TLS 1.3 delivers alert on first read/write).
	_ = revA.Revoke(idB.PeerID(), idB.SPKISHA256(), "compromised")
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()
	rc, rErr := tls.Dial("tcp", ln.Addr().String(), idB.ClientTLSConfig(idA.PeerID(), true))
	if rErr == nil {
		var buf [1]byte
		_, rErr = rc.Read(buf[:])
		_ = rc.Close()
	}
	if rErr == nil {
		t.Fatal("expected revoked peer to be rejected")
	}
}

func TestSPAKE2AndLockout(t *testing.T) {
	exp := []byte("0123456789abcdef0123456789abcdef")
	idA := []byte("mm_peer_a")
	idB := []byte("mm_peer_b")

	sA, err := NewSPAKE2Session(SideInitiator, "482910", idA, idB, exp)
	if err != nil {
		t.Fatal(err)
	}
	sB, err := NewSPAKE2Session(SideResponder, "482910", idA, idB, exp)
	if err != nil {
		t.Fatal(err)
	}
	cA, expB, err := sA.Finish(sB.PublicBytes())
	if err != nil {
		t.Fatal(err)
	}
	cB, expA, err := sB.Finish(sA.PublicBytes())
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyConfirm(cA, expA) || !VerifyConfirm(cB, expB) {
		t.Fatal("SPAKE2 valid confirmation failed")
	}

	// Wrong code must fail confirmation.
	sBad, _ := NewSPAKE2Session(SideResponder, "000000", idA, idB, exp)
	_, expBad, _ := sA.Finish(sBad.PublicBytes())
	cBad, _, _ := sBad.Finish(sA.PublicBytes())
	if VerifyConfirm(cBad, expBad) {
		t.Fatal("wrong SPAKE2 code unexpectedly verified")
	}

	// Lockout after 5 failures, cleared on RegenerateCode.
	pm := NewPairingManager()
	_, _, err = pm.GenerateCode()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := pm.BeginAttempt("1.2.3.4"); err != nil {
			t.Fatalf("unexpected lockout at attempt %d", i)
		}
		pm.RecordResult("1.2.3.4", false)
	}
	if _, err := pm.BeginAttempt("1.2.3.4"); err == nil {
		t.Fatal("expected lockout after 5 failures")
	}
	if _, _, err := pm.RegenerateCode(); err != nil {
		t.Fatal(err)
	}
	if _, err := pm.BeginAttempt("1.2.3.4"); err != nil {
		t.Fatalf("expected lockout cleared on RegenerateCode: %v", err)
	}
}

func TestHTTPGuardDefeatsDNSRebindingAndCSRF(t *testing.T) {
	tok := "secret-token-123"
	h := LoopbackGuardMiddleware(HTTPGuardOptions{
		ExpectedPort:  "11435",
		BearerToken:   tok,
		RequireBearer: true,
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Valid request
	req := httptest.NewRequest("GET", "http://127.0.0.1:11435/api/status", nil)
	req.Host = "127.0.0.1:11435"
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	// DNS Rebinding Host
	reqRebind := httptest.NewRequest("GET", "http://evil.com:11435/api/status", nil)
	reqRebind.Host = "evil.com:11435"
	reqRebind.Header.Set("Authorization", "Bearer "+tok)
	recRebind := httptest.NewRecorder()
	h.ServeHTTP(recRebind, reqRebind)
	if recRebind.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for rebind host, got %d", recRebind.Code)
	}

	// Cross-site header
	reqCSRF := httptest.NewRequest("POST", "http://127.0.0.1:11435/api/panic", nil)
	reqCSRF.Host = "127.0.0.1:11435"
	reqCSRF.Header.Set("Authorization", "Bearer "+tok)
	reqCSRF.Header.Set("Sec-Fetch-Site", "cross-site")
	recCSRF := httptest.NewRecorder()
	h.ServeHTTP(recCSRF, reqCSRF)
	if recCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site, got %d", recCSRF.Code)
	}

	// Missing Bearer
	reqNoAuth := httptest.NewRequest("GET", "http://127.0.0.1:11435/api/status", nil)
	reqNoAuth.Host = "127.0.0.1:11435"
	recNoAuth := httptest.NewRecorder()
	h.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", recNoAuth.Code)
	}
}

func TestSafeJoinSanitizedEnvPenaltyAuditAndPanic(t *testing.T) {
	root := t.TempDir()
	if _, err := SafeJoin(root, "../../etc/passwd"); err == nil {
		t.Fatal("expected traversal error")
	}
	okPath, err := SafeJoin(root, "models/test.gguf")
	if err != nil || !strings.HasPrefix(okPath, filepath.Clean(root)) {
		t.Fatalf("valid SafeJoin failed: %v", err)
	}

	t.Setenv("AWS_SECRET_ACCESS_KEY", "leak")
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	for _, kv := range SanitizedEnv() {
		if strings.HasPrefix(kv, "AWS_") || strings.HasPrefix(kv, "LD_PRELOAD=") {
			t.Fatalf("secret env leaked: %s", kv)
		}
	}

	dataDir := t.TempDir()
	rev, _ := LoadRevocationStore(dataDir)
	pt := NewPenaltyTracker(rev)
	if !pt.Record("ip1", "am_bad", "spki1", ReasonAuthFail) {
		// score 3 < 5
	}
	if !pt.Record("ip1", "mm_bad", "spki1", ReasonFrameOversize) {
		t.Fatal("expected temp block at score 5")
	}
	if !pt.IsBlocked("ip1") {
		t.Fatal("expected blocked")
	}
	// Second temp block escalates to permanent revocation
	pt.Record("ip1", "mm_bad", "spki1", ReasonAuthFail)
	pt.Record("ip1", "mm_bad", "spki1", ReasonAuthFail)
	if !rev.IsRevoked("mm_bad", "spki1") {
		t.Fatal("expected permanent revocation escalation")
	}

	audit := NewAuditLogger(dataDir)
	closed := false
	secret := []byte("top-secret-key")
	pc := NewPanicController(dataDir, audit)
	pc.RegisterCloser(func() { closed = true })
	pc.RegisterSecret(secret)
	if err := pc.Trigger("test_panic"); err != nil {
		t.Fatal(err)
	}
	if !closed || !pc.IsActive() {
		t.Fatal("panic did not close or activate")
	}
	for _, b := range secret {
		if b != 0 {
			t.Fatal("secret not zeroed")
		}
	}
	// Simulate restart: new PanicController sees panic.lock
	pc2 := NewPanicController(dataDir, audit)
	if !pc2.IsActive() {
		t.Fatal("expected panic.lock to persist across restart")
	}
	if err := pc2.Unpanic(); err != nil {
		t.Fatal(err)
	}
	if pc2.IsActive() {
		t.Fatal("expected unpanic to clear active flag")
	}
	if _, err := os.Stat(filepath.Join(dataDir, "audit.jsonl")); err != nil {
		t.Fatalf("audit.jsonl missing: %v", err)
	}
	_ = time.Now()
	_ = net.IPv4zero
	_ = sha256.New()
	_ = hex.EncodeToString
}
