package security

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
)

const (
	ALPNMesh       = "mobiusmesh/1"
	ALPNPair       = "mobiusmesh-pair/1"
	ALPNModelSync  = "mobiusmesh-sync/1"
	peerURIPrefix  = "urn:mobiusmesh:peerid:"
	certLifetime   = 30 * 24 * time.Hour
	certRotateLead = 7 * 24 * time.Hour
)

type Identity struct {
	mu         sync.RWMutex
	priv       ed25519.PrivateKey
	pub        ed25519.PublicKey
	peerID     string
	spkiSHA256 string
	cert       tls.Certificate
	certExp    time.Time
	trust      *TrustStore
	revoked    *RevocationStore
}

func PeerIDFromSPKI(spkiDER []byte) (peerID string, spkiHex string) {
	sum := sha256.Sum256(spkiDER)
	spkiHex = hex.EncodeToString(sum[:])
	return "mm_" + spkiHex[:32], spkiHex
}

// SignEd25519 signs msg using the node's Ed25519 identity key and returns its PKIX SPKI DER.
func (id *Identity) SignEd25519(msg []byte) (spkiDER []byte, sig []byte, err error) {
	spkiDER, err = x509.MarshalPKIXPublicKey(id.pub)
	if err != nil {
		return nil, nil, err
	}
	sig = ed25519.Sign(id.priv, msg)
	return spkiDER, sig, nil
}

// VerifyEd25519 verifies an Ed25519 signature against a PKIX SPKI DER and returns the derived PeerID.
func VerifyEd25519(spkiDER, msg, sig []byte) (peerID string, ok bool) {
	pubAny, err := x509.ParsePKIXPublicKey(spkiDER)
	if err != nil {
		return "", false
	}
	pub, isEd := pubAny.(ed25519.PublicKey)
	if !isEd || !ed25519.Verify(pub, msg, sig) {
		return "", false
	}
	peerID, _ = PeerIDFromSPKI(spkiDER)
	return peerID, true
}

func LoadOrCreateIdentity(dataDir string, trust *TrustStore, revoked *RevocationStore) (*Identity, error) {
	if err := config.EnsureDataDir(dataDir); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(dataDir, "identity.key")
	var priv ed25519.PrivateKey

	raw, err := os.ReadFile(keyPath)
	if err == nil {
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, errors.New("invalid identity.key PEM")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse identity.key: %w", err)
		}
		k, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("identity.key is not ed25519")
		}
		priv = k
	} else if errors.Is(err, os.ErrNotExist) {
		_, k, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, genErr
		}
		priv = k
		der, mErr := x509.MarshalPKCS8PrivateKey(priv)
		if mErr != nil {
			return nil, mErr
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if wErr := writeFile0600(keyPath, pemBytes); wErr != nil {
			return nil, wErr
		}
	} else {
		return nil, err
	}

	pub := priv.Public().(ed25519.PublicKey)
	spkiDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	peerID, spkiHex := PeerIDFromSPKI(spkiDER)

	id := &Identity{
		priv:       priv,
		pub:        pub,
		peerID:     peerID,
		spkiSHA256: spkiHex,
		trust:      trust,
		revoked:    revoked,
	}
	if err := id.rotateCertLocked(); err != nil {
		return nil, err
	}
	return id, nil
}

func (id *Identity) PeerID() string     { return id.peerID }
func (id *Identity) SPKISHA256() string { return id.spkiSHA256 }

func (id *Identity) rotateCertLocked() error {
	now := time.Now().UTC()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	uri, err := url.Parse(peerURIPrefix + id.peerID)
	if err != nil {
		return err
	}
	exp := now.Add(certLifetime)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: id.peerID},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     exp,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, id.pub, id.priv)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	id.cert = tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  id.priv,
		Leaf:        leaf,
	}
	id.certExp = exp
	return nil
}

func (id *Identity) getCertificate() (*tls.Certificate, error) {
	id.mu.RLock()
	needRotate := time.Until(id.certExp) < certRotateLead
	cert := id.cert
	id.mu.RUnlock()
	if !needRotate {
		return &cert, nil
	}
	id.mu.Lock()
	defer id.mu.Unlock()
	if time.Until(id.certExp) < certRotateLead {
		if err := id.rotateCertLocked(); err != nil {
			return nil, err
		}
	}
	c := id.cert
	return &c, nil
}

func (id *Identity) ServerTLSConfig(requireTrusted bool, alpn ...string) *tls.Config {
	if len(alpn) == 0 {
		alpn = []string{ALPNMesh}
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		NextProtos:       alpn,
		ClientAuth:       tls.RequireAnyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return id.getCertificate()
		},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			_, _, err := id.verifyPeerCerts(rawCerts, "", requireTrusted)
			return err
		},
	}
}

func (id *Identity) ClientTLSConfig(expectedPeerID string, requireTrusted bool, alpn ...string) *tls.Config {
	if len(alpn) == 0 {
		alpn = []string{ALPNMesh}
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
		NextProtos:         alpn,
		InsecureSkipVerify: true, // Verified strictly via VerifyPeerCertificate SPKI pinning below.
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return id.getCertificate()
		},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			_, _, err := id.verifyPeerCerts(rawCerts, expectedPeerID, requireTrusted)
			return err
		},
	}
}

func ExtractPeerFromConn(conn *tls.Conn) (peerID string, spkiHex string, err error) {
	st := conn.ConnectionState()
	if len(st.PeerCertificates) != 1 {
		return "", "", errors.New("expected exactly 1 peer certificate")
	}
	cert := st.PeerCertificates[0]
	pid, spki := PeerIDFromSPKI(cert.RawSubjectPublicKeyInfo)
	return pid, spki, nil
}

func (id *Identity) verifyPeerCerts(rawCerts [][]byte, expectedPeerID string, requireTrusted bool) (string, string, error) {
	if len(rawCerts) != 1 {
		return "", "", errors.New("peer must present exactly 1 certificate")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return "", "", fmt.Errorf("parse peer cert: %w", err)
	}
	now := time.Now().UTC()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return "", "", errors.New("peer certificate expired or not yet valid")
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return "", "", fmt.Errorf("peer certificate self-signature invalid: %w", err)
	}
	derivedID, spkiHex := PeerIDFromSPKI(cert.RawSubjectPublicKeyInfo)

	// Verify SAN URI matches derived PeerID in constant time.
	var sanMatch bool
	for _, u := range cert.URIs {
		if strings.HasPrefix(u.String(), peerURIPrefix) {
			got := strings.TrimPrefix(u.String(), peerURIPrefix)
			if subtle.ConstantTimeCompare([]byte(got), []byte(derivedID)) == 1 {
				sanMatch = true
				break
			}
		}
	}
	if !sanMatch {
		return "", "", errors.New("peer certificate SAN URI does not match SPKI PeerID")
	}
	if expectedPeerID != "" && subtle.ConstantTimeCompare([]byte(expectedPeerID), []byte(derivedID)) != 1 {
		return "", "", errors.New("peer ID mismatch")
	}
	if id.revoked != nil && id.revoked.IsRevoked(derivedID, spkiHex) {
		return "", "", errors.New("peer is revoked")
	}
	if requireTrusted {
		if id.trust == nil {
			return "", "", errors.New("trust store unavailable")
		}
		tp, ok := id.trust.Get(derivedID)
		if !ok {
			return "", "", errors.New("untrusted peer")
		}
		if subtle.ConstantTimeCompare([]byte(tp.SPKISHA256), []byte(spkiHex)) != 1 {
			return "", "", errors.New("peer SPKI pin mismatch")
		}
	}
	return derivedID, spkiHex, nil
}

// TrustStore persists trusted peers in peers.json.
type TrustStore struct {
	mu    sync.RWMutex
	path  string
	peers map[string]config.TrustedPeer
}

func LoadTrustStore(dataDir string) (*TrustStore, error) {
	ts := &TrustStore{
		path:  filepath.Join(dataDir, "peers.json"),
		peers: make(map[string]config.TrustedPeer),
	}
	raw, err := os.ReadFile(ts.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ts, nil
		}
		return nil, err
	}
	var list []config.TrustedPeer
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	for _, p := range list {
		if err := config.ValidateRole(p.Role); err != nil {
			p.Role = config.RoleClientOnly
		}
		ts.peers[p.PeerID] = p
	}
	return ts, nil
}

func (ts *TrustStore) List() []config.TrustedPeer {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	out := make([]config.TrustedPeer, 0, len(ts.peers))
	for _, p := range ts.peers {
		out = append(out, p)
	}
	return out
}

func (ts *TrustStore) Get(peerID string) (config.TrustedPeer, bool) {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	p, ok := ts.peers[peerID]
	return p, ok
}

func (ts *TrustStore) Upsert(p config.TrustedPeer) error {
	if err := config.ValidateRole(p.Role); err != nil {
		return err
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if p.AddedAt == "" {
		p.AddedAt = config.NowUTC()
	}
	p.LastSeenAt = config.NowUTC()
	ts.peers[p.PeerID] = p
	return ts.saveLocked()
}

func (ts *TrustStore) Remove(peerID string) error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	delete(ts.peers, peerID)
	return ts.saveLocked()
}

func (ts *TrustStore) saveLocked() error {
	list := make([]config.TrustedPeer, 0, len(ts.peers))
	for _, p := range ts.peers {
		list = append(list, p)
	}
	return config.WriteAtomicJSON(ts.path, list, 0o600)
}

// RevocationStore persists revoked PeerIDs & SPKI hashes in revoked.json.
type RevocationStore struct {
	mu      sync.RWMutex
	path    string
	byID    map[string]config.RevokedPeer
	bySPKI  map[string]config.RevokedPeer
}

func LoadRevocationStore(dataDir string) (*RevocationStore, error) {
	rs := &RevocationStore{
		path:   filepath.Join(dataDir, "revoked.json"),
		byID:   make(map[string]config.RevokedPeer),
		bySPKI: make(map[string]config.RevokedPeer),
	}
	raw, err := os.ReadFile(rs.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return rs, nil
		}
		return nil, err
	}
	var list []config.RevokedPeer
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	for _, r := range list {
		if r.PeerID != "" {
			rs.byID[r.PeerID] = r
		}
		if r.SPKISHA256 != "" {
			rs.bySPKI[r.SPKISHA256] = r
		}
	}
	return rs, nil
}

func (rs *RevocationStore) IsRevoked(peerID, spki string) bool {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	if _, ok := rs.byID[peerID]; ok {
		return true
	}
	if spki != "" {
		if _, ok := rs.bySPKI[spki]; ok {
			return true
		}
	}
	return false
}

func (rs *RevocationStore) Revoke(peerID, spki, reason string) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	entry := config.RevokedPeer{
		PeerID:     peerID,
		SPKISHA256: spki,
		Reason:     reason,
		RevokedAt:  config.NowUTC(),
	}
	if peerID != "" {
		rs.byID[peerID] = entry
	}
	if spki != "" {
		rs.bySPKI[spki] = entry
	}
	seen := make(map[string]struct{})
	list := make([]config.RevokedPeer, 0, len(rs.byID)+len(rs.bySPKI))
	for _, v := range rs.byID {
		seen[v.PeerID+"|"+v.SPKISHA256] = struct{}{}
		list = append(list, v)
	}
	for _, v := range rs.bySPKI {
		k := v.PeerID + "|" + v.SPKISHA256
		if _, ok := seen[k]; !ok {
			list = append(list, v)
		}
	}
	return config.WriteAtomicJSON(rs.path, list, 0o600)
}

func (rs *RevocationStore) List() []config.RevokedPeer {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	out := make([]config.RevokedPeer, 0, len(rs.byID))
	for _, v := range rs.byID {
		out = append(out, v)
	}
	return out
}

func writeFile0600(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if runtime.GOOS != "windows" {
		_ = f.Chmod(0o600)
	}
	return f.Close()
}
