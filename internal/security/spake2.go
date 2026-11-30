package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"
	"time"

	"filippo.io/edwards25519"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

// RFC 9382 Section 4 Ed25519 M and N generator points (compressed 32-byte hex).
const (
	rfc9382MHex = "d048032c6ea0b6d697ddc2e86bda85a33adac920f1bf18e1b0c6d166a5cecdaf"
	rfc9382NHex = "d3bfb518f44f3430f29d0c92af503865a1ed3281dc69b35dd868ba85f886c4ab"
)

var (
	pointM *edwards25519.Point
	pointN *edwards25519.Point
)

func init() {
	var err error
	mBytes, _ := hex.DecodeString(rfc9382MHex)
	nBytes, _ := hex.DecodeString(rfc9382NHex)
	pointM, err = new(edwards25519.Point).SetBytes(mBytes)
	if err != nil {
		panic("invalid RFC 9382 M point: " + err.Error())
	}
	pointN, err = new(edwards25519.Point).SetBytes(nBytes)
	if err != nil {
		panic("invalid RFC 9382 N point: " + err.Error())
	}
}

type SPAKE2Side int

const (
	SideInitiator SPAKE2Side = iota
	SideResponder
)

type SPAKE2Session struct {
	side        SPAKE2Side
	w           *edwards25519.Scalar
	priv        *edwards25519.Scalar
	pubBytes    []byte
	tlsExporter []byte
	idA         []byte
	idB         []byte
}

func NewSPAKE2Session(side SPAKE2Side, code string, idA, idB, tlsExporter []byte) (*SPAKE2Session, error) {
	if len(code) < 6 {
		return nil, errors.New("pairing code too short")
	}
	// Derive w via memory-hard Argon2id with length-prefixed idA||idB salt to resist offline brute force.
	salt := make([]byte, 0, 24+len(idA)+len(idB))
	salt = append(salt, []byte("mobiusmesh-spake2-v1")...)
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(idA)))
	salt = append(salt, lb[:]...)
	salt = append(salt, idA...)
	binary.BigEndian.PutUint32(lb[:], uint32(len(idB)))
	salt = append(salt, lb[:]...)
	salt = append(salt, idB...)
	wWide := argon2.IDKey([]byte(code), salt, 2, 32*1024, 1, 64)
	w, err := new(edwards25519.Scalar).SetUniformBytes(wWide)
	ZeroBytes(wWide)
	if err != nil {
		return nil, err
	}

	var xWide [64]byte
	if _, err := rand.Read(xWide[:]); err != nil {
		return nil, err
	}
	x, err := new(edwards25519.Scalar).SetUniformBytes(xWide[:])
	ZeroBytes(xWide[:])
	if err != nil {
		return nil, err
	}

	// X = x*G + w*M (Initiator) or Y = y*G + w*N (Responder)
	xG := new(edwards25519.Point).ScalarBaseMult(x)
	blindBase := pointM
	if side == SideResponder {
		blindBase = pointN
	}
	wB := new(edwards25519.Point).ScalarMult(w, blindBase)
	pub := new(edwards25519.Point).Add(xG, wB)

	return &SPAKE2Session{
		side:        side,
		w:           w,
		priv:        x,
		pubBytes:    pub.Bytes(),
		tlsExporter: append([]byte(nil), tlsExporter...),
		idA:         append([]byte(nil), idA...),
		idB:         append([]byte(nil), idB...),
	}, nil
}

func (s *SPAKE2Session) PublicBytes() []byte {
	return append([]byte(nil), s.pubBytes...)
}

func (s *SPAKE2Session) Finish(peerPubBytes []byte) (confirmMine, confirmExpected []byte, err error) {
	if len(peerPubBytes) != 32 {
		return nil, nil, errors.New("invalid peer SPAKE2 share length")
	}
	peerPoint, err := new(edwards25519.Point).SetBytes(peerPubBytes)
	if err != nil {
		return nil, nil, errors.New("invalid peer SPAKE2 point")
	}
	// Subtract w*N (for Initiator) or w*M (for Responder)
	unblindBase := pointN
	if s.side == SideResponder {
		unblindBase = pointM
	}
	wB := new(edwards25519.Point).ScalarMult(s.w, unblindBase)
	rawPeer := new(edwards25519.Point).Subtract(peerPoint, wB)

	// Shared secret K = h * priv * rawPeer (multiply by cofactor h=8 via 3 doublings or SetCanonical? Multiply by 8)
	// Standard Ed25519 cofactor clearing: K = priv * (8 * rawPeer)
	var eightBytes [32]byte
	eightBytes[0] = 8
	eight, _ := new(edwards25519.Scalar).SetCanonicalBytes(eightBytes[:])
	kPoint := new(edwards25519.Point).ScalarMult(s.priv, new(edwards25519.Point).ScalarMult(eight, rawPeer))
	if kPoint.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return nil, nil, errors.New("degenerate SPAKE2 shared point")
	}

	var pA, pB []byte
	if s.side == SideInitiator {
		pA, pB = s.pubBytes, peerPubBytes
	} else {
		pA, pB = peerPubBytes, s.pubBytes
	}

	// Build length-prefixed transcript TT bound to tlsExporter.
	h := sha256.New()
	writeLP := func(b []byte) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
		h.Write(lenBuf[:])
		h.Write(b)
	}
	writeLP([]byte("mobiusmesh-spake2-v1"))
	writeLP(s.tlsExporter)
	writeLP(s.idA)
	writeLP(s.idB)
	writeLP(pA)
	writeLP(pB)
	writeLP(kPoint.Bytes())
	writeLP(s.w.Bytes())
	ttHash := h.Sum(nil)

	// Derive Ke || Ka using HKDF
	kdf := hkdf.New(sha256.New, ttHash, nil, []byte("ConfirmationKeys"))
	var okm [64]byte
	if _, err := io.ReadFull(kdf, okm[:]); err != nil {
		return nil, nil, err
	}
	defer ZeroBytes(okm[:])

	macA := hmac.New(sha256.New, okm[:32])
	macA.Write(pB)
	cA := macA.Sum(nil)

	macB := hmac.New(sha256.New, okm[32:])
	macB.Write(pA)
	cB := macB.Sum(nil)

	if s.side == SideInitiator {
		return cA, cB, nil
	}
	return cB, cA, nil
}

func VerifyConfirm(got, expected []byte) bool {
	return len(got) == len(expected) && subtle.ConstantTimeCompare(got, expected) == 1
}

// PairingManager enforces 6-digit code TTL, single active session, and anti-bruteforce lockouts.
type PairingManager struct {
	mu          sync.Mutex
	activeCode  string
	expiresAt   time.Time
	failures    map[string]failRecord
	maxAttempts int
	lockDur     time.Duration
	codeTTL     time.Duration
}

type failRecord struct {
	count       int
	lockedUntil time.Time
}

func NewPairingManager() *PairingManager {
	return &PairingManager{
		failures:    make(map[string]failRecord),
		maxAttempts: 5,
		lockDur:     30 * time.Minute,
		codeTTL:     10 * time.Minute,
	}
}

func (pm *PairingManager) GenerateCode() (string, time.Time, error) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	return pm.generateLocked()
}

// RegenerateCode issues a fresh code and clears existing lockouts to prevent lockout DoS.
func (pm *PairingManager) RegenerateCode() (string, time.Time, error) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	pm.failures = make(map[string]failRecord)
	return pm.generateLocked()
}

func (pm *PairingManager) generateLocked() (string, time.Time, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", time.Time{}, err
	}
	code := fmt.Sprintf("%06d", n.Int64())
	exp := time.Now().UTC().Add(pm.codeTTL)
	pm.activeCode = code
	pm.expiresAt = exp
	return code, exp, nil
}

func (pm *PairingManager) ActiveStatus() (active bool, expiresAt time.Time) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if pm.activeCode == "" || time.Now().UTC().After(pm.expiresAt) {
		pm.activeCode = ""
		return false, time.Time{}
	}
	return true, pm.expiresAt
}

// BeginAttempt checks if a pairing code is active and the source is not locked out.
func (pm *PairingManager) BeginAttempt(sourceKey string) (string, error) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	now := time.Now().UTC()
	if rec, ok := pm.failures[sourceKey]; ok && now.Before(rec.lockedUntil) {
		return "", errors.New("pairing failed")
	}
	if pm.activeCode == "" || now.After(pm.expiresAt) {
		pm.activeCode = ""
		return "", errors.New("pairing failed")
	}
	return pm.activeCode, nil
}

func (pm *PairingManager) RecordResult(sourceKey string, success bool) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if success {
		delete(pm.failures, sourceKey)
		// Single-use pairing code: consume on success.
		pm.activeCode = ""
		pm.expiresAt = time.Time{}
		return
	}
	rec := pm.failures[sourceKey]
	rec.count++
	if rec.count >= pm.maxAttempts {
		rec.lockedUntil = time.Now().UTC().Add(pm.lockDur)
		rec.count = 0
	}
	pm.failures[sourceKey] = rec
}
