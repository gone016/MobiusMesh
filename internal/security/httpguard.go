package security

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"golang.org/x/time/rate"
)

type HTTPGuardOptions struct {
	ExpectedPort    string
	BearerToken     string
	RequireBearer   bool
	AllowLAN        bool
	GatewayKeyHash  string // hex SHA-256 of API key when AllowLAN is true
	RatePerSecond   rate.Limit
	RateBurst       int
}

func GenerateTokenHex(bytesLen int) (string, error) {
	buf := make([]byte, bytesLen)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	defer ZeroBytes(buf)
	return hex.EncodeToString(buf), nil
}

// LoopbackGuardMiddleware defeats DNS Rebinding, CSRF, and brute-force abuse.
func LoopbackGuardMiddleware(opts HTTPGuardOptions, next http.Handler) http.Handler {
	var limiter *rate.Limiter
	if opts.RatePerSecond > 0 {
		burst := opts.RateBurst
		if burst < 1 {
			burst = 5
		}
		limiter = rate.NewLimiter(opts.RatePerSecond, burst)
	}
	var mu sync.Mutex

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limiter != nil {
			mu.Lock()
			ok := limiter.Allow()
			mu.Unlock()
			if !ok {
				http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
				return
			}
		}

		if !opts.AllowLAN || opts.GatewayKeyHash == "" {
			if !isAllowedLoopbackHost(r.Host, opts.ExpectedPort) {
				http.Error(w, "forbidden host", http.StatusForbidden)
				return
			}
		}

		if origin := r.Header.Get("Origin"); origin != "" {
			if !isAllowedLoopbackOrigin(origin, opts.ExpectedPort) {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
		}

		if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs == "cross-site" {
			http.Error(w, "cross-site request rejected", http.StatusForbidden)
			return
		}

		if opts.RequireBearer {
			got := extractBearer(r.Header.Get("Authorization"))
			if len(got) == 0 || subtle.ConstantTimeCompare([]byte(got), []byte(opts.BearerToken)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		} else if opts.AllowLAN && opts.GatewayKeyHash != "" {
			got := extractBearer(r.Header.Get("Authorization"))
			if got == "" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			sum := sha256.Sum256([]byte(got))
			gotHex := hex.EncodeToString(sum[:])
			if subtle.ConstantTimeCompare([]byte(gotHex), []byte(strings.ToLower(opts.GatewayKeyHash))) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func extractBearer(auth string) string {
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(auth[len(prefix):])
}

func isAllowedLoopbackHost(host, expectedPort string) bool {
	if host == "" || strings.Contains(host, "@") || strings.Contains(host, "..") {
		return false
	}
	// Reject trailing dot (DNS FQDN trick)
	if strings.HasSuffix(host, ".") {
		return false
	}
	if expectedPort == "" {
		return host == "127.0.0.1" || host == "localhost" || host == "[::1]"
	}
	allowed := []string{
		"127.0.0.1:" + expectedPort,
		"localhost:" + expectedPort,
		"[::1]:" + expectedPort,
	}
	for _, a := range allowed {
		if strings.EqualFold(host, a) {
			return true
		}
	}
	return false
}

func isAllowedLoopbackOrigin(origin, expectedPort string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return isAllowedLoopbackHost(u.Host, expectedPort)
}
