package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	pbkdf2Iterations    = 600_000
	minPBKDF2VerifyIter = 100_000
	maxPBKDF2VerifyIter = 2_000_000
	pbkdf2KeyLen        = 32
	pbkdf2Prefix        = "$pbkdf2-sha256$"
	authCacheMaxEntries = 1024
	authCacheTTL        = 5 * time.Minute
	authVerifyMaxQueue  = 128
	authVerifyWaitLimit = 10 * time.Second
)

// pbkdf2SHA256 implements RFC 2898 / RFC 8018 PBKDF2-HMAC-SHA256 in 100% pure Go
// stdlib (`crypto/hmac` + `crypto/sha256`), requiring zero external crypto modules.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen

	var blockBuf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	t := make([]byte, hashLen)

	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		_, _ = prf.Write(salt)
		binary.BigEndian.PutUint32(blockBuf[:], uint32(block))
		_, _ = prf.Write(blockBuf[:])
		u = prf.Sum(u[:0])
		copy(t, u)

		for i := 2; i <= iter; i++ {
			prf.Reset()
			_, _ = prf.Write(u)
			u = prf.Sum(u[:0])
			for x := 0; x < hashLen; x++ {
				t[x] ^= u[x]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

// HashBasicAuthPassword generates a salted 600,000-iteration PBKDF2-HMAC-SHA256
// credential entry (`user:$pbkdf2-sha256$600000$<saltHex>$<dkHex>`, matching
// current OWASP PBKDF2-HMAC-SHA256 work-factor guidance) suitable for `"basic-auth"`
// in `zerven.json` or `-basic-auth` on the CLI.
func HashBasicAuthPassword(username, password string) (string, error) {
	username = strings.TrimSpace(username)
	if username == "" || strings.Contains(username, ":") {
		return "", errors.New("basic-auth username must be non-empty and must not contain ':'")
	}
	if password == "" {
		return "", errors.New("basic-auth password must not be empty")
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", fmt.Errorf("generate random salt: %w", err)
	}
	dk := pbkdf2SHA256([]byte(password), salt[:], pbkdf2Iterations, pbkdf2KeyLen)
	return fmt.Sprintf("%s:%s%d$%s$%s",
		username, pbkdf2Prefix, pbkdf2Iterations,
		hex.EncodeToString(salt[:]), hex.EncodeToString(dk)), nil
}

type basicAuthCredential struct {
	user     string
	isPBKDF2 bool
	iter     int
	salt     []byte
	expected [32]byte
}

func (c basicAuthCredential) verify(user, pass string) bool {
	uHash := sha256.Sum256([]byte(user))
	wantUHash := sha256.Sum256([]byte(c.user))
	userOK := subtle.ConstantTimeCompare(uHash[:], wantUHash[:]) == 1

	var got [32]byte
	if c.isPBKDF2 {
		dk := pbkdf2SHA256([]byte(pass), c.salt, c.iter, 32)
		copy(got[:], dk)
	} else {
		got = sha256.Sum256([]byte(pass))
	}
	passOK := subtle.ConstantTimeCompare(got[:], c.expected[:]) == 1
	return userOK && passOK
}

type basicAuthScope struct {
	prefix string
	creds  []basicAuthCredential
}

// BasicAuthGuard enforces constant-time HTTP Basic Authentication across `/` or
// specific URL path prefixes (e.g. `/admin/=ops:$pbkdf2-sha256$...`), with a
// bounded concurrency gate on uncached PBKDF2 verifications to bound CPU use
// under unauthenticated credential-stuffing bursts.
type BasicAuthGuard struct {
	scopes    []basicAuthScope
	queueSem  chan struct{}
	verifySem chan struct{}

	mu    sync.RWMutex
	cache map[[32]byte]int64 // key = sha256(prefix + "\x00" + authHeader) -> expiryUnixNano
}

// ParseBasicAuthGuard parses `"basic-auth"` rules of the form:
//   - `user:$pbkdf2-sha256$600000$<saltHex>$<dkHex>` (recommended, via `zerven hash-password`)
//   - `user:sha256:<64-char-hex>` (legacy unsalted fallback; logs a startup warning)
//   - `/admin/=user:$pbkdf2-sha256$...` (optional path-prefix scope)
func ParseBasicAuthGuard(specs []string) (*BasicAuthGuard, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	byPrefix := make(map[string][]basicAuthCredential)
	var order []string
	warnedLegacySHA := false

	for _, raw := range specs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		prefix := "/"
		credPart := s
		if strings.HasPrefix(s, "/") {
			eq := strings.IndexByte(s, '=')
			if eq <= 0 {
				return nil, fmt.Errorf("basic-auth rule %q starting with '/' must have format '/prefix/=user:<hash>'", raw)
			}
			prefix = s[:eq]
			credPart = s[eq+1:]
		}
		cred, err := parseOneBasicCredential(credPart)
		if err != nil {
			return nil, fmt.Errorf("basic-auth rule %q: %w", raw, err)
		}
		if !cred.isPBKDF2 && !warnedLegacySHA {
			warnedLegacySHA = true
			log.Printf("security warning: basic-auth user %q uses unsalted 'sha256:' digest; migrate to salted PBKDF2 via 'zerven hash-password %s'", cred.user, cred.user)
		}
		if _, exists := byPrefix[prefix]; !exists {
			order = append(order, prefix)
		}
		byPrefix[prefix] = append(byPrefix[prefix], cred)
	}
	if len(order) == 0 {
		return nil, nil
	}

	// Match longest (most specific) path prefix first.
	scopes := make([]basicAuthScope, 0, len(order))
	for _, p := range order {
		scopes = append(scopes, basicAuthScope{prefix: p, creds: byPrefix[p]})
	}
	for i := 0; i < len(scopes); i++ {
		for j := i + 1; j < len(scopes); j++ {
			if len(scopes[j].prefix) > len(scopes[i].prefix) {
				scopes[i], scopes[j] = scopes[j], scopes[i]
			}
		}
	}
	return &BasicAuthGuard{
		scopes:    scopes,
		queueSem:  make(chan struct{}, authVerifyMaxQueue),
		verifySem: make(chan struct{}, 4),
		cache:     make(map[[32]byte]int64),
	}, nil
}

func parseOneBasicCredential(spec string) (basicAuthCredential, error) {
	colon := strings.IndexByte(spec, ':')
	if colon <= 0 {
		return basicAuthCredential{}, errors.New("expected 'user:<hash>'")
	}
	user := strings.TrimSpace(spec[:colon])
	rhs := strings.TrimSpace(spec[colon+1:])
	if user == "" {
		return basicAuthCredential{}, errors.New("empty username")
	}

	if strings.HasPrefix(rhs, pbkdf2Prefix) {
		parts := strings.Split(strings.TrimPrefix(rhs, pbkdf2Prefix), "$")
		if len(parts) != 3 {
			return basicAuthCredential{}, errors.New("malformed $pbkdf2-sha256$<iter>$<saltHex>$<dkHex> hash")
		}
		var iter int
		if _, err := fmt.Sscanf(parts[0], "%d", &iter); err != nil || iter < minPBKDF2VerifyIter || iter > maxPBKDF2VerifyIter {
			return basicAuthCredential{}, fmt.Errorf("pbkdf2 iteration count must be between %d and %d", minPBKDF2VerifyIter, maxPBKDF2VerifyIter)
		}
		salt, err := hex.DecodeString(parts[1])
		if err != nil || len(salt) < 8 {
			return basicAuthCredential{}, errors.New("pbkdf2 salt must be at least 8 hex-encoded bytes")
		}
		dk, err := hex.DecodeString(parts[2])
		if err != nil || len(dk) != 32 {
			return basicAuthCredential{}, errors.New("pbkdf2 derived key must be 32 hex-encoded bytes (64 hex chars)")
		}
		var exp [32]byte
		copy(exp[:], dk)
		return basicAuthCredential{
			user:     user,
			isPBKDF2: true,
			iter:     iter,
			salt:     salt,
			expected: exp,
		}, nil
	}

	if strings.HasPrefix(rhs, "sha256:") {
		hexPart := strings.TrimPrefix(rhs, "sha256:")
		dk, err := hex.DecodeString(hexPart)
		if err != nil || len(dk) != 32 {
			return basicAuthCredential{}, errors.New("sha256 digest must be 64 hex characters")
		}
		var exp [32]byte
		copy(exp[:], dk)
		return basicAuthCredential{
			user:     user,
			isPBKDF2: false,
			expected: exp,
		}, nil
	}

	return basicAuthCredential{}, errors.New("plaintext passwords are not permitted in config; generate a hash with 'zerven hash-password <user>'")
}

func scopeMatchesPath(prefix, reqPath string) bool {
	if prefix == "/" {
		return true
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(reqPath, prefix) || reqPath+"/" == prefix
	}
	return reqPath == prefix || strings.HasPrefix(reqPath, prefix+"/")
}

// Authorize returns `true` when `r` is authorized for `r.URL.Path`.
func (g *BasicAuthGuard) Authorize(r *http.Request) bool {
	if r == nil {
		return false
	}
	return g.AuthorizePath(r, r.URL.Path)
}

// AuthorizePath verifies `r`'s Basic Auth header against `checkPath` (used both
// before URL rewrites and again against the post-rewrite destination path so a
// public URL or `/healthz` rule can never rewrite into a protected scope unchecked).
func (g *BasicAuthGuard) AuthorizePath(r *http.Request, checkPath string) bool {
	if g == nil {
		return true
	}
	if checkPath == "" {
		checkPath = "/"
	}
	var matched *basicAuthScope
	for i := range g.scopes {
		if scopeMatchesPath(g.scopes[i].prefix, checkPath) {
			matched = &g.scopes[i]
			break
		}
	}
	if matched == nil {
		return true
	}

	authHdr := r.Header.Get("Authorization")
	if authHdr == "" {
		return false
	}

	cacheKey := sha256.Sum256([]byte(matched.prefix + "\x00" + authHdr))
	nowNano := time.Now().UnixNano()
	g.mu.RLock()
	expNano, hit := g.cache[cacheKey]
	g.mu.RUnlock()
	if hit && nowNano < expNano {
		return true
	}

	user, pass, ok := r.BasicAuth()
	if !ok {
		return false
	}

	// Hard cap on queued uncached verifications so credential-stuffing floods fail closed immediately without unbounded goroutine buildup.
	select {
	case g.queueSem <- struct{}{}:
		defer func() { <-g.queueSem }()
	default:
		return false
	}

	// Gate concurrent uncached PBKDF2 evaluations and re-check cache once acquired so parallel browser asset loads share the first verification.
	waitTimer := time.NewTimer(authVerifyWaitLimit)
	defer waitTimer.Stop()
	select {
	case g.verifySem <- struct{}{}:
		defer func() { <-g.verifySem }()
	case <-waitTimer.C:
		return false
	case <-r.Context().Done():
		return false
	}

	nowNano = time.Now().UnixNano()
	g.mu.RLock()
	expNano, hit = g.cache[cacheKey]
	g.mu.RUnlock()
	if hit && nowNano < expNano {
		return true
	}

	authorized := false
	for _, cred := range matched.creds {
		if cred.verify(user, pass) {
			authorized = true
		}
	}
	if !authorized {
		return false
	}

	g.mu.Lock()
	if len(g.cache) >= authCacheMaxEntries {
		clear(g.cache)
	}
	g.cache[cacheKey] = nowNano + int64(authCacheTTL)
	g.mu.Unlock()
	return true
}

func writeBasicAuthChallenge(w http.ResponseWriter, r *http.Request, enableCORS bool) {
	setSecurityHeaders(w.Header(), r, enableCORS)
	w.Header().Set("WWW-Authenticate", `Basic realm="zerven", charset="UTF-8"`)
	w.Header().Set("Cache-Control", "no-store")
	setNote(w, "401-basic-auth")
	http.Error(w, "401 unauthorized", http.StatusUnauthorized)
}
