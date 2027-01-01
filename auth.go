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
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pbkdf2Iterations         = 600_000
	minPBKDF2VerifyIter      = 100_000
	maxPBKDF2VerifyIter      = 2_000_000
	pbkdf2KeyLen             = 32
	pbkdf2Prefix             = "$pbkdf2-sha256$"
	authCacheMaxEntries      = 1024
	authCacheTTL             = 5 * time.Minute
	authNegCacheMaxEntries   = 2048
	authNegCacheTTL          = 15 * time.Second
	authVerifyMaxQueue       = 128
	authVerifyWaitLimit      = 10 * time.Second
	authMaxClientBuckets     = 16384
	authFailureWindow        = 30 * time.Second
	authMaxFailuresPerWindow = 8
	authPerIPVerifySlots     = 2
	authPerIPMaxWaiters      = 32
	authQueueFullRetrySecs   = 5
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
	prefix       RoutePrefix
	foldedPrefix RoutePrefix // prefix under foldPathForScopeMatch, for fail-closed matching
	creds        []basicAuthCredential
}

type cachedAuthSuccess struct {
	expiryNano int64
	user       string
}

type authClientState struct {
	waitSem         chan struct{}
	slotSem         chan struct{}
	mu              sync.Mutex
	failures        int
	windowResetNano int64
	lastSeenNano    int64
}

// AuthDecision describes the outcome of `BasicAuthGuard.AuthorizeIngress`.
type AuthDecision struct {
	Authorized      bool
	MatchedScope    bool
	TooManyRequests bool
	RetryAfterSecs  int
	User            string
}

// BasicAuthGuard enforces constant-time HTTP Basic Authentication across `/` or
// canonicalized `RoutePrefix` scopes (e.g. `/admin/=ops:$pbkdf2-sha256$...`), with
// per-client-IP failure throttling, short negative caching, and bounded global +
// per-IP PBKDF2 concurrency so a credential-stuffing flood from one IP cannot starve
// or lock out legitimate users from other IPs.
type BasicAuthGuard struct {
	scopes          []basicAuthScope
	hasLegacySHA256 bool
	queueSem        chan struct{}
	verifySem       chan struct{}

	mu       sync.RWMutex
	cache    map[[32]byte]cachedAuthSuccess // key = sha256(prefix + "\x00" + authHeader)
	negCache map[[32]byte]int64             // key = sha256(prefix + "\x00" + authHeader) -> expiryUnixNano

	ipMu      sync.Mutex
	ipBuckets map[string]*authClientState
}

// HasLegacySHA256 reports whether any configured credential still uses unsalted `sha256:`.
func (g *BasicAuthGuard) HasLegacySHA256() bool {
	return g != nil && g.hasLegacySHA256
}

// ParseBasicAuthGuard parses `"basic-auth"` rules of the form:
//   - `user:$pbkdf2-sha256$600000$<saltHex>$<dkHex>` (recommended, via `zerven hash-password`)
//   - `user:sha256:<64-char-hex>` (legacy unsalted fallback; logs a startup warning)
//   - `/admin/=user:$pbkdf2-sha256$...` (optional path-prefix scope)
//
// Error messages cite rule index, scope, and username only—never echoing raw secret material.
func ParseBasicAuthGuard(specs []string) (*BasicAuthGuard, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	byPrefix := make(map[string][]basicAuthCredential)
	prefixMap := make(map[string]RoutePrefix)
	var order []string
	hasLegacySHA := false

	for idx, raw := range specs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		rawPrefix := "/"
		credPart := s
		if strings.HasPrefix(s, "/") {
			eq := strings.IndexByte(s, '=')
			if eq <= 0 {
				return nil, fmt.Errorf("basic-auth rule #%d: path-scoped rule starting with '/' must have format '/prefix/=user:<hash>'", idx+1)
			}
			rawPrefix = s[:eq]
			credPart = s[eq+1:]
		}
		rp, pErr := ParseRoutePrefix(rawPrefix)
		if pErr != nil {
			return nil, fmt.Errorf("basic-auth rule #%d: %w", idx+1, pErr)
		}
		cred, err := parseOneBasicCredential(credPart)
		if err != nil {
			return nil, fmt.Errorf("basic-auth rule #%d (scope %q): %w", idx+1, rp.Clean(), err)
		}
		if !cred.isPBKDF2 {
			if !hasLegacySHA {
				log.Printf("security warning: basic-auth user %q uses unsalted 'sha256:' digest; migrate to salted PBKDF2 via 'zerven hash-password %s'", cred.user, cred.user)
			}
			hasLegacySHA = true
		}
		key := rp.Clean()
		if _, exists := byPrefix[key]; !exists {
			order = append(order, key)
			prefixMap[key] = rp
		}
		byPrefix[key] = append(byPrefix[key], cred)
	}
	if len(order) == 0 {
		return nil, nil
	}

	scopes := make([]basicAuthScope, 0, len(order))
	for _, key := range order {
		scopes = append(scopes, basicAuthScope{
			prefix:       prefixMap[key],
			foldedPrefix: RoutePrefix{clean: foldPathForScopeMatch(prefixMap[key].Clean())},
			creds:        byPrefix[key],
		})
	}
	SortByRoutePrefixDesc(scopes, func(sc basicAuthScope) RoutePrefix { return sc.prefix })

	return &BasicAuthGuard{
		scopes:          scopes,
		hasLegacySHA256: hasLegacySHA,
		queueSem:        make(chan struct{}, authVerifyMaxQueue),
		verifySem:       make(chan struct{}, 4),
		cache:           make(map[[32]byte]cachedAuthSuccess),
		negCache:        make(map[[32]byte]int64),
		ipBuckets:       make(map[string]*authClientState),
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
			return basicAuthCredential{}, fmt.Errorf("user %q: malformed $pbkdf2-sha256$<iter>$<saltHex>$<dkHex> hash", user)
		}
		var iter int
		if _, err := fmt.Sscanf(parts[0], "%d", &iter); err != nil || iter < minPBKDF2VerifyIter || iter > maxPBKDF2VerifyIter {
			return basicAuthCredential{}, fmt.Errorf("user %q: pbkdf2 iteration count must be between %d and %d", user, minPBKDF2VerifyIter, maxPBKDF2VerifyIter)
		}
		salt, err := hex.DecodeString(parts[1])
		if err != nil || len(salt) < 8 {
			return basicAuthCredential{}, fmt.Errorf("user %q: pbkdf2 salt must be at least 8 hex-encoded bytes", user)
		}
		dk, err := hex.DecodeString(parts[2])
		if err != nil || len(dk) != 32 {
			return basicAuthCredential{}, fmt.Errorf("user %q: pbkdf2 derived key must be 32 hex-encoded bytes (64 hex chars)", user)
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
			return basicAuthCredential{}, fmt.Errorf("user %q: sha256 digest must be 64 hex characters", user)
		}
		var exp [32]byte
		copy(exp[:], dk)
		return basicAuthCredential{
			user:     user,
			isPBKDF2: false,
			expected: exp,
		}, nil
	}

	return basicAuthCredential{}, fmt.Errorf("user %q: plaintext passwords are not permitted in config; generate a hash with 'zerven hash-password %s'", user, user)
}

func (g *BasicAuthGuard) clientState(clientIP string, nowNano int64) *authClientState {
	if clientIP == "" {
		clientIP = "_"
	}
	g.ipMu.Lock()
	defer g.ipMu.Unlock()

	if st, ok := g.ipBuckets[clientIP]; ok {
		st.mu.Lock()
		st.lastSeenNano = nowNano
		st.mu.Unlock()
		return st
	}

	if len(g.ipBuckets) >= authMaxClientBuckets {
		staleCutoff := nowNano - int64(2*authFailureWindow)
		var oldestKey string
		var oldestSeen int64
		evicted := 0
		for k, v := range g.ipBuckets {
			v.mu.Lock()
			seen := v.lastSeenNano
			idle := len(v.waitSem) == 0 && len(v.slotSem) == 0
			v.mu.Unlock()
			if !idle {
				continue
			}
			if seen < staleCutoff {
				delete(g.ipBuckets, k)
				evicted++
				if evicted >= 256 {
					break
				}
			} else if oldestKey == "" || seen < oldestSeen {
				oldestKey = k
				oldestSeen = seen
			}
		}
		if len(g.ipBuckets) >= authMaxClientBuckets && oldestKey != "" {
			delete(g.ipBuckets, oldestKey)
		}
	}

	st := &authClientState{
		waitSem:      make(chan struct{}, authPerIPMaxWaiters),
		slotSem:      make(chan struct{}, authPerIPVerifySlots),
		lastSeenNano: nowNano,
	}
	g.ipBuckets[clientIP] = st
	return st
}

func (st *authClientState) checkFailureBudget(nowNano int64) (allowed bool, retrySecs int) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.lastSeenNano = nowNano
	if nowNano >= st.windowResetNano {
		st.failures = 0
		st.windowResetNano = nowNano + int64(authFailureWindow)
	}
	if st.failures >= authMaxFailuresPerWindow {
		rem := time.Duration(st.windowResetNano - nowNano)
		secs := int((rem + time.Second - 1) / time.Second)
		if secs < 1 {
			secs = 1
		}
		return false, secs
	}
	return true, 0
}

func (st *authClientState) recordFailure(nowNano int64) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.lastSeenNano = nowNano
	if nowNano >= st.windowResetNano {
		st.failures = 0
		st.windowResetNano = nowNano + int64(authFailureWindow)
	}
	st.failures++
}

func (st *authClientState) resetFailures(nowNano int64) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.lastSeenNano = nowNano
	st.failures = 0
}

// Authorize returns `true` when `r` is authorized for `r.URL.Path`.
func (g *BasicAuthGuard) Authorize(r *http.Request) bool {
	if r == nil {
		return false
	}
	return g.AuthorizePath(r, r.URL.Path)
}

// AuthorizePath canonicalizes `checkPath` (failing closed on malformed paths) and delegates to AuthorizeCanonical.
func (g *BasicAuthGuard) AuthorizePath(r *http.Request, checkPath string) bool {
	if g == nil {
		return true
	}
	cp, err := ParseCanonicalPath(checkPath, "")
	if err != nil {
		return false
	}
	ok, _ := g.AuthorizeCanonical(r, cp)
	return ok
}

// AuthorizeCanonical verifies `r`'s Basic Auth header against canonical path `cp`.
func (g *BasicAuthGuard) AuthorizeCanonical(r *http.Request, cp CanonicalPath) (authorized bool, matchedScope bool) {
	var ip string
	if r != nil {
		ip = peerHostFromRemoteAddr(r.RemoteAddr)
	}
	res := g.AuthorizeIngress(r, cp, ip)
	return res.Authorized, res.MatchedScope
}

// AuthorizeIngress verifies `r`'s Basic Auth header against canonical path `cp`
// using the canonical `clientIP` resolved by `IngressGate`.
func (g *BasicAuthGuard) AuthorizeIngress(r *http.Request, cp CanonicalPath, clientIP string) AuthDecision {
	if g == nil {
		return AuthDecision{Authorized: true}
	}
	if r == nil {
		return AuthDecision{MatchedScope: true}
	}
	// A scope also matches when the path only differs from it by spellings that a
	// proxied backend or filesystem may treat as equal (`;params`, `..;`, letter case),
	// so `/api/admin;x/users` or `/API/Admin/users` cannot slip past `/api/admin/`.
	folded := CanonicalPath{clean: foldPathForScopeMatch(cp.Clean())}
	var matched *basicAuthScope
	for i := range g.scopes {
		if g.scopes[i].prefix.Matches(cp) || g.scopes[i].foldedPrefix.Matches(folded) {
			matched = &g.scopes[i]
			break
		}
	}
	if matched == nil {
		return AuthDecision{Authorized: true}
	}

	authHdr := r.Header.Get("Authorization")
	if authHdr == "" {
		return AuthDecision{MatchedScope: true}
	}

	cacheKey := sha256.Sum256([]byte(matched.prefix.Clean() + "\x00" + authHdr))
	nowNano := time.Now().UnixNano()
	g.mu.RLock()
	posEntry, posHit := g.cache[cacheKey]
	negExpiry, negHit := g.negCache[cacheKey]
	g.mu.RUnlock()
	if posHit && nowNano < posEntry.expiryNano {
		return AuthDecision{Authorized: true, MatchedScope: true, User: posEntry.user}
	}

	ipState := g.clientState(clientIP, nowNano)
	if ok, retrySecs := ipState.checkFailureBudget(nowNano); !ok {
		return AuthDecision{MatchedScope: true, TooManyRequests: true, RetryAfterSecs: retrySecs}
	}
	if negHit && nowNano < negExpiry {
		ipState.recordFailure(nowNano)
		return AuthDecision{MatchedScope: true}
	}

	user, pass, ok := r.BasicAuth()
	if !ok {
		ipState.recordFailure(nowNano)
		return AuthDecision{MatchedScope: true}
	}

	// Bound per-client-IP queued & concurrent uncached PBKDF2 work so a single flooding IP
	// can never monopolize all global `verifySem` CPU cores or fill `queueSem`.
	select {
	case ipState.waitSem <- struct{}{}:
		defer func() { <-ipState.waitSem }()
	default:
		return AuthDecision{MatchedScope: true, TooManyRequests: true, RetryAfterSecs: authQueueFullRetrySecs}
	}

	waitTimer := time.NewTimer(authVerifyWaitLimit)
	defer waitTimer.Stop()

	select {
	case ipState.slotSem <- struct{}{}:
		defer func() { <-ipState.slotSem }()
	case <-waitTimer.C:
		return AuthDecision{MatchedScope: true, TooManyRequests: true, RetryAfterSecs: authQueueFullRetrySecs}
	case <-r.Context().Done():
		return AuthDecision{MatchedScope: true}
	}

	// Re-check caches and per-IP failure budget after acquiring the per-IP slot so parallel
	// browser asset loads share the first verification while an attacking IP aborts immediately
	// once its earlier attempts exceed `authMaxFailuresPerWindow`.
	nowNano = time.Now().UnixNano()
	g.mu.RLock()
	posEntry, posHit = g.cache[cacheKey]
	negExpiry, negHit = g.negCache[cacheKey]
	g.mu.RUnlock()
	if posHit && nowNano < posEntry.expiryNano {
		return AuthDecision{Authorized: true, MatchedScope: true, User: posEntry.user}
	}
	if ok, retrySecs := ipState.checkFailureBudget(nowNano); !ok {
		return AuthDecision{MatchedScope: true, TooManyRequests: true, RetryAfterSecs: retrySecs}
	}
	if negHit && nowNano < negExpiry {
		ipState.recordFailure(nowNano)
		return AuthDecision{MatchedScope: true}
	}

	// Global queue cap returns 429 Retry-After (not 401) so browsers do not discard valid credentials.
	select {
	case g.queueSem <- struct{}{}:
		defer func() { <-g.queueSem }()
	default:
		return AuthDecision{MatchedScope: true, TooManyRequests: true, RetryAfterSecs: authQueueFullRetrySecs}
	}

	select {
	case g.verifySem <- struct{}{}:
		defer func() { <-g.verifySem }()
	case <-waitTimer.C:
		return AuthDecision{MatchedScope: true, TooManyRequests: true, RetryAfterSecs: authQueueFullRetrySecs}
	case <-r.Context().Done():
		return AuthDecision{MatchedScope: true}
	}

	nowNano = time.Now().UnixNano()
	g.mu.RLock()
	posEntry, posHit = g.cache[cacheKey]
	negExpiry, negHit = g.negCache[cacheKey]
	g.mu.RUnlock()
	if posHit && nowNano < posEntry.expiryNano {
		return AuthDecision{Authorized: true, MatchedScope: true, User: posEntry.user}
	}
	if negHit && nowNano < negExpiry {
		ipState.recordFailure(nowNano)
		return AuthDecision{MatchedScope: true}
	}

	valid := false
	matchedUser := ""
	for _, cred := range matched.creds {
		if cred.verify(user, pass) {
			valid = true
			matchedUser = cred.user
		}
	}
	nowNano = time.Now().UnixNano()
	if !valid {
		ipState.recordFailure(nowNano)
		g.mu.Lock()
		if len(g.negCache) >= authNegCacheMaxEntries {
			clear(g.negCache)
		}
		g.negCache[cacheKey] = nowNano + int64(authNegCacheTTL)
		g.mu.Unlock()
		return AuthDecision{MatchedScope: true}
	}

	ipState.resetFailures(nowNano)
	g.mu.Lock()
	if len(g.cache) >= authCacheMaxEntries {
		clear(g.cache)
	}
	g.cache[cacheKey] = cachedAuthSuccess{
		expiryNano: nowNano + int64(authCacheTTL),
		user:       matchedUser,
	}
	g.mu.Unlock()
	return AuthDecision{Authorized: true, MatchedScope: true, User: matchedUser}
}

func writeBasicAuthChallenge(w http.ResponseWriter, r *http.Request, enableCORS bool) {
	setSecurityHeaders(w.Header(), r, enableCORS)
	w.Header().Set("WWW-Authenticate", `Basic realm="zerven", charset="UTF-8"`)
	w.Header().Set("Cache-Control", "no-store")
	setNote(w, "401-basic-auth")
	http.Error(w, "401 unauthorized", http.StatusUnauthorized)
}

func writeBasicAuthRateLimited(w http.ResponseWriter, r *http.Request, enableCORS bool, retryAfter int) {
	if retryAfter < 1 {
		retryAfter = 1
	}
	setSecurityHeaders(w.Header(), r, enableCORS)
	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	w.Header().Set("Cache-Control", "no-store")
	setNote(w, "429-auth-throttle")
	http.Error(w, "429 too many authentication attempts", http.StatusTooManyRequests)
}
