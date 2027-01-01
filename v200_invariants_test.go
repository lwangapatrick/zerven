package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestV200Observation1CanonicalPathAndPrefixBoundaryParity(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "<h1>Public SPA</h1>")
	writeTestFile(t, root, "admin/secret.txt", "CROWN-JEWEL-SECRET")
	writeTestFile(t, root, "assets/bundle.js", "console.log('immutable');")

	cred, err := HashBasicAuthPassword("ops", "v2-declare-once-pw")
	if err != nil {
		t.Fatal(err)
	}

	var adminAPIHits atomic.Int64
	var lastAdminAuthHeader, lastPublicAuthHeader string
	adminUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		adminAPIHits.Add(1)
		lastAdminAuthHeader = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, "admin-api:"+r.URL.Path)
	}))
	defer adminUpstream.Close()

	publicUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastPublicAuthHeader = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, "public-fallback:"+r.URL.Path)
	}))
	defer publicUpstream.Close()

	// Intentionally declare `/` BEFORE `/api` in ProxyRules and use uncanonicalized
	// `/admin//=` and `/assets//` prefixes to verify longest-prefix sorting & canonicalization.
	rt, err := NewServerRuntime(Config{
		RootDir:           root,
		SPAMode:           true,
		Quiet:             true,
		ImmutablePrefixes: []string{"/assets//"},
		BasicAuthSpecs: []string{
			"/admin//=" + cred,
			"/api=" + cred,
		},
		ProxyRules: []string{
			"/public-api=" + publicUpstream.URL,
			"/api=" + adminUpstream.URL,
		},
	})
	if err != nil {
		t.Fatalf("NewServerRuntime: %v", err)
	}
	defer rt.Close()

	// 1. Uncanonicalized `//` and `/./` variants MUST hit `/admin` Basic Auth (401 unauthenticated, 200 authenticated).
	for _, variant := range []string{
		"/admin/secret.txt",
		"//admin/secret.txt",
		"///admin///secret.txt",
		"/./admin/secret.txt",
		"/%2e/admin/secret.txt",
		"/admin/./secret.txt",
	} {
		reqUnauth := httptest.NewRequest(http.MethodGet, "http://example.com"+variant, nil)
		recUnauth := httptest.NewRecorder()
		rt.Handler.ServeHTTP(recUnauth, reqUnauth)
		if recUnauth.Code != http.StatusUnauthorized || strings.Contains(recUnauth.Body.String(), "CROWN-JEWEL-SECRET") {
			t.Fatalf("unauthenticated %q bypassed Basic Auth! code=%d body=%q", variant, recUnauth.Code, recUnauth.Body.String())
		}

		reqAuth := httptest.NewRequest(http.MethodGet, "http://example.com"+variant, nil)
		reqAuth.SetBasicAuth("ops", "v2-declare-once-pw")
		recAuth := httptest.NewRecorder()
		rt.Handler.ServeHTTP(recAuth, reqAuth)
		if recAuth.Code != http.StatusOK || strings.TrimSpace(recAuth.Body.String()) != "CROWN-JEWEL-SECRET" {
			t.Fatalf("authenticated %q failed: code=%d body=%q", variant, recAuth.Code, recAuth.Body.String())
		}
	}

	// 2. Encoded separators (`%2F`, `%5C`) and mixed/double/triple-encoded `..` MUST fail closed with 400 at ingress!
	for _, bad := range []string{
		"/%2fadmin/secret.txt",
		"/%2Fadmin/secret.txt",
		"/api%2fusers",
		"/%5cadmin/secret.txt",
		"/%252e.%252fadmin/secret.txt",
		"/%25252e%25252e/admin/secret.txt",
	} {
		reqBad := httptest.NewRequest(http.MethodGet, "http://example.com"+bad, nil)
		recBad := httptest.NewRecorder()
		rt.Handler.ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("encoded separator/traversal %q = %d, want 400 Bad Request", bad, recBad.Code)
		}
	}

	// 3. Segment-boundary parity: `/apixyz` MUST NOT match `-proxy /api=` (zero auth/proxy disagreement!).
	recApixyz := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recApixyz, httptest.NewRequest(http.MethodGet, "http://example.com/apixyz", nil))
	if adminAPIHits.Load() != 0 || recApixyz.Code != http.StatusOK || !strings.Contains(recApixyz.Body.String(), "Public SPA") {
		t.Fatalf("/apixyz leaked into /api proxy pool! hits=%d code=%d body=%q", adminAPIHits.Load(), recApixyz.Code, recApixyz.Body.String())
	}

	// 4. Authenticated `/api/users` consumes & strips Basic Auth before proxying upstream,
	// whereas unguarded `/public-api/items` preserves `Authorization: Bearer <jwt>`!
	reqAPI := httptest.NewRequest(http.MethodGet, "http://example.com//api//users", nil)
	reqAPI.SetBasicAuth("ops", "v2-declare-once-pw")
	recAPI := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recAPI, reqAPI)
	if recAPI.Code != http.StatusOK || recAPI.Body.String() != "admin-api:/api/users" {
		t.Fatalf("authenticated //api//users = %d %q", recAPI.Code, recAPI.Body.String())
	}
	if lastAdminAuthHeader != "" {
		t.Fatalf("consumed edge Basic Auth header leaked to upstream backend: %q", lastAdminAuthHeader)
	}

	reqBearer := httptest.NewRequest(http.MethodGet, "http://example.com/public-api/items", nil)
	reqBearer.Header.Set("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.jwt")
	recBearer := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recBearer, reqBearer)
	if recBearer.Code != http.StatusOK || lastPublicAuthHeader != "Bearer eyJhbGciOiJIUzI1NiJ9.jwt" {
		t.Fatalf("unguarded route dropped Bearer token: code=%d auth=%q", recBearer.Code, lastPublicAuthHeader)
	}

	// 5. Canonicalized `/assets//` immutable prefix matches `/assets/bundle.js`.
	recImm := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recImm, httptest.NewRequest(http.MethodGet, "http://example.com/assets/bundle.js", nil))
	if !strings.Contains(recImm.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("canonicalized /assets// prefix failed to apply immutable Cache-Control: %q", recImm.Header().Get("Cache-Control"))
	}
}

func TestV200Observation2OpenRedirectBlockQueryRewriteAndRedirectLogRedaction(t *testing.T) {
	var logBuf bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logBuf)

	var seenQuery, seenPath string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		seenQuery = r.URL.RawQuery
		_, _ = io.WriteString(w, "ok")
	}))
	defer api.Close()

	root := t.TempDir()
	writeTestFile(t, root, "index.html", "<h1>Home</h1>")

	rt, err := NewServerRuntime(Config{
		RootDir:   root,
		LogFormat: "json",
		RewriteSpecs: []string{
			`^/go/(.*)$=/$1:301`,
			`^/fast-search$=/api/search?mode=fast`,
		},
		ProxyRules: []string{"/api/=" + api.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// 1. Capture-group open redirect (`^/go/(.*)$=/$1:301` with `/go/%2fevil.com` or rule producing `//evil.com`) MUST be blocked!
	rtOpen, err := NewServerRuntime(Config{
		RootDir:      root,
		Quiet:        true,
		RewriteSpecs: []string{`^/jump/(.*)$=//$1:302`},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtOpen.Close()

	recOpen := httptest.NewRecorder()
	rtOpen.Handler.ServeHTTP(recOpen, httptest.NewRequest(http.MethodGet, "http://example.com/jump/evil.com", nil))
	if recOpen.Code != http.StatusBadRequest || strings.Contains(recOpen.Header().Get("Location"), "evil.com") {
		t.Fatalf("protocol-relative open redirect was not blocked! code=%d loc=%q", recOpen.Code, recOpen.Header().Get("Location"))
	}

	// 2. Valid redirect preserves query in `Location` header while NEVER logging `?code=OAUTH_SECRET` to stderr!
	logBuf.Reset()
	recRedir := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recRedir, httptest.NewRequest(http.MethodGet, "http://example.com/go/callback?code=SUPER_SECRET_OAUTH_CODE", nil))
	if recRedir.Code != http.StatusMovedPermanently || recRedir.Header().Get("Location") != "/callback?code=SUPER_SECRET_OAUTH_CODE" {
		t.Fatalf("redirect failed: code=%d loc=%q", recRedir.Code, recRedir.Header().Get("Location"))
	}
	if strings.Contains(logBuf.String(), "SUPER_SECRET_OAUTH_CODE") {
		t.Fatalf("redirect access log leaked raw query secret: %s", logBuf.String())
	}

	// 3. Internal rewrite with `?mode=fast` splits query cleanly rather than putting `?` into `r.URL.Path`!
	recSearch := httptest.NewRecorder()
	rt.Handler.ServeHTTP(recSearch, httptest.NewRequest(http.MethodGet, "http://example.com/fast-search?q=zerven", nil))
	if recSearch.Code != http.StatusOK || seenPath != "/api/search" || seenQuery != "mode=fast&q=zerven" {
		t.Fatalf("internal query rewrite corrupted path/query: code=%d path=%q query=%q", recSearch.Code, seenPath, seenQuery)
	}
}

func TestV200Observation3ClientIdentityMultiXFFAndDefault10MiBCap(t *testing.T) {
	// 1. Fail-closed CIDR validation rejects non-zero host bits and /0 catch-alls!
	for _, badCIDR := range []string{"10.0.0.5/8", "0.0.0.0/0", "::/0"} {
		if _, err := ParseTrustedProxyNets([]string{badCIDR}); err == nil {
			t.Fatalf("expected ParseTrustedProxyNets(%q) to fail closed", badCIDR)
		}
	}

	var gotRealIP, gotXFF, gotOrigURL, gotRewriteURL, gotForwarded string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRealIP = r.Header.Get("X-Real-IP")
		gotXFF = r.Header.Get("X-Forwarded-For")
		gotOrigURL = r.Header.Get("X-Original-URL")
		gotRewriteURL = r.Header.Get("X-Rewrite-URL")
		gotForwarded = r.Header.Get("Forwarded")
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	root := t.TempDir()
	writeTestFile(t, root, "index.html", "<h1>App</h1>")

	// Omit MaxBodyBytes so the v2.0.0 secure-by-default 10 MiB proxy body cap is active.
	rt, err := NewServerRuntime(Config{
		RootDir:        root,
		Quiet:          true,
		TrustedProxies: []string{"10.0.0.0/8"},
		ProxyRules:     []string{"/api/=" + upstream.URL},
		RatePerSec:     1,
		RateBurst:      1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// 2. Multi-header X-Forwarded-For + Azure `ip:port` + AWS ALB spoofed `X-Real-IP: 127.0.0.1` + `X-Original-URL` smuggling:
	// First line is attacker-forged `1.1.1.1`, second line is ALB-appended real client `198.51.100.44:54321`.
	makeALBReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/api/orders", nil)
		req.RemoteAddr = "10.1.2.3:40000"
		req.Header.Add("X-Forwarded-For", "1.1.1.1")
		req.Header.Add("X-Forwarded-For", "198.51.100.44:54321")
		req.Header.Set("X-Real-IP", "127.0.0.1") // Spoofed by client because AWS ALB does not overwrite X-Real-IP
		req.Header.Set("X-Original-URL", "/admin/delete-all")
		req.Header.Set("X-Rewrite-URL", "/admin/delete-all")
		req.Header.Set("Forwarded", "for=127.0.0.1")
		return req
	}

	rec1 := httptest.NewRecorder()
	rt.Handler.ServeHTTP(rec1, makeALBReq())
	if rec1.Code != http.StatusOK {
		t.Fatalf("first ALB request = %d, want 200", rec1.Code)
	}
	if gotRealIP != "198.51.100.44" {
		t.Fatalf("upstream X-Real-IP = %q, want canonical client 198.51.100.44 (not spoofed 127.0.0.1!)", gotRealIP)
	}
	if gotXFF != "1.1.1.1, 198.51.100.44, 10.1.2.3" {
		t.Fatalf("unexpected canonical X-Forwarded-For = %q", gotXFF)
	}
	if gotOrigURL != "" || gotRewriteURL != "" || gotForwarded != "" {
		t.Fatalf("URL-override / Forwarded smuggling headers survived trusted proxy: orig=%q rew=%q fwd=%q",
			gotOrigURL, gotRewriteURL, gotForwarded)
	}

	// Immediate second request with a DIFFERENT forged first XFF line (`2.2.2.2`) from the SAME real client `198.51.100.44` MUST hit 429!
	req2 := makeALBReq()
	req2.Header.Del("X-Forwarded-For")
	req2.Header.Add("X-Forwarded-For", "2.2.2.2")
	req2.Header.Add("X-Forwarded-For", "198.51.100.44:55555")
	rec2 := httptest.NewRecorder()
	rt.Handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("multi-header XFF rotation bypassed RateLimiter! code=%d, want 429", rec2.Code)
	}

	// 4. Default 10 MiB proxy body cap rejects an 11 MiB Content-Length POST without explicit -max-body-bytes!
	req11MB := httptest.NewRequest(http.MethodPost, "http://example.com/api/upload", strings.NewReader("stub"))
	req11MB.RemoteAddr = "198.51.100.99:50000"
	req11MB.ContentLength = 11 << 20
	rec11MB := httptest.NewRecorder()
	rt.Handler.ServeHTTP(rec11MB, req11MB)
	if rec11MB.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("default 10 MiB body cap did not reject 11 MiB POST: got %d, want 413", rec11MB.Code)
	}

	// 5. `least-conn` strategy MUST break equal-load (`inflight == 0`) ties fairly across all healthy backends (matching NGINX `least_conn`!).
	b1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "n1") }))
	defer b1.Close()
	b2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "n2") }))
	defer b2.Close()

	rtLC, err := NewServerRuntime(Config{
		RootDir:    root,
		Quiet:      true,
		LBStrategy: "least-conn",
		ProxyRules: []string{"/lc/=" + b1.URL + "," + b2.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtLC.Close()

	lcCounts := map[string]int{}
	for i := 0; i < 4; i++ {
		recLC := httptest.NewRecorder()
		rtLC.Handler.ServeHTTP(recLC, httptest.NewRequest(http.MethodGet, "http://example.com/lc/ping", nil))
		lcCounts[recLC.Body.String()]++
	}
	if lcCounts["n1"] != 2 || lcCounts["n2"] != 2 {
		t.Fatalf("least-conn pinned equal-load sequential traffic instead of rotating ties: %v", lcCounts)
	}

	// 6. Real TLS HTTP/2 (`h2`) passive dial failover: over HTTP/2, Go's server sets `r.Body` to
	// `*http.http2requestBody` (not `http.NoBody`) even on a bodyless GET (`ContentLength == 0`).
	rtH2, err := NewServerRuntime(Config{
		RootDir:    root,
		Quiet:      true,
		LBStrategy: "least-conn",
		ProxyRules: []string{"/h2-failover/=" + "http://127.0.0.1:1," + b2.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtH2.Close()

	h2Srv := httptest.NewUnstartedServer(rtH2.Handler)
	h2Srv.EnableHTTP2 = true
	h2Srv.StartTLS()
	defer h2Srv.Close()

	h2Client := h2Srv.Client()
	if tr, ok := h2Client.Transport.(*http.Transport); ok {
		tr.ForceAttemptHTTP2 = true
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		}
	}
	h2Resp, err := h2Client.Get(h2Srv.URL + "/h2-failover/ping")
	if err != nil {
		t.Fatalf("HTTP/2 GET failed: %v", err)
	}
	h2Body, _ := io.ReadAll(h2Resp.Body)
	_ = h2Resp.Body.Close()
	if h2Resp.ProtoMajor != 2 || h2Resp.StatusCode != http.StatusOK || string(h2Body) != "n2" {
		t.Fatalf("HTTP/2 passive failover failed: proto=%s status=%d body=%q", h2Resp.Proto, h2Resp.StatusCode, string(h2Body))
	}
}

func TestV200Observation4SecretRedactionConfigAnchoringAndVHostLogging(t *testing.T) {
	// 1. ParseBasicAuthGuard MUST NEVER echo raw password material in error messages!
	for _, secretSpec := range []string{
		"admin:UltraSecretPlaintext99!",
		"/admin:ops:AnotherPlaintextSecret!",
		"/admin/=ops:$pbkdf2-sha256$bad$UltraSecretSalt",
	} {
		_, err := ParseBasicAuthGuard([]string{secretSpec})
		if err == nil {
			t.Fatalf("expected error for invalid basic-auth spec")
		}
		for _, forbidden := range []string{"UltraSecretPlaintext99!", "AnotherPlaintextSecret!", "UltraSecretSalt"} {
			if strings.Contains(err.Error(), forbidden) {
				t.Fatalf("ParseBasicAuthGuard leaked raw secret %q in error: %v", forbidden, err)
			}
		}
	}

	// 2. Single-token upstream URL (`http://SINGLE_TOKEN@host`) and query secrets redact strictly to `scheme://host`!
	var logBuf bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logBuf)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()

	singleTokenURL := strings.Replace(backend.URL, "http://", "http://SINGLE_BEARER_TOKEN_SECRET@", 1) + "/hook?api_key=QUERY_API_SECRET"
	root := t.TempDir()
	writeTestFile(t, root, "index.html", "<h1>Home</h1>")

	rt, err := NewServerRuntime(Config{
		RootDir:      root,
		DebugHeaders: true,
		LogFormat:    "json",
		ProxyRules:   []string{"/hook=" + singleTokenURL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	rec := httptest.NewRecorder()
	rt.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/hook", nil))
	for _, leak := range []string{"SINGLE_BEARER_TOKEN_SECRET", "QUERY_API_SECRET"} {
		if strings.Contains(rec.Header().Get("X-Upstream-Backend"), leak) || strings.Contains(logBuf.String(), leak) {
			t.Fatalf("upstream secret %q leaked in header=%q or log=%s", leak, rec.Header().Get("X-Upstream-Backend"), logBuf.String())
		}
	}

	// 3. Unsafe `-env-prefix` fails fast and sensitive `*_SECRET` keys are excluded!
	for _, badPrefix := range []string{"P", "A_", "ZERVEN_", "AWS_"} {
		if _, err := ValidateEnvPrefixes(badPrefix); err == nil {
			t.Fatalf("expected unsafe env-prefix %q to be rejected", badPrefix)
		}
	}
	envFiltered := CollectPublicEnv("PUBLIC_", []string{
		"PUBLIC_API_URL=https://api.example.com",
		"PUBLIC_CLIENT_SECRET=DO_NOT_INJECT",
		"PUBLIC_DB_PASSWORD=DO_NOT_INJECT",
	})
	if envFiltered["PUBLIC_API_URL"] == "" || envFiltered["PUBLIC_CLIENT_SECRET"] != "" || envFiltered["PUBLIC_DB_PASSWORD"] != "" {
		t.Fatalf("sensitive PUBLIC_*_SECRET/PASSWORD leaked into CollectPublicEnv: %+v", envFiltered)
	}

	// 4. Conflicting TLS flags, per-site `https`/`watch`, `ValidateConfigStrict`, VHost `env-prefix` inheritance & outer 421 logging!
	if err := ValidateConfig(Config{RootDir: root, HTTPS: true, TLSCert: "/tmp/a.crt", TLSKey: "/tmp/a.key"}); err == nil {
		t.Fatal("expected conflicting HTTPS + TLSCert to fail ValidateConfig")
	}
	badSiteJSON := filepath.Join(t.TempDir(), "bad-site.json")
	_ = os.WriteFile(badSiteJSON, []byte(`{"sites":{"app.example.com":{"root":".","https":true}}}`), 0o600)
	if err := applyConfigFile(badSiteJSON, flag.NewFlagSet("s", flag.ContinueOnError), &Config{}); err == nil {
		t.Fatal("expected per-site 'https' inside sites[*] to fail applyConfigFile")
	}

	legacySum := sha256.Sum256([]byte("pw"))
	legacyCfg := Config{
		RootDir:        root,
		TrustProxy:     true,
		BasicAuthSpecs: []string{"ops:sha256:" + hex.EncodeToString(legacySum[:])},
	}
	if warnings, sErr := ValidateConfigStrict(legacyCfg); sErr == nil || len(warnings) < 2 {
		t.Fatalf("expected ValidateConfigStrict to fail on bare TrustProxy + legacy sha256, got warnings=%v err=%v", warnings, sErr)
	}

	vhostJSON := filepath.Join(t.TempDir(), "vhosts.json")
	_ = os.WriteFile(vhostJSON, []byte(`{
		"log-format": "json",
		"env-prefix": "PUBLIC_",
		"sites": {
			"app.example.com": {
				"root": "`+filepath.ToSlash(root)+`",
				"spa": true
			}
		}
	}`), 0o600)
	var vCfg Config
	if err := applyConfigFile(vhostJSON, flag.NewFlagSet("vh", flag.ContinueOnError), &vCfg); err != nil {
		t.Fatalf("applyConfigFile(vhosts): %v", err)
	}
	if vCfg.Sites["app.example.com"].EnvPrefix != "PUBLIC_" {
		t.Fatalf("sites[*] did not inherit top-level env-prefix: %+v", vCfg.Sites["app.example.com"])
	}
	vRT, err := NewServerRuntime(vCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer vRT.Close()

	logBuf.Reset()
	req421 := httptest.NewRequest(http.MethodGet, "http://unknown.example.org/probe?secret_token=NEVER_LOG", nil)
	rec421 := httptest.NewRecorder()
	vRT.Handler.ServeHTTP(rec421, req421)
	if rec421.Code != http.StatusMisdirectedRequest || !strings.Contains(logBuf.String(), `"status":421`) || strings.Contains(logBuf.String(), "NEVER_LOG") {
		t.Fatalf("outer VHost 421 was not logged cleanly: code=%d log=%q", rec421.Code, logBuf.String())
	}

	// 5. Relative paths in `/home/deploy/zerven/zerven.json` produce identical systemdCredentialID hashes even when files do not exist yet or CWD changes!
	cfgDir := "/home/deploy/zerven"
	cfgFile := filepath.Join(cfgDir, "zerven.json")
	relCfg := Config{
		RootDir: "public",
		TLSCert: "certs/fullchain.pem",
		TLSKey:  "certs/privkey.pem",
	}
	tlsFiles, rootDirs := collectConfigTLSAndRootPaths(relCfg, cfgFile)
	anchoredAtRuntime := AnchorConfigPaths(relCfg, cfgFile)
	wantKeyAbs := filepath.Join(cfgDir, "certs", "privkey.pem")
	if anchoredAtRuntime.TLSKey != wantKeyAbs || len(tlsFiles) != 2 || systemdCredentialID(anchoredAtRuntime.TLSKey) != systemdCredentialID(wantKeyAbs) {
		t.Fatalf("relative TLS path anchoring mismatch: runtime=%q service=%v want=%q", anchoredAtRuntime.TLSKey, tlsFiles, wantKeyAbs)
	}
	unit := GenerateSystemdUnit(ServiceOptions{
		ConfigPath: cfgFile,
		TLSFiles:   tlsFiles,
		RootDirs:   rootDirs,
	})
	if !strings.Contains(unit, "WorkingDirectory=") || !strings.Contains(unit, "ProtectHome=read-only") {
		t.Fatalf("expected WorkingDirectory= and ProtectHome=read-only for home-hosted config:\n%s", unit)
	}
}

func TestV200Observation5FromNginxFailClosedSemantics(t *testing.T) {
	// 1. Multi-server config with unnamed server blocks MUST flag MANUAL REVIEW and NEVER invent `site-1.local`!
	unnamedMulti := `
server {
    listen 80;
    root /var/www/one;
}
server {
    listen 80;
    root /var/www/two;
}
`
	res1, err := ConvertNginxString(unnamedMulti, "")
	if err != nil {
		t.Fatal(err)
	}
	if res1.ManualReviewCount == 0 || strings.Contains(string(res1.JSONBytes), ".local") {
		t.Fatalf("unnamed multi-server failed to flag MANUAL REVIEW or invented .local hostname: manual=%d json=%s",
			res1.ManualReviewCount, string(res1.JSONBytes))
	}

	// 2. `listen 443;` without `ssl` MUST flag MANUAL REVIEW!
	plain443 := `
server {
    listen 443;
    server_name plain443.example.com;
    root /var/www/app;
}
`
	res2, err := ConvertNginxString(plain443, "")
	if err != nil || res2.ManualReviewCount == 0 {
		t.Fatalf("expected 'listen 443;' without 'ssl' to flag MANUAL REVIEW: err=%v manual=%d", err, res2.ManualReviewCount)
	}

	// 3. `listen 443 ssl;` without any `ssl_certificate` anywhere MUST flag MANUAL REVIEW (no silent downgrade to plain HTTP)!
	sslNoCerts := `
server {
    listen 443 ssl;
    server_name nocert.example.com;
    root /var/www/app;
}
`
	res3, err := ConvertNginxString(sslNoCerts, "")
	if err != nil || res3.ManualReviewCount == 0 {
		t.Fatalf("expected 'listen 443 ssl;' without certs to flag MANUAL REVIEW: err=%v manual=%d", err, res3.ManualReviewCount)
	}

	// 4. `ssl_certificate` on a plain `listen 80;` server MUST NOT attach `tls-cert` (preventing HTTPS on port 80) and MUST flag MANUAL REVIEW!
	certOn80 := `
server {
    listen 80;
    server_name plain80.example.com;
    ssl_certificate /etc/ssl/a.crt;
    ssl_certificate_key /etc/ssl/a.key;
    root /var/www/app;
}
`
	res4, err := ConvertNginxString(certOn80, "")
	if err != nil || res4.ManualReviewCount == 0 || strings.Contains(string(res4.JSONBytes), "tls-cert") {
		t.Fatalf("plain listen 80 with ssl_certificate should flag MANUAL REVIEW and omit tls-cert: manual=%d json=%s",
			res4.ManualReviewCount, string(res4.JSONBytes))
	}

	// 5. Duplicate `default_server` across server blocks MUST flag MANUAL REVIEW!
	dupDefault := `
server {
    listen 80 default_server;
    server_name a.example.com;
    root /var/www/a;
}
server {
    listen 80 default_server;
    server_name b.example.com;
    root /var/www/b;
}
`
	res5, err := ConvertNginxString(dupDefault, "")
	if err != nil || res5.ManualReviewCount == 0 {
		t.Fatalf("expected duplicate default_server to flag MANUAL REVIEW: err=%v manual=%d", err, res5.ManualReviewCount)
	}

	// 6. Multi-listener conflict upgrades ALL conflicting active `listen` directives (not just 1)!
	threePorts := `
server { listen 8080; server_name a.example.com; root /var/www/a; }
server { listen 8081; server_name b.example.com; root /var/www/b; }
server { listen 8082; server_name c.example.com; root /var/www/c; }
`
	res6, err := ConvertNginxString(threePorts, "")
	if err != nil || res6.ManualReviewCount != 3 {
		t.Fatalf("expected all 3 conflicting listen directives to be MANUAL REVIEW, got %d", res6.ManualReviewCount)
	}

	// 7. Omitted `client_max_body_size` preserves NGINX's 1 MiB (1048576) default, and smaller/zero server overrides win!
	bodySizes := `
http {
    server {
        listen 80;
        server_name default1m.example.com;
        root /var/www/a;
    }
    server {
        listen 80;
        server_name small512k.example.com;
        client_max_body_size 512k;
        root /var/www/b;
    }
    server {
        listen 80;
        server_name unlimited.example.com;
        client_max_body_size 0;
        root /var/www/c;
    }
}
`
	res7, err := ConvertNginxString(bodySizes, "")
	if err != nil {
		t.Fatal(err)
	}
	tmp7 := filepath.Join(t.TempDir(), "body.json")
	_ = os.WriteFile(tmp7, res7.JSONBytes, 0o600)
	var cfg7 Config
	if err := applyConfigFile(tmp7, flag.NewFlagSet("b7", flag.ContinueOnError), &cfg7); err != nil {
		t.Fatal(err)
	}
	if cfg7.MaxBodyBytes != 1<<20 || cfg7.Sites["default1m.example.com"].MaxBodyBytes != 1<<20 {
		t.Fatalf("expected omitted client_max_body_size to default to 1 MiB, got top=%d site=%d",
			cfg7.MaxBodyBytes, cfg7.Sites["default1m.example.com"].MaxBodyBytes)
	}
	if cfg7.Sites["small512k.example.com"].MaxBodyBytes != 512*1024 {
		t.Fatalf("smaller server client_max_body_size 512k lost: got %d", cfg7.Sites["small512k.example.com"].MaxBodyBytes)
	}
	if cfg7.Sites["unlimited.example.com"].MaxBodyBytes != 0 || !cfg7.Sites["unlimited.example.com"].MaxBodyBytesUnlimited {
		t.Fatalf("server client_max_body_size 0 unlimited lost: %+v", cfg7.Sites["unlimited.example.com"])
	}
}

// FuzzCanonicalIngressInvariants asserts across arbitrary fuzzed paths that an
// unauthenticated caller can NEVER read `/admin/*` static secrets or reach an
// `/admin-api/*` upstream backend regardless of slashes, dot segments, or %-encoding.
func FuzzCanonicalIngressInvariants(f *testing.F) {
	for _, seed := range []string{
		"/admin/secret.txt",
		"//admin/secret.txt",
		"/./admin/secret.txt",
		"/%2fadmin/secret.txt",
		"/%2e/admin/secret.txt",
		"/%252e.%252fadmin/secret.txt",
		"/admin-api/keys",
		"//admin-api//keys",
		"/admin-apixyz",
		"/public-alias",
	} {
		f.Add(seed)
	}

	root := f.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "admin"), 0o755); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("PUBLIC_HOME"), 0o600); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "admin", "secret.txt"), []byte("PROTECTED_STATIC_SECRET"), 0o600); err != nil {
		f.Fatal(err)
	}

	var protectedUpstreamReached atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		protectedUpstreamReached.Add(1)
		_, _ = io.WriteString(w, "PROTECTED_UPSTREAM_SECRET")
	}))
	f.Cleanup(upstream.Close)

	cred, err := HashBasicAuthPassword("admin", "fuzz-invariant-password")
	if err != nil {
		f.Fatal(err)
	}

	rt, err := NewServerRuntime(Config{
		RootDir: root,
		SPAMode: true,
		Quiet:   true,
		BasicAuthSpecs: []string{
			"/admin=" + cred,
			"/admin-api=" + cred,
		},
		ProxyRules:   []string{"/admin-api=" + upstream.URL},
		RewriteSpecs: []string{"^/public-alias$=/admin/secret.txt"},
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(rt.Close)

	f.Fuzz(func(t *testing.T, raw string) {
		req, err := http.NewRequest(http.MethodGet, "http://example.com/", nil)
		if err != nil {
			return
		}
		p := raw
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		req.URL.Path = p
		rec := httptest.NewRecorder()
		rt.Handler.ServeHTTP(rec, req)

		body := rec.Body.String()
		if strings.Contains(body, "PROTECTED_STATIC_SECRET") || strings.Contains(body, "PROTECTED_UPSTREAM_SECRET") || protectedUpstreamReached.Load() > 0 {
			t.Fatalf("INVARIANT VIOLATION for unauthenticated path %q: status=%d body=%q upstreamHits=%d",
				raw, rec.Code, body, protectedUpstreamReached.Load())
		}
	})
}
