package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"log"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var validJSIdentRe = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)

var blockedEnvPrefixes = []string{
	"ZERVEN_",
	"AWS_",
	"GITHUB_",
	"GITLAB_",
	"DATABASE_",
	"SECRET_",
	"PRIVATE_",
	"OPENAI_",
	"ANTHROPIC_",
	"GOOGLE_",
	"AZURE_",
}

// ValidateEnvPrefixes enforces safe browser-facing `-env-prefix` conventions so broad
// single-character prefixes (e.g. `P`) or server secret namespaces (`ZERVEN_`, `AWS_`,
// `DATABASE_`) cannot accidentally dump backend environment secrets into `window.__ENV__`.
func ValidateEnvPrefixes(prefixesRaw string) ([]string, error) {
	if strings.TrimSpace(prefixesRaw) == "" {
		return nil, nil
	}
	var out []string
	for _, raw := range strings.Split(prefixesRaw, ",") {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if len(p) < 3 || !strings.HasSuffix(p, "_") {
			return nil, fmt.Errorf("unsafe -env-prefix %q: browser runtime env prefixes must be at least 3 characters and end with '_' (e.g. PUBLIC_, VITE_, NEXT_PUBLIC_)", p)
		}
		upper := strings.ToUpper(p)
		for _, blocked := range blockedEnvPrefixes {
			if upper == blocked || strings.HasPrefix(upper, blocked) {
				return nil, fmt.Errorf("unsafe -env-prefix %q: server/credential prefix %q cannot be injected into browser HTML", p, blocked)
			}
		}
		out = append(out, p)
	}
	return out, nil
}

func isSensitiveEnvKeyName(key string) bool {
	upper := strings.ToUpper(key)
	for _, suf := range []string{
		"_SECRET",
		"_PASSWORD",
		"_PRIVATE_KEY",
		"_PASSWD",
		"_CLIENT_SECRET",
		"_TOKEN",
		"_API_KEY",
		"_CREDENTIALS",
	} {
		if strings.HasSuffix(upper, suf) {
			return true
		}
	}
	return strings.Contains(upper, "_SECRET_") || strings.Contains(upper, "_PRIVATE_KEY_")
}

// InMemoryAsset holds an asset transformed once at boot in RAM (zero disk writes,
// safe for `FROM scratch` + `readOnlyRootFilesystem: true`) along with a pre-built
// level-9 `.gz` buffer and a content-derived weak ETag.
type InMemoryAsset struct {
	ContentType string
	CacheCtrl   string
	ETag        string
	LastMod     string
	Raw         []byte
	Gz          []byte
}

func buildInMemoryAsset(raw []byte, contentType, cacheCtrl string) *InMemoryAsset {
	h := fnv.New64a()
	_, _ = h.Write(raw)
	etag := fmt.Sprintf(`W/"mem-%x-%x"`, h.Sum64(), len(raw))

	asset := &InMemoryAsset{
		ContentType: contentType,
		CacheCtrl:   cacheCtrl,
		ETag:        etag,
		LastMod:     time.Now().UTC().Format(http.TimeFormat),
		Raw:         raw,
	}

	if len(raw) >= 128 {
		var gzBuf bytes.Buffer
		if gw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression); err == nil {
			_, _ = gw.Write(raw)
			if gw.Close() == nil && gzBuf.Len() < len(raw) {
				asset.Gz = gzBuf.Bytes()
			}
		}
	}
	return asset
}

func (a *InMemoryAsset) ServeHTTP(w http.ResponseWriter, r *http.Request, enableCORS, enableComp bool) {
	hdr := w.Header()
	setSecurityHeaders(hdr, r, enableCORS)
	hdr.Set("Content-Type", a.ContentType)
	hdr.Set("Cache-Control", a.CacheCtrl)
	if enableComp {
		hdr.Add("Vary", "Accept-Encoding")
	}
	hdr.Set("ETag", a.ETag)

	if etagMatches(r.Header.Get("If-None-Match"), a.ETag) {
		setNote(w, "304-mem-etag")
		w.WriteHeader(http.StatusNotModified)
		return
	}

	payload := a.Raw
	encUsed := ""
	if enableComp && len(a.Gz) > 0 {
		for _, cand := range acceptedEncodings(r) {
			if cand.name == "gzip" {
				payload = a.Gz
				encUsed = "gzip"
				break
			}
		}
	}

	if encUsed != "" {
		hdr.Set("Content-Encoding", encUsed)
		setNote(w, "mem-gzip")
	} else {
		setNote(w, "mem-raw")
	}
	hdr.Set("Content-Length", strconv.Itoa(len(payload)))
	hdr.Set("Last-Modified", a.LastMod)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(payload)
	}
}

// CollectPublicEnv filters `environ` strictly by validated prefixes such as
// `PUBLIC_` or `VITE_PUBLIC_` while automatically excluding keys matching
// sensitive suffixes (`*_SECRET`, `*_PASSWORD`, `*_PRIVATE_KEY`, `*_TOKEN`,
// `*_API_KEY`, `*_CREDENTIALS`) and logging exposed variable names once at startup.
func CollectPublicEnv(prefixesRaw string, environ []string) map[string]string {
	var prefixes []string
	for _, p := range strings.Split(prefixesRaw, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			prefixes = append(prefixes, p)
		}
	}
	if len(prefixes) == 0 {
		return nil
	}

	collected := make(map[string]string)
	for _, kv := range environ {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		key := kv[:eq]
		val := kv[eq+1:]
		for _, pref := range prefixes {
			if strings.HasPrefix(key, pref) {
				if isSensitiveEnvKeyName(key) {
					log.Printf("security notice: skipped injecting sensitive-named environment variable %q into window.__ENV__", key)
					break
				}
				collected[key] = val
				break
			}
		}
	}
	if len(collected) > 0 {
		names := make([]string, 0, len(collected))
		for k := range collected {
			names = append(names, k)
		}
		sort.Strings(names)
		log.Printf("runtime env: exposing %d variable(s) in browser bundle: %s", len(names), strings.Join(names, ", "))
	}
	return collected
}

// injectHeadScript inserts an early `<script>` snippet (such as `window.__ENV__`)
// before `</head>`, or before `<body` / `<script` when `<head>` is omitted,
// guaranteeing runtime variables exist before any body script executes.
func injectHeadScript(rawHTML []byte, snippet string) []byte {
	htmlStr := string(rawHTML)
	lowerHTML := strings.ToLower(htmlStr)
	if idx := strings.Index(lowerHTML, "</head>"); idx >= 0 {
		return []byte(htmlStr[:idx] + snippet + htmlStr[idx:])
	}
	if idx := strings.Index(lowerHTML, "<body"); idx >= 0 {
		return []byte(htmlStr[:idx] + snippet + htmlStr[idx:])
	}
	if idx := strings.Index(lowerHTML, "<script"); idx >= 0 {
		return []byte(htmlStr[:idx] + snippet + htmlStr[idx:])
	}
	return []byte(snippet + htmlStr)
}

// BuildRuntimeEnvBundle prepares:
//   - `/__env.js` (strict-CSP external script `window.<global>=Object.freeze({...});`)
//   - An in-memory injected `/index.html` with `<script>window.<global>=Object.freeze({...});</script>`
//     inserted right before `</head>` (zero disk writes; `json.Marshal` escapes `<`, `>`, `&`).
func BuildRuntimeEnvBundle(indexHTMLPath, globalVar string, envMap map[string]string) (jsAsset *InMemoryAsset, htmlAsset *InMemoryAsset, err error) {
	var rawHTML []byte
	var hasHTML bool
	if indexHTMLPath != "" {
		if b, readErr := os.ReadFile(indexHTMLPath); readErr == nil {
			rawHTML = b
			hasHTML = true
		}
	}
	return BuildRuntimeEnvBundleFromHTML(rawHTML, hasHTML, globalVar, envMap)
}

// BuildRuntimeEnvBundleFromHTML builds the in-memory `/__env.js` and injected `/index.html`
// assets directly from bytes read via an already-open `*os.Root` handle.
func BuildRuntimeEnvBundleFromHTML(rawHTML []byte, hasHTML bool, globalVar string, envMap map[string]string) (jsAsset *InMemoryAsset, htmlAsset *InMemoryAsset, err error) {
	if envMap == nil {
		return nil, nil, nil
	}
	if globalVar == "" {
		globalVar = "__ENV__"
	}
	if !validJSIdentRe.MatchString(globalVar) {
		return nil, nil, fmt.Errorf("invalid -env-global identifier %q", globalVar)
	}

	jsonBytes, err := json.Marshal(envMap)
	if err != nil {
		return nil, nil, err
	}

	jsSnippet := fmt.Sprintf("window.%s=Object.freeze(%s);\n", globalVar, string(jsonBytes))
	jsAsset = buildInMemoryAsset([]byte(jsSnippet), "text/javascript; charset=utf-8", "no-store")

	if hasHTML {
		inlineTag := "<script>" + strings.TrimSpace(jsSnippet) + "</script>"
		injected := injectHeadScript(rawHTML, inlineTag)
		htmlAsset = buildInMemoryAsset(injected, "text/html; charset=utf-8", "no-cache")
	}
	return jsAsset, htmlAsset, nil
}
