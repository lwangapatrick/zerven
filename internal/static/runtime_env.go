package static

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

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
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

// IsValidEnvGlobalIdent reports whether globalVar is a valid JavaScript identifier for window.<globalVar>.
func IsValidEnvGlobalIdent(globalVar string) bool {
	if globalVar == "" {
		return true
	}
	return validJSIdentRe.MatchString(globalVar)
}

// ValidateEnvPrefixes enforces safe browser-facing `-env-prefix` conventions.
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

// InMemoryAsset holds an asset transformed once at boot in RAM along with a pre-built level-9 .gz buffer.
type InMemoryAsset struct {
	ContentType string
	CacheCtrl   string
	ETag        string
	GzETag      string
	ModTime     time.Time
	LastMod     string
	Raw         []byte
	Gz          []byte
}

func buildInMemoryAsset(raw []byte, contentType, cacheCtrl string) *InMemoryAsset {
	h := fnv.New64a()
	_, _ = h.Write(raw)
	sum := h.Sum64()
	modTime := time.Now().UTC().Truncate(time.Second)
	etag := fmt.Sprintf(`"mem-%x-%x"`, sum, len(raw))

	asset := &InMemoryAsset{
		ContentType: contentType,
		CacheCtrl:   cacheCtrl,
		ETag:        etag,
		ModTime:     modTime,
		LastMod:     modTime.Format(http.TimeFormat),
		Raw:         raw,
	}

	if len(raw) >= 128 {
		var gzBuf bytes.Buffer
		if gw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression); err == nil {
			_, _ = gw.Write(raw)
			if gw.Close() == nil && gzBuf.Len() < len(raw) {
				asset.Gz = gzBuf.Bytes()
				asset.GzETag = fmt.Sprintf(`"mem-%x-%x-gzip"`, sum, len(asset.Gz))
			}
		}
	}
	return asset
}

// ServeHTTPWithPolicy serves the in-memory asset applying policy and RFC 9110 conditional preconditions.
func (a *InMemoryAsset) ServeHTTPWithPolicy(w http.ResponseWriter, r *http.Request, policy *httpx.HeaderPolicy, foldedPath string, enableComp bool) {
	hdr := w.Header()
	allowCacheOverride := a.CacheCtrl != "no-store"
	if a.CacheCtrl != "" {
		hdr.Set("Cache-Control", a.CacheCtrl)
	}
	policy.Effective().Apply(hdr, r, foldedPath, allowCacheOverride)
	if !allowCacheOverride {
		hdr.Set("Cache-Control", "no-store")
	}
	hdr.Set("Content-Type", a.ContentType)
	if enableComp {
		httpx.AddVaryToken(hdr, "Accept-Encoding")
	}

	payload := a.Raw
	encUsed := ""
	selectedETag := a.ETag
	if enableComp && len(a.Gz) > 0 {
		for _, cand := range AcceptedEncodings(r) {
			if cand.Name == "gzip" {
				payload = a.Gz
				encUsed = "gzip"
				selectedETag = a.GzETag
				break
			}
		}
	}

	if httpx.EvaluatePreconditions(w, r, selectedETag, a.ModTime, "304-mem-") {
		return
	}

	if encUsed != "" {
		hdr.Set("Content-Encoding", encUsed)
		httpx.SetNote(w, "mem-gzip")
	} else {
		httpx.SetNote(w, "mem-raw")
	}
	hdr.Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(payload)
	}
}

func (a *InMemoryAsset) ServeHTTP(w http.ResponseWriter, r *http.Request, enableCORS, enableComp bool) {
	a.ServeHTTPWithPolicy(w, r, &httpx.HeaderPolicy{EnableCORS: enableCORS}, "/", enableComp)
}

// CollectPublicEnv filters `environ` strictly by validated prefixes while excluding
// sensitive suffixes and logging exposed variable names once at startup.
func CollectPublicEnv(prefixesRaw string, environ []string) map[string]string {
	return CollectPublicEnvWithLog(prefixesRaw, environ, true)
}

// CollectPublicEnvWithLog filters `environ` by validated prefixes while optionally
// emitting startup audit notices when emitLog is true (suppressed in `-quiet` mode).
func CollectPublicEnvWithLog(prefixesRaw string, environ []string, emitLog bool) map[string]string {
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
					if emitLog {
						log.Printf("security notice: skipped injecting sensitive-named environment variable %q into window.__ENV__", key)
					}
					break
				}
				collected[key] = val
				break
			}
		}
	}
	if emitLog && len(collected) > 0 {
		names := make([]string, 0, len(collected))
		for k := range collected {
			names = append(names, k)
		}
		sort.Strings(names)
		log.Printf("runtime env: exposing %d variable(s) in browser bundle: %s", len(names), strings.Join(names, ", "))
	}
	return collected
}

// InjectHeadScript inserts an early `<script>` snippet before `</head>` (or `<body` / `<script`).
func InjectHeadScript(rawHTML []byte, snippet string) []byte {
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

// BuildRuntimeEnvBundle prepares `/__env.js` and an in-memory injected `/index.html`.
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

// BuildRuntimeEnvBundleFromHTML builds `/__env.js` and injected `/index.html` from already-read HTML bytes.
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
		injected := InjectHeadScript(rawHTML, inlineTag)
		htmlAsset = buildInMemoryAsset(injected, "text/html; charset=utf-8", "no-cache")
	}
	return jsAsset, htmlAsset, nil
}
