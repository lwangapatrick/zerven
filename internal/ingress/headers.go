package ingress

import (
	"fmt"
	"strings"

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
)

// ParseHeaderPolicy compiles repeatable `-header` / `"header"` rules (`[/prefix/=]Header-Name: [Value]`)
// and `-cors` into a unified *httpx.HeaderPolicy.
// Because RFC 9110 HTTP field names (`tchar`) can never start with `/`, a leading `/` unambiguously
// denotes a route-prefix scope (parsed via ParseRoutePrefix and folded via FoldPathForScopeMatch).
func ParseHeaderPolicy(scope string, enableCORS bool, specs []string) (*httpx.HeaderPolicy, error) {
	var rules []httpx.HeaderRule
	for _, rawSpec := range specs {
		spec := strings.TrimSpace(rawSpec)
		if spec == "" {
			continue
		}
		foldedPrefix := "/"
		rawPair := spec
		if strings.HasPrefix(spec, "/") {
			eq := strings.IndexByte(spec, '=')
			if eq <= 0 {
				return nil, fmt.Errorf("%sinvalid -header rule %q (expected [/prefix/=]Header-Name: [value])", scope, rawSpec)
			}
			rawPrefix := strings.TrimSpace(spec[:eq])
			rp, err := ParseRoutePrefix(rawPrefix)
			if err != nil {
				return nil, fmt.Errorf("%sheader prefix %q: %w", scope, rawPrefix, err)
			}
			foldedPrefix = FoldPathForScopeMatch(rp.Clean())
			rawPair = spec[eq+1:]
		}
		name, val, err := httpx.ValidateAndNormalizeHeaderPair(rawPair)
		if err != nil {
			return nil, fmt.Errorf("%s%w", scope, err)
		}
		rules = append(rules, httpx.HeaderRule{
			FoldedPrefix: foldedPrefix,
			Name:         name,
			Value:        val,
			IsCacheCtrl:  name == "Cache-Control",
		})
	}
	return httpx.NewHeaderPolicy(enableCORS, rules), nil
}
