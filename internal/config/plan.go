package config

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
	"github.com/lwangapatrick/zerven/v2/internal/proxy"
	"github.com/lwangapatrick/zerven/v2/internal/static"
)

// SitePlan holds the validated, pre-parsed routing and security artifacts for a single site.
// Both `zerven validate` (InspectConfig) and live runtime construction (server.NewServerRuntime)
// build from `CompileServerPlan`, guaranteeing validation and runtime startup can never diverge.
type SitePlan struct {
	Scope             string
	Cfg               Config
	SuppressHSTS      bool
	HasStaticRoot     bool
	RootAbs           string
	RootReal          string
	TrustedNets       []*net.IPNet
	ImmutablePrefixes []ingress.RoutePrefix
	ProxyPrefixes     []ingress.RoutePrefix
	Rewrites          []ingress.RewriteRule
	IPACL             *ingress.IPAccessControl
	AuthGuard         *ingress.BasicAuthGuard
	HeaderPolicy      *httpx.HeaderPolicy
}

// NamedSitePlan pairs a normalized virtual-host pattern with its compiled SitePlan.
type NamedSitePlan struct {
	RawHost string
	Pattern string
	Plan    *SitePlan
}

// ServerPlan represents a fully validated single-site or multi-vhost server plan.
type ServerPlan struct {
	Cfg              Config
	IsVHost          bool
	TrustedNets      []*net.IPNet
	HeaderPolicy     *httpx.HeaderPolicy
	HTTPRedirectAddr string
	ACMEWebrootReal  string
	Single           *SitePlan
	Sites            []NamedSitePlan
	Fallback         *SitePlan
}

// ConfigHasTLS reports whether cfg enables TLS either via -https or any top-level/per-site PEM pair.
func ConfigHasTLS(cfg Config) bool {
	if cfg.HTTPS {
		return true
	}
	if strings.TrimSpace(cfg.TLSCert) != "" || strings.TrimSpace(cfg.TLSKey) != "" {
		return true
	}
	for _, sc := range cfg.Sites {
		if strings.TrimSpace(sc.TLSCert) != "" || strings.TrimSpace(sc.TLSKey) != "" {
			return true
		}
	}
	return false
}

func validateCompanionHTTPListenerSettings(cfg Config) (redirectAddr, acmeReal string, err error) {
	if rawRedir := strings.TrimSpace(cfg.HTTPRedirectAddr); rawRedir != "" {
		if !ConfigHasTLS(cfg) {
			return "", "", errors.New("http-redirect-addr requires HTTPS (-https or -tls-cert/-tls-key)")
		}
		normAddr, _, pErr := httpx.ParseListenAddr(rawRedir)
		if pErr != nil {
			return "", "", fmt.Errorf("http-redirect-addr: %w", pErr)
		}
		redirectAddr = normAddr
	}
	if rawACME := strings.TrimSpace(cfg.ACMEWebroot); rawACME != "" {
		if redirectAddr == "" {
			return "", "", errors.New("acme-webroot requires -http-redirect-addr (e.g. -http-redirect-addr :80)")
		}
		absACME, aErr := filepath.Abs(rawACME)
		if aErr != nil {
			return "", "", fmt.Errorf("acme-webroot: %w", aErr)
		}
		info, sErr := os.Stat(absACME)
		if sErr != nil || !info.IsDir() {
			return "", "", fmt.Errorf("acme-webroot directory %q does not exist or is not a directory", absACME)
		}
		acmeReal = absACME
		if resolved, rErr := filepath.EvalSymlinks(absACME); rErr == nil {
			acmeReal = resolved
		}
	}
	return redirectAddr, acmeReal, nil
}

// CheckConflictingTLSFlags rejects combining -https (ephemeral local CA) with -tls-cert/-tls-key.
func CheckConflictingTLSFlags(cfg Config) error {
	if !cfg.HTTPS {
		return nil
	}
	if strings.TrimSpace(cfg.TLSCert) != "" || strings.TrimSpace(cfg.TLSKey) != "" {
		return errors.New("conflicting TLS settings: cannot combine -https (ephemeral local CA) with -tls-cert/-tls-key")
	}
	for hostKey, sc := range cfg.Sites {
		if strings.TrimSpace(sc.TLSCert) != "" || strings.TrimSpace(sc.TLSKey) != "" {
			return fmt.Errorf("conflicting TLS settings: cannot combine top-level 'https: true' with site %q 'tls-cert'/'tls-key'", hostKey)
		}
	}
	return nil
}

// CheckRootlessSiteHasRoutes rejects a virtual host with no "root", "proxy", or "rewrite".
func CheckRootlessSiteHasRoutes(cfg Config, rootless bool) error {
	if !rootless {
		return nil
	}
	for _, list := range [][]string{cfg.ProxyRules, cfg.RewriteSpecs} {
		for _, rule := range list {
			if strings.TrimSpace(rule) != "" {
				return nil
			}
		}
	}
	return errors.New("no \"root\", \"proxy\" or \"rewrite\" configured (set \"root\" to serve static files)")
}

// CompileSingleSitePlan validates and pre-parses a single site's configuration without opening
// file descriptors or spawning background goroutines.
func CompileSingleSitePlan(scope string, cfg Config, allowProxyOnly, emitRuntimeLogs bool) (*SitePlan, []string, error) {
	if cfg.LogFormat != "" && cfg.LogFormat != "text" && cfg.LogFormat != "json" {
		return nil, nil, fmt.Errorf("%sinvalid log format %q (want text or json)", scope, cfg.LogFormat)
	}
	if cfg.MaxBodyBytes < 0 {
		return nil, nil, fmt.Errorf("%sinvalid max-body-bytes %d (must be >= 0)", scope, cfg.MaxBodyBytes)
	}
	if cfg.ProxyTimeout < 0 {
		return nil, nil, fmt.Errorf("%sinvalid proxy-timeout %s (must be >= 0)", scope, cfg.ProxyTimeout)
	}
	if cfg.MaxConns < 0 {
		return nil, nil, fmt.Errorf("%sinvalid max-conns %d (must be >= 0)", scope, cfg.MaxConns)
	}
	if cfg.MaxConnsPerIP < 0 {
		return nil, nil, fmt.Errorf("%sinvalid max-conns-per-ip %d (must be >= 0)", scope, cfg.MaxConnsPerIP)
	}

	rootless := allowProxyOnly && strings.TrimSpace(cfg.RootDir) == ""
	if err := CheckRootlessSiteHasRoutes(cfg, rootless); err != nil {
		return nil, nil, fmt.Errorf("%s%w", scope, err)
	}

	hasStaticRoot := !rootless
	var rootAbs, rootReal string
	if hasStaticRoot {
		var err error
		rootAbs, err = filepath.Abs(cfg.RootDir)
		if err != nil {
			return nil, nil, fmt.Errorf("%s%w", scope, err)
		}
		info, err := os.Stat(rootAbs)
		if err != nil || !info.IsDir() {
			return nil, nil, fmt.Errorf("%sroot directory %q does not exist or is not a directory", scope, rootAbs)
		}
		rootReal = rootAbs
		if resolved, err := filepath.EvalSymlinks(rootAbs); err == nil {
			rootReal = resolved
		}
	}

	var warnings []string

	trustedNets, err := ingress.ParseTrustedProxyNets(cfg.TrustedProxies)
	if err != nil {
		return nil, nil, fmt.Errorf("%s%w", scope, err)
	}
	if cfg.TrustProxy && len(trustedNets) == 0 {
		warnings = append(warnings, fmt.Sprintf("%strust-proxy is enabled without trusted-proxies CIDRs (trusts X-Forwarded-* from all peers)", scope))
		if emitRuntimeLogs {
			log.Printf("security warning: -trust-proxy trusts X-Forwarded-* headers from all peers; prefer -trusted-proxies <CIDR,...> whenever zerven is directly reachable")
		}
	}

	var immutablePrefixes []ingress.RoutePrefix
	for _, rawImm := range cfg.ImmutablePrefixes {
		if strings.TrimSpace(rawImm) == "" {
			continue
		}
		rp, pErr := ingress.ParseRoutePrefix(rawImm)
		if pErr != nil {
			return nil, nil, fmt.Errorf("%simmutable prefix %q: %w", scope, rawImm, pErr)
		}
		immutablePrefixes = append(immutablePrefixes, rp)
	}
	ingress.SortByRoutePrefixDesc(immutablePrefixes, func(rp ingress.RoutePrefix) ingress.RoutePrefix { return rp })

	rewrites, err := ingress.ParseRewriteRules(cfg.RewriteSpecs)
	if err != nil {
		return nil, nil, fmt.Errorf("%s%w", scope, err)
	}

	proxyPrefixes, pw, err := proxy.InspectProxySpecsWithPrefixes(scope, cfg.ProxyRules, cfg.LBStrategy)
	if err != nil {
		return nil, nil, err
	}
	warnings = append(warnings, pw...)

	headerPolicy, err := ingress.ParseHeaderPolicy(scope, cfg.EnableCORS, cfg.HeaderSpecs)
	if err != nil {
		return nil, nil, err
	}

	ipACL, err := ingress.ParseIPAccessControl(cfg.IPACLSpecs)
	if err != nil {
		return nil, nil, fmt.Errorf("%s%w", scope, err)
	}

	authGuard, err := ingress.ParseBasicAuthGuard(cfg.BasicAuthSpecs, emitRuntimeLogs)
	if err != nil {
		return nil, nil, fmt.Errorf("%s%w", scope, err)
	}
	if authGuard.HasLegacySHA256() {
		warnings = append(warnings, fmt.Sprintf("%sbasic-auth uses unsalted 'sha256:' digest(s); migrate to salted 600k-iter PBKDF2 via 'zerven hash-password'", scope))
	}
	if cfg.SPAMode && (ipACL.HasScopedPrefix("/index.html") || authGuard.HasScopedPrefix("/index.html")) {
		warnings = append(warnings, fmt.Sprintf("%srule scoped to '/index.html=' under -spa governs the SPA shell across '/' and fallback routes; prefer site-wide '/' scope for clarity", scope))
	}

	if strings.TrimSpace(cfg.EnvPrefix) != "" {
		if _, err := static.ValidateEnvPrefixes(cfg.EnvPrefix); err != nil {
			return nil, nil, fmt.Errorf("%s%w", scope, err)
		}
		if !static.IsValidEnvGlobalIdent(cfg.EnvGlobal) {
			return nil, nil, fmt.Errorf("%sinvalid -env-global identifier %q", scope, cfg.EnvGlobal)
		}
	}

	return &SitePlan{
		Scope:             scope,
		Cfg:               cfg,
		SuppressHSTS:      cfg.HTTPS,
		HasStaticRoot:     hasStaticRoot,
		RootAbs:           rootAbs,
		RootReal:          rootReal,
		TrustedNets:       trustedNets,
		ImmutablePrefixes: immutablePrefixes,
		ProxyPrefixes:     proxyPrefixes,
		Rewrites:          rewrites,
		IPACL:             ipACL,
		AuthGuard:         authGuard,
		HeaderPolicy:      headerPolicy,
	}, warnings, nil
}

// CompileServerPlan is the single validation and compilation entrypoint shared by
// `zerven validate` (emitRuntimeLogs=false) and live server startup (emitRuntimeLogs=true).
func CompileServerPlan(cfg Config, emitRuntimeLogs bool) (*ServerPlan, []string, error) {
	if err := CheckConflictingTLSFlags(cfg); err != nil {
		return nil, nil, err
	}
	redirectAddr, acmeReal, err := validateCompanionHTTPListenerSettings(cfg)
	if err != nil {
		return nil, nil, err
	}

	if len(cfg.Sites) == 0 {
		sp, warnings, err := CompileSingleSitePlan("", cfg, false, emitRuntimeLogs)
		if err != nil {
			return nil, nil, err
		}
		return &ServerPlan{
			Cfg:              cfg,
			IsVHost:          false,
			TrustedNets:      sp.TrustedNets,
			HeaderPolicy:     sp.HeaderPolicy,
			HTTPRedirectAddr: redirectAddr,
			ACMEWebrootReal:  acmeReal,
			Single:           sp,
		}, warnings, nil
	}

	if cfg.LogFormat != "" && cfg.LogFormat != "text" && cfg.LogFormat != "json" {
		return nil, nil, fmt.Errorf("invalid log format %q (want text or json)", cfg.LogFormat)
	}
	trustedNets, err := ingress.ParseTrustedProxyNets(cfg.TrustedProxies)
	if err != nil {
		return nil, nil, err
	}
	topHeaderPolicy, err := ingress.ParseHeaderPolicy("", cfg.EnableCORS, cfg.HeaderSpecs)
	if err != nil {
		return nil, nil, err
	}

	rawHosts := make([]string, 0, len(cfg.Sites))
	for h := range cfg.Sites {
		rawHosts = append(rawHosts, h)
	}
	sort.Strings(rawHosts)

	var warnings []string
	exact := make(map[string]bool, len(cfg.Sites))
	wildcards := make(map[string]bool)
	sites := make([]NamedSitePlan, 0, len(cfg.Sites))

	for _, rawHost := range rawHosts {
		siteCfg := cfg.Sites[rawHost]
		if siteCfg.HTTPS {
			return nil, nil, fmt.Errorf("site %q: 'https' is a listener-level setting and cannot be configured per site", rawHost)
		}
		if siteCfg.Watch {
			return nil, nil, fmt.Errorf("site %q: 'watch' is a listener-level setting and cannot be configured per site", rawHost)
		}
		if siteCfg.EnableMetrics {
			return nil, nil, fmt.Errorf("site %q: 'metrics' is a listener-level setting and cannot be configured per site", rawHost)
		}
		if strings.TrimSpace(siteCfg.HTTPRedirectAddr) != "" {
			return nil, nil, fmt.Errorf("site %q: 'http-redirect-addr' is a listener-level setting and cannot be configured per site", rawHost)
		}
		if strings.TrimSpace(siteCfg.ACMEWebroot) != "" {
			return nil, nil, fmt.Errorf("site %q: 'acme-webroot' is a listener-level setting and cannot be configured per site", rawHost)
		}
		pattern, pErr := httpx.NormalizeSitePattern(rawHost)
		if pErr != nil {
			return nil, nil, pErr
		}
		if strings.HasPrefix(pattern, "*.") {
			suffix := pattern[1:]
			if wildcards[suffix] {
				return nil, nil, fmt.Errorf("duplicate wildcard site %q", rawHost)
			}
			wildcards[suffix] = true
		} else {
			if exact[pattern] {
				return nil, nil, fmt.Errorf("duplicate site %q", rawHost)
			}
			exact[pattern] = true
		}
		siteCfg.Sites = nil
		sp, sw, sErr := CompileSingleSitePlan(fmt.Sprintf("site %q: ", rawHost), siteCfg, true, emitRuntimeLogs)
		if sErr != nil {
			return nil, nil, sErr
		}
		sp.SuppressHSTS = cfg.HTTPS
		warnings = append(warnings, sw...)
		sites = append(sites, NamedSitePlan{
			RawHost: rawHost,
			Pattern: pattern,
			Plan:    sp,
		})
	}

	var fallback *SitePlan
	if strings.TrimSpace(cfg.RootDir) != "" || len(cfg.ProxyRules) > 0 {
		fbCfg := cfg
		fbCfg.Sites = nil
		sp, dw, dErr := CompileSingleSitePlan("default site: ", fbCfg, true, emitRuntimeLogs)
		if dErr != nil {
			return nil, nil, dErr
		}
		sp.SuppressHSTS = cfg.HTTPS
		warnings = append(warnings, dw...)
		fallback = sp
	}

	return &ServerPlan{
		Cfg:              cfg,
		IsVHost:          true,
		TrustedNets:      trustedNets,
		HeaderPolicy:     topHeaderPolicy,
		HTTPRedirectAddr: redirectAddr,
		ACMEWebrootReal:  acmeReal,
		Sites:            sites,
		Fallback:         fallback,
	}, warnings, nil
}

// InspectConfig validates cfg purely (plus TLS keypair readability and leaf expiry) without spawning background goroutines.
func InspectConfig(cfg Config) ([]string, error) {
	_, warnings, err := CompileServerPlan(cfg, false)
	if err != nil {
		return nil, err
	}
	sel, err := BuildCertSelector(cfg, time.Hour)
	if err != nil {
		return nil, err
	}
	if sel != nil {
		now := time.Now().UTC()
		for _, ci := range sel.CertificateExpiries() {
			if now.After(ci.NotAfter) {
				return warnings, fmt.Errorf("tls-cert %q (site %q) expired at %s", ci.CertPath, ci.Site, ci.NotAfter.UTC().Format(time.RFC3339))
			}
			// Warn on production certificates (total lifetime >= 7 days) expiring within 14 days.
			if ci.NotAfter.Sub(ci.NotBefore) >= 7*24*time.Hour {
				rem := ci.NotAfter.Sub(now)
				if rem < 14*24*time.Hour {
					warnings = append(warnings, fmt.Sprintf("tls-cert %q (site %q) expires in %.1f days (%s)",
						ci.CertPath, ci.Site, rem.Hours()/24.0, ci.NotAfter.UTC().Format(time.RFC3339)))
				}
			}
		}
	}
	return warnings, nil
}

// ValidateConfig verifies cfg without spawning background goroutines or binding a network listener.
func ValidateConfig(cfg Config) error {
	_, err := InspectConfig(cfg)
	return err
}

// ValidateConfigStrict runs InspectConfig and fails closed when any security warning is present.
func ValidateConfigStrict(cfg Config) ([]string, error) {
	warnings, err := InspectConfig(cfg)
	if err != nil {
		return warnings, err
	}
	if len(warnings) > 0 {
		return warnings, fmt.Errorf("strict validation failed with %d security warning(s): %s", len(warnings), strings.Join(warnings, "; "))
	}
	return nil, nil
}
