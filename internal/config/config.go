package config

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/tlsutil"
)

// MultiFlag collects repeatable string CLI flags (such as -proxy, -rewrite, -basic-auth, -trusted-proxies).
type MultiFlag []string

func (m *MultiFlag) String() string { return strings.Join(*m, "; ") }
func (m *MultiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

// Config holds declarative server settings for a single site or multi-domain virtual-host server.
type Config struct {
	RootDir                string
	SPAMode                bool
	DirListing             bool
	AllowDotfiles          bool
	EnableCompression      bool
	EnableCORS             bool
	HeaderSpecs            []string
	Quiet                  bool
	LogFormat              string
	ImmutablePrefixes      []string
	ProxyRules             []string
	ProxyStrip             bool
	ProxyTimeout           time.Duration
	LBStrategy             string
	LBHealthPath           string
	LBHealthInterval       time.Duration
	RewriteSpecs           []string
	RatePerSec             float64
	RateBurst              int
	MaxConns               int
	MaxConnsPerIP          int
	EnableMetrics          bool
	TrustProxy             bool
	TrustedProxies         []string
	MaxBodyBytes           int64
	MaxBodyBytesUnlimited  bool // True only when -max-body-bytes 0 or "max-body-bytes": 0 is explicitly set
	EnvPrefix              string
	EnvGlobal              string
	Environ                []string
	DebugHeaders           bool              // Opt-in X-Upstream-Backend diagnostic header (off by default)
	Watch                  bool              // Opt-in live browser auto-reload via SSE (/__zerven_reload)
	WatchInterval          time.Duration     // Optional poll interval override for tests (defaults to 350ms)
	StreamWriteIdleTimeout time.Duration     // Optional per-write sliding deadline override for tests (defaults to 60s)
	StreamReadIdleTimeout  time.Duration     // Optional per-read sliding deadline override for tests (defaults to 30s)
	HTTPS                  bool              // Opt-in ephemeral in-memory ECDSA P-256 HTTPS
	TLSCert                string            // Optional TLS certificate PEM path (hot-reloaded on mtime change)
	TLSKey                 string            // Optional TLS private key PEM path (hot-reloaded on mtime change)
	HTTPRedirectAddr       string            // Optional companion HTTP->HTTPS 308 redirect listener address (e.g. ":80")
	ACMEWebroot            string            // Optional directory serving strictly /.well-known/acme-challenge/<token> on redirect listener
	BasicAuthSpecs         []string          // Optional constant-time HTTP Basic Auth rules (`[/prefix/=]user:<hash>`)
	IPACLSpecs             []string          // Optional ordered IP/CIDR allow/deny rules (`[/prefix/=]allow|deny <ip|cidr|all>`)
	Sites                  map[string]Config // Optional Host-based virtual hosts (`"sites"` in zerven.json)
}

func anchorOnePath(p, baseDir string) string {
	s := strings.TrimSpace(p)
	if s == "" {
		return ""
	}
	if filepath.IsAbs(s) {
		return filepath.Clean(s)
	}
	if baseDir != "" {
		return filepath.Clean(filepath.Join(baseDir, s))
	}
	if abs, err := filepath.Abs(filepath.Clean(s)); err == nil {
		return abs
	}
	return filepath.Clean(s)
}

// AnchorConfigPaths resolves relative filesystem paths (`RootDir`, `TLSCert`, `TLSKey`,
// and per-vhost `Sites[*]`) deterministically against the directory containing `configFilePath`,
// while anchoring paths explicitly passed via CLI flags to the caller's working directory.
func AnchorConfigPaths(cfg Config, configFilePath string, cliExplicit ...map[string]bool) Config {
	var explicit map[string]bool
	if len(cliExplicit) > 0 {
		explicit = cliExplicit[0]
	}
	cwd, _ := os.Getwd()
	cfgDir := cwd
	if strings.TrimSpace(configFilePath) != "" {
		if absCfg, err := filepath.Abs(configFilePath); err == nil {
			cfgDir = filepath.Dir(absCfg)
		}
	}

	pickBase := func(flagName string) string {
		if explicit[flagName] || strings.TrimSpace(configFilePath) == "" {
			return cwd
		}
		return cfgDir
	}

	out := cfg
	out.RootDir = anchorOnePath(out.RootDir, pickBase("root"))
	out.TLSCert = anchorOnePath(out.TLSCert, pickBase("tls-cert"))
	out.TLSKey = anchorOnePath(out.TLSKey, pickBase("tls-key"))
	out.ACMEWebroot = anchorOnePath(out.ACMEWebroot, pickBase("acme-webroot"))

	if len(cfg.Sites) > 0 {
		anchoredSites := make(map[string]Config, len(cfg.Sites))
		for k, sc := range cfg.Sites {
			scCopy := sc
			scCopy.RootDir = anchorOnePath(scCopy.RootDir, cfgDir)
			scCopy.TLSCert = anchorOnePath(scCopy.TLSCert, cfgDir)
			scCopy.TLSKey = anchorOnePath(scCopy.TLSKey, cfgDir)
			anchoredSites[k] = scCopy
		}
		out.Sites = anchoredSites
	}
	return out
}

// CollectConfigTLSAndRootPaths resolves every configured TLSCert, TLSKey, and RootDir
// using AnchorConfigPaths so systemd LoadCredential= IDs match runtime resolution.
func CollectConfigTLSAndRootPaths(cfg Config, configFilePath string) (tlsFiles, rootDirs []string) {
	anchored := AnchorConfigPaths(cfg, configFilePath)
	seenTLS := make(map[string]bool)
	seenRoot := make(map[string]bool)

	addTLS := func(p string) {
		p = strings.TrimSpace(p)
		if p != "" && !seenTLS[p] {
			seenTLS[p] = true
			tlsFiles = append(tlsFiles, p)
		}
	}
	addRoot := func(p string) {
		p = strings.TrimSpace(p)
		if p != "" && !seenRoot[p] {
			seenRoot[p] = true
			rootDirs = append(rootDirs, p)
		}
	}

	addTLS(anchored.TLSCert)
	addTLS(anchored.TLSKey)
	addRoot(anchored.RootDir)
	addRoot(anchored.ACMEWebroot)
	for _, sc := range anchored.Sites {
		addTLS(sc.TLSCert)
		addTLS(sc.TLSKey)
		addRoot(sc.RootDir)
	}
	sort.Strings(tlsFiles)
	sort.Strings(rootDirs)
	return tlsFiles, rootDirs
}

// BuildCertSelector builds a tlsutil.MultiCertSelector from top-level and per-site TLS settings.
func BuildCertSelector(cfg Config, checkInterval time.Duration) (*tlsutil.MultiCertSelector, error) {
	var specs []tlsutil.SiteCertSpec
	for hostKey, sc := range cfg.Sites {
		specs = append(specs, tlsutil.SiteCertSpec{
			HostKey: hostKey,
			TLSCert: sc.TLSCert,
			TLSKey:  sc.TLSKey,
		})
	}
	return tlsutil.BuildMultiCertSelector(cfg.TLSCert, cfg.TLSKey, specs, checkInterval)
}
