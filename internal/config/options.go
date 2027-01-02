package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
)

// OptionSpec defines a single declarative server option once across CLI flags,
// arg reordering, zerven.json decoding, per-site inheritance, and docs parity tests.
type OptionSpec struct {
	Key           string
	Usage         string
	IsBool        bool
	ListenerOnly  bool
	InheritToSite bool
	BindFlag      func(fs *flag.FlagSet, b *BoundServerFlags)
	ApplyFlag     func(b *BoundServerFlags, dst *Config, explicit map[string]bool)
	ApplyJSON     func(raw json.RawMessage, explicit bool, dst *Config) error
	Inherit       func(parent Config, site *Config)
}

// BoundServerFlags holds intermediate CLI flag storage bound onto a FlagSet.
type BoundServerFlags struct {
	Cfg          Config
	ImmutableRaw string
	ProxyFlags   MultiFlag
	RewriteFlags MultiFlag
	BasicAuth    MultiFlag
	IPACLFlags   MultiFlag
	HeaderFlags  MultiFlag
	TrustedProxy MultiFlag
}

func decodeNonNull[T any](raw json.RawMessage, fn func(T)) error {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var v T
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("unexpected trailing tokens")
	}
	fn(v)
	return nil
}

// ServerOptions is the single source of truth for all zerven server configuration keys.
var ServerOptions = []OptionSpec{
	{
		Key:   "root",
		Usage: "Directory to serve (or pass as first positional argument)",
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.StringVar(&b.Cfg.RootDir, "root", ".", "Directory to serve (or pass as first positional argument)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v string) {
				if !explicit {
					dst.RootDir = v
				}
			})
		},
	},
	{
		Key:    "spa",
		Usage:  "Enable chunk-safe SPA mode (fallback unknown routes to /index.html)",
		IsBool: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.BoolVar(&b.Cfg.SPAMode, "spa", false, "Enable chunk-safe SPA mode (fallback unknown routes to /index.html)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v bool) {
				if !explicit {
					dst.SPAMode = v
				}
			})
		},
	},
	{
		Key:    "list",
		Usage:  "Enable HTML directory listing when index.html is absent",
		IsBool: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.BoolVar(&b.Cfg.DirListing, "list", false, "Enable HTML directory listing when index.html is absent")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v bool) {
				if !explicit {
					dst.DirListing = v
				}
			})
		},
	},
	{
		Key:           "dotfiles",
		Usage:         "Allow serving and listing dotfiles/directories outside /.well-known/",
		IsBool:        true,
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.BoolVar(&b.Cfg.AllowDotfiles, "dotfiles", false, "Allow serving and listing dotfiles/directories outside /.well-known/")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v bool) {
				if !explicit {
					dst.AllowDotfiles = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.AllowDotfiles = parent.AllowDotfiles },
	},
	{
		Key:           "gzip",
		Usage:         "Serve .br/.zst/.gz sidecars + pooled stdlib live gzip",
		IsBool:        true,
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.BoolVar(&b.Cfg.EnableCompression, "gzip", true, "Serve .br/.zst/.gz sidecars + pooled stdlib live gzip")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v bool) {
				if !explicit {
					dst.EnableCompression = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.EnableCompression = parent.EnableCompression },
	},
	{
		Key:           "cors",
		Usage:         "Add permissive CORS headers (Access-Control-Allow-Origin: *)",
		IsBool:        true,
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.BoolVar(&b.Cfg.EnableCORS, "cors", false, "Add permissive CORS headers (Access-Control-Allow-Origin: *)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v bool) {
				if !explicit {
					dst.EnableCORS = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.EnableCORS = parent.EnableCORS },
	},
	{
		Key:           "header",
		Usage:         "Custom response header override/suppression (repeatable): '[/prefix/=]Header-Name: [value]'",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.Var(&b.HeaderFlags, "header", "Custom response header override/suppression (repeatable): '[/prefix/=]Header-Name: [value]'")
		},
		ApplyFlag: func(b *BoundServerFlags, dst *Config, _ map[string]bool) {
			dst.HeaderSpecs = b.HeaderFlags
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v []string) {
				if !explicit {
					dst.HeaderSpecs = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) {
			site.HeaderSpecs = append([]string(nil), parent.HeaderSpecs...)
		},
	},
	{
		Key:           "quiet",
		Usage:         "Disable per-request access logs (recommended for benchmarks)",
		IsBool:        true,
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.BoolVar(&b.Cfg.Quiet, "quiet", false, "Disable per-request access logs (recommended for benchmarks)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v bool) {
				if !explicit {
					dst.Quiet = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.Quiet = parent.Quiet },
	},
	{
		Key:           "log-format",
		Usage:         "Access log format: text or json",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.StringVar(&b.Cfg.LogFormat, "log-format", "text", "Access log format: text or json")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v string) {
				if !explicit {
					dst.LogFormat = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.LogFormat = parent.LogFormat },
	},
	{
		Key:           "immutable",
		Usage:         "Comma-separated URL prefixes for 1-year immutable caching",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.StringVar(&b.ImmutableRaw, "immutable", "/assets/", "Comma-separated URL prefixes for 1-year immutable caching")
		},
		ApplyFlag: func(b *BoundServerFlags, dst *Config, _ map[string]bool) {
			var imm []string
			for _, p := range strings.Split(b.ImmutableRaw, ",") {
				if p = strings.TrimSpace(p); p != "" {
					imm = append(imm, p)
				}
			}
			dst.ImmutablePrefixes = imm
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v []string) {
				if !explicit {
					dst.ImmutablePrefixes = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) {
			site.ImmutablePrefixes = append([]string(nil), parent.ImmutablePrefixes...)
		},
	},
	{
		Key:   "proxy",
		Usage: "Reverse proxy / LB pool rule (repeatable): [strip:]/api/=http://host1:8001,http://host2:8002",
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.Var(&b.ProxyFlags, "proxy", "Reverse proxy / LB pool rule (repeatable): [strip:]/api/=http://host1:8001,http://host2:8002")
		},
		ApplyFlag: func(b *BoundServerFlags, dst *Config, _ map[string]bool) {
			dst.ProxyRules = b.ProxyFlags
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v []string) {
				if !explicit {
					dst.ProxyRules = v
				}
			})
		},
	},
	{
		Key:           "proxy-strip",
		Usage:         "Strip matched -proxy path prefix before forwarding upstream (e.g. /api/users -> /users)",
		IsBool:        true,
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.BoolVar(&b.Cfg.ProxyStrip, "proxy-strip", false, "Strip matched -proxy path prefix before forwarding upstream (e.g. /api/users -> /users)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v bool) {
				if !explicit {
					dst.ProxyStrip = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.ProxyStrip = parent.ProxyStrip },
	},
	{
		Key:           "proxy-timeout",
		Usage:         "Maximum wait for an upstream backend's first response header (default 60s)",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.DurationVar(&b.Cfg.ProxyTimeout, "proxy-timeout", 60*time.Second, "Maximum wait for an upstream backend's first response header (default 60s)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			var durStr *string
			if err := json.Unmarshal(raw, &durStr); err != nil {
				return err
			}
			if durStr == nil {
				return nil
			}
			d, err := time.ParseDuration(*durStr)
			if err != nil {
				return fmt.Errorf("proxy-timeout: %w", err)
			}
			if !explicit {
				dst.ProxyTimeout = d
			}
			return nil
		},
		Inherit: func(parent Config, site *Config) { site.ProxyTimeout = parent.ProxyTimeout },
	},
	{
		Key:           "lb-strategy",
		Usage:         "Load-balancing strategy: round-robin, least-conn, or ip-hash",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.StringVar(&b.Cfg.LBStrategy, "lb-strategy", "round-robin", "Load-balancing strategy: round-robin, least-conn, or ip-hash")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v string) {
				if !explicit {
					dst.LBStrategy = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.LBStrategy = parent.LBStrategy },
	},
	{
		Key:           "lb-health-path",
		Usage:         "Active health check path for multi-backend pools (empty to disable)",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.StringVar(&b.Cfg.LBHealthPath, "lb-health-path", "/healthz", "Active health check path for multi-backend pools (empty to disable)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v string) {
				if !explicit {
					dst.LBHealthPath = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.LBHealthPath = parent.LBHealthPath },
	},
	{
		Key:           "lb-health-interval",
		Usage:         "Active health check interval for multi-backend pools",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.DurationVar(&b.Cfg.LBHealthInterval, "lb-health-interval", 5*time.Second, "Active health check interval for multi-backend pools")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			var durStr *string
			if err := json.Unmarshal(raw, &durStr); err != nil {
				return err
			}
			if durStr == nil {
				return nil
			}
			interval, err := time.ParseDuration(*durStr)
			if err != nil {
				return fmt.Errorf("lb-health-interval: %w", err)
			}
			if !explicit {
				dst.LBHealthInterval = interval
			}
			return nil
		},
		Inherit: func(parent Config, site *Config) { site.LBHealthInterval = parent.LBHealthInterval },
	},
	{
		Key:   "rewrite",
		Usage: "RE2 regex rewrite/redirect rule (repeatable): '^/old/(.*)$=/new/$1[:301|302|307|308]'",
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.Var(&b.RewriteFlags, "rewrite", "RE2 regex rewrite/redirect rule (repeatable): '^/old/(.*)$=/new/$1[:301|302|307|308]'")
		},
		ApplyFlag: func(b *BoundServerFlags, dst *Config, _ map[string]bool) {
			dst.RewriteSpecs = b.RewriteFlags
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v []string) {
				if !explicit {
					dst.RewriteSpecs = v
				}
			})
		},
	},
	{
		Key:           "basic-auth",
		Usage:         "Constant-time HTTP Basic Auth rule (repeatable): '[/prefix/=]user:$pbkdf2-sha256$...'",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.Var(&b.BasicAuth, "basic-auth", "Constant-time HTTP Basic Auth rule (repeatable): '[/prefix/=]user:$pbkdf2-sha256$...'")
		},
		ApplyFlag: func(b *BoundServerFlags, dst *Config, _ map[string]bool) {
			dst.BasicAuthSpecs = b.BasicAuth
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v []string) {
				if !explicit {
					dst.BasicAuthSpecs = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) {
			site.BasicAuthSpecs = append([]string(nil), parent.BasicAuthSpecs...)
		},
	},
	{
		Key:           "ip-acl",
		Usage:         "Ordered IP/CIDR access rule (repeatable): '[/prefix/=]allow <ip|cidr|all>' or '[/prefix/=]deny <ip|cidr|all>'",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.Var(&b.IPACLFlags, "ip-acl", "Ordered IP/CIDR access rule (repeatable): '[/prefix/=]allow <ip|cidr|all>' or '[/prefix/=]deny <ip|cidr|all>'")
		},
		ApplyFlag: func(b *BoundServerFlags, dst *Config, _ map[string]bool) {
			dst.IPACLSpecs = b.IPACLFlags
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v []string) {
				if !explicit {
					dst.IPACLSpecs = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) {
			site.IPACLSpecs = append([]string(nil), parent.IPACLSpecs...)
		},
	},
	{
		Key:           "rate",
		Usage:         "Per-IP steady rate limit in requests/sec (0 = disabled)",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.Float64Var(&b.Cfg.RatePerSec, "rate", 0, "Per-IP steady rate limit in requests/sec (0 = disabled)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v float64) {
				if !explicit {
					dst.RatePerSec = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.RatePerSec = parent.RatePerSec },
	},
	{
		Key:           "burst",
		Usage:         "Per-IP token-bucket burst allowance (defaults to ceil(-rate))",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.IntVar(&b.Cfg.RateBurst, "burst", 0, "Per-IP token-bucket burst allowance (defaults to ceil(-rate))")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v int) {
				if !explicit {
					dst.RateBurst = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.RateBurst = parent.RateBurst },
	},
	{
		Key:           "max-conns",
		Usage:         "Maximum concurrent in-flight HTTP/SSE/WebSocket streams per site (0 = unlimited)",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.IntVar(&b.Cfg.MaxConns, "max-conns", 0, "Maximum concurrent in-flight HTTP/SSE/WebSocket streams per site (0 = unlimited)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v int) {
				if !explicit {
					dst.MaxConns = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.MaxConns = parent.MaxConns },
	},
	{
		Key:           "max-conns-per-ip",
		Usage:         "Maximum concurrent in-flight HTTP/SSE/WebSocket streams per client IP / IPv6 /64 (0 = unlimited)",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.IntVar(&b.Cfg.MaxConnsPerIP, "max-conns-per-ip", 0, "Maximum concurrent in-flight HTTP/SSE/WebSocket streams per client IP / IPv6 /64 (0 = unlimited)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v int) {
				if !explicit {
					dst.MaxConnsPerIP = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.MaxConnsPerIP = parent.MaxConnsPerIP },
	},
	{
		Key:          "metrics",
		Usage:        "Expose zero-dependency Prometheus /metrics (restricted to loopback or -basic-auth)",
		IsBool:       true,
		ListenerOnly: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.BoolVar(&b.Cfg.EnableMetrics, "metrics", false, "Expose zero-dependency Prometheus /metrics (restricted to loopback or -basic-auth)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v bool) {
				if !explicit {
					dst.EnableMetrics = v
				}
			})
		},
	},
	{
		Key:           "trust-proxy",
		Usage:         "Trust X-Forwarded-* headers from all peers (prefer -trusted-proxies outside isolated pods)",
		IsBool:        true,
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.BoolVar(&b.Cfg.TrustProxy, "trust-proxy", false, "Trust X-Forwarded-* headers from all peers (prefer -trusted-proxies outside isolated pods)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v bool) {
				if !explicit {
					dst.TrustProxy = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.TrustProxy = parent.TrustProxy },
	},
	{
		Key:           "trusted-proxies",
		Usage:         "Comma-separated CIDR(s) or IP(s) allowed to supply X-Forwarded-* / X-Real-IP headers",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.Var(&b.TrustedProxy, "trusted-proxies", "Comma-separated CIDR(s) or IP(s) allowed to supply X-Forwarded-* / X-Real-IP headers")
		},
		ApplyFlag: func(b *BoundServerFlags, dst *Config, _ map[string]bool) {
			dst.TrustedProxies = b.TrustedProxy
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v []string) {
				if !explicit {
					dst.TrustedProxies = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) {
			site.TrustedProxies = append([]string(nil), parent.TrustedProxies...)
		},
	},
	{
		Key:           "max-body-bytes",
		Usage:         "Maximum proxied request body size in bytes (default 10 MiB; pass -max-body-bytes 0 for unlimited)",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.Int64Var(&b.Cfg.MaxBodyBytes, "max-body-bytes", 0, "Maximum proxied request body size in bytes (default 10 MiB; pass -max-body-bytes 0 for unlimited)")
		},
		ApplyFlag: func(b *BoundServerFlags, dst *Config, explicit map[string]bool) {
			dst.MaxBodyBytesUnlimited = explicit["max-body-bytes"] && b.Cfg.MaxBodyBytes == 0
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v int64) {
				if !explicit {
					dst.MaxBodyBytes = v
					dst.MaxBodyBytesUnlimited = v == 0
				}
			})
		},
		Inherit: func(parent Config, site *Config) {
			site.MaxBodyBytes = parent.MaxBodyBytes
			site.MaxBodyBytesUnlimited = parent.MaxBodyBytesUnlimited
		},
	},
	{
		Key:           "env-prefix",
		Usage:         "Comma-separated env var prefixes to inject in-memory into index.html & /__env.js (e.g. PUBLIC_)",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.StringVar(&b.Cfg.EnvPrefix, "env-prefix", "", "Comma-separated env var prefixes to inject in-memory into index.html & /__env.js (e.g. PUBLIC_)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v string) {
				if !explicit {
					dst.EnvPrefix = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.EnvPrefix = parent.EnvPrefix },
	},
	{
		Key:           "env-global",
		Usage:         "Window global variable name for runtime env injection (window.<name>)",
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.StringVar(&b.Cfg.EnvGlobal, "env-global", "__ENV__", "Window global variable name for runtime env injection (window.<name>)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v string) {
				if !explicit {
					dst.EnvGlobal = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.EnvGlobal = parent.EnvGlobal },
	},
	{
		Key:           "debug-headers",
		Usage:         "Emit diagnostic X-Upstream-Backend header on reverse-proxied responses (off by default)",
		IsBool:        true,
		InheritToSite: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.BoolVar(&b.Cfg.DebugHeaders, "debug-headers", false, "Emit diagnostic X-Upstream-Backend header on reverse-proxied responses (off by default)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v bool) {
				if !explicit {
					dst.DebugHeaders = v
				}
			})
		},
		Inherit: func(parent Config, site *Config) { site.DebugHeaders = parent.DebugHeaders },
	},
	{
		Key:          "watch",
		Usage:        "Live-reload connected browser tabs via SSE when files under root change (local dev)",
		IsBool:       true,
		ListenerOnly: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.BoolVar(&b.Cfg.Watch, "watch", false, "Live-reload connected browser tabs via SSE when files under root change (local dev)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v bool) {
				if !explicit {
					dst.Watch = v
				}
			})
		},
	},
	{
		Key:          "https",
		Usage:        "Serve HTTPS + HTTP/2 using an in-memory ECDSA P-256 cert signed by ~/.zerven CA (run 'zerven trust' once)",
		IsBool:       true,
		ListenerOnly: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.BoolVar(&b.Cfg.HTTPS, "https", false, "Serve HTTPS + HTTP/2 using an in-memory ECDSA P-256 cert signed by ~/.zerven CA (run 'zerven trust' once)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v bool) {
				if !explicit {
					dst.HTTPS = v
				}
			})
		},
	},
	{
		Key:   "tls-cert",
		Usage: "Path to TLS certificate PEM (enables HTTPS & HTTP/2; auto-reloads on renewal)",
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.StringVar(&b.Cfg.TLSCert, "tls-cert", "", "Path to TLS certificate PEM (enables HTTPS & HTTP/2; auto-reloads on renewal)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v string) {
				if !explicit {
					dst.TLSCert = v
				}
			})
		},
	},
	{
		Key:   "tls-key",
		Usage: "Path to TLS private key PEM (auto-reloads on renewal)",
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.StringVar(&b.Cfg.TLSKey, "tls-key", "", "Path to TLS private key PEM (auto-reloads on renewal)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v string) {
				if !explicit {
					dst.TLSKey = v
				}
			})
		},
	},
	{
		Key:          "http-redirect-addr",
		Usage:        "Companion plain-HTTP listener address that 308-redirects to HTTPS (e.g. :80)",
		ListenerOnly: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.StringVar(&b.Cfg.HTTPRedirectAddr, "http-redirect-addr", "", "Companion plain-HTTP listener address that 308-redirects to HTTPS (e.g. :80)")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v string) {
				if !explicit {
					dst.HTTPRedirectAddr = v
				}
			})
		},
	},
	{
		Key:          "acme-webroot",
		Usage:        "Webroot directory for serving RFC 8555 /.well-known/acme-challenge/<token> on -http-redirect-addr",
		ListenerOnly: true,
		BindFlag: func(fs *flag.FlagSet, b *BoundServerFlags) {
			fs.StringVar(&b.Cfg.ACMEWebroot, "acme-webroot", "", "Webroot directory for serving RFC 8555 /.well-known/acme-challenge/<token> on -http-redirect-addr")
		},
		ApplyJSON: func(raw json.RawMessage, explicit bool, dst *Config) error {
			return decodeNonNull(raw, func(v string) {
				if !explicit {
					dst.ACMEWebroot = v
				}
			})
		},
	},
}

var (
	serverOptionMap map[string]OptionSpec
	cliOnlyValueSet = map[string]bool{
		"-config": true, "--config": true,
		"-port": true, "--port": true,
		"-addr": true, "--addr": true,
		"-hash-password": true, "--hash-password": true,
		"-precompress": true, "--precompress": true,
		"-probe": true, "--probe": true,
		"-init": true, "--init": true,
		"-out": true, "--out": true,
	}
)

func init() {
	serverOptionMap = make(map[string]OptionSpec, len(ServerOptions))
	for _, opt := range ServerOptions {
		serverOptionMap[opt.Key] = opt
	}
}

// KnownJSONKeys returns every top-level JSON configuration key accepted by zerven.json.
func KnownJSONKeys() []string {
	keys := make([]string, 0, len(ServerOptions)+1)
	for _, opt := range ServerOptions {
		keys = append(keys, opt.Key)
	}
	keys = append(keys, "sites")
	return keys
}

// RegisterServerFlags binds all declarative server flags onto fs.
func RegisterServerFlags(fs *flag.FlagSet, b *BoundServerFlags) {
	for _, opt := range ServerOptions {
		if opt.BindFlag != nil {
			opt.BindFlag(fs, b)
		}
	}
}

// FinalizeBoundFlags copies multi-value and computed CLI flag state into b.Cfg.
func FinalizeBoundFlags(b *BoundServerFlags, explicit map[string]bool) Config {
	out := b.Cfg
	for _, opt := range ServerOptions {
		if opt.ApplyFlag != nil {
			opt.ApplyFlag(b, &out, explicit)
		}
	}
	return out
}

// IsValueFlag reports whether arg (such as "-port" or "--rewrite") consumes the next positional token.
func IsValueFlag(arg string) bool {
	if cliOnlyValueSet[arg] {
		return true
	}
	key := strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-")
	if opt, ok := serverOptionMap[key]; ok {
		return !opt.IsBool
	}
	return false
}

// ReorderArgsForStdlibFlag moves flags before positional arguments so `zerven ./dist -spa -port 3000` parses cleanly.
func ReorderArgsForStdlibFlag(args []string) []string {
	var flagsPart, posPart []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posPart = append(posPart, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagsPart = append(flagsPart, a)
			if !strings.Contains(a, "=") && IsValueFlag(a) && i+1 < len(args) {
				i++
				flagsPart = append(flagsPart, args[i])
			}
		} else {
			posPart = append(posPart, a)
		}
	}
	return append(flagsPart, posPart...)
}

// InheritSiteDefaults initializes a per-vhost site Config with all InheritToSite settings from parent.
func InheritSiteDefaults(parent Config) Config {
	site := Config{
		Environ:                parent.Environ,
		StreamWriteIdleTimeout: parent.StreamWriteIdleTimeout,
		StreamReadIdleTimeout:  parent.StreamReadIdleTimeout,
	}
	for _, opt := range ServerOptions {
		if opt.InheritToSite && opt.Inherit != nil {
			opt.Inherit(parent, &site)
		}
	}
	return site
}

func decodeStrictJSONObject(r io.Reader) (map[string]json.RawMessage, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("expected a JSON object")
	}
	var obj map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, errors.New("expected a JSON object")
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return nil, errors.New("expected only one JSON object")
	}
	return obj, nil
}

func applyObjectToConfig(obj map[string]json.RawMessage, explicit map[string]bool, isSite bool, siteKey string, dst *Config) error {
	// Validate all keys first in deterministic order.
	for k := range obj {
		if k == "sites" {
			if isSite {
				return fmt.Errorf("sites[%q]: nested sites are not supported", siteKey)
			}
			continue
		}
		opt, ok := serverOptionMap[k]
		if !ok {
			return fmt.Errorf("json: unknown field %q", k)
		}
		if isSite && opt.ListenerOnly && !bytes.Equal(bytes.TrimSpace(obj[k]), []byte("null")) {
			return fmt.Errorf("sites[%q]: '%s' is a listener-level setting and cannot be configured per site", siteKey, k)
		}
	}
	for _, opt := range ServerOptions {
		rawVal, present := obj[opt.Key]
		if !present {
			continue
		}
		if err := opt.ApplyJSON(rawVal, explicit[opt.Key], dst); err != nil {
			if isSite {
				return fmt.Errorf("sites[%q]: %w", siteKey, err)
			}
			return err
		}
	}
	return nil
}

// ApplyConfigFile decodes path (`zerven.json`) into cfg using the declare-once ServerOptions registry,
// preserving explicit CLI flag overrides on flags.
func ApplyConfigFile(path string, flags *flag.FlagSet, cfg *Config) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	obj, err := decodeStrictJSONObject(f)
	if err != nil {
		return err
	}

	explicit := make(map[string]bool)
	if flags != nil {
		flags.Visit(func(fl *flag.Flag) { explicit[fl.Name] = true })
	}

	if err := applyObjectToConfig(obj, explicit, false, "", cfg); err != nil {
		return err
	}

	_, hasTopRoot := obj["root"]
	if hasTopRoot && bytes.Equal(bytes.TrimSpace(obj["root"]), []byte("null")) {
		hasTopRoot = false
	}

	var rawSites map[string]json.RawMessage
	if sitesRaw, ok := obj["sites"]; ok && !bytes.Equal(bytes.TrimSpace(sitesRaw), []byte("null")) {
		if err := decodeNonNull(sitesRaw, func(m map[string]json.RawMessage) {
			rawSites = m
		}); err != nil {
			return fmt.Errorf("sites: %w", err)
		}
	}

	if flags != nil && flags.NArg() > 0 {
		cfg.RootDir = flags.Arg(0)
	} else if len(rawSites) > 0 && !hasTopRoot && !explicit["root"] {
		cfg.RootDir = ""
	}

	if len(rawSites) > 0 {
		sites := make(map[string]Config, len(rawSites))
		noExplicit := map[string]bool{}
		for hostKey, rawSite := range rawSites {
			siteObj, sErr := decodeStrictJSONObject(bytes.NewReader(rawSite))
			if sErr != nil {
				return fmt.Errorf("sites[%q]: %w", hostKey, sErr)
			}
			if _, err := httpx.NormalizeSitePattern(hostKey); err != nil {
				return err
			}
			siteCfg := InheritSiteDefaults(*cfg)
			if err := applyObjectToConfig(siteObj, noExplicit, true, hostKey, &siteCfg); err != nil {
				return err
			}
			sites[hostKey] = siteCfg
		}
		cfg.Sites = sites
	}
	return nil
}
