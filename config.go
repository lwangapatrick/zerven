package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The file describes server settings, not one-shot commands or the process
// environment. Pointers distinguish omitted options from false, zero and "".
type fileConfig struct {
	RootDir           *string                `json:"root"`
	SPAMode           *bool                  `json:"spa"`
	DirListing        *bool                  `json:"list"`
	AllowDotfiles     *bool                  `json:"dotfiles"`
	EnableCompression *bool                  `json:"gzip"`
	EnableCORS        *bool                  `json:"cors"`
	Quiet             *bool                  `json:"quiet"`
	LogFormat         *string                `json:"log-format"`
	ImmutablePrefixes *[]string              `json:"immutable"`
	ProxyRules        *[]string              `json:"proxy"`
	ProxyStrip        *bool                  `json:"proxy-strip"`
	LBStrategy        *string                `json:"lb-strategy"`
	LBHealthPath      *string                `json:"lb-health-path"`
	LBHealthInterval  *string                `json:"lb-health-interval"`
	RewriteSpecs      *[]string              `json:"rewrite"`
	RatePerSec        *float64               `json:"rate"`
	RateBurst         *int                   `json:"burst"`
	TrustProxy        *bool                  `json:"trust-proxy"`
	TrustedProxies    *[]string              `json:"trusted-proxies"`
	MaxBodyBytes      *int64                 `json:"max-body-bytes"`
	EnvPrefix         *string                `json:"env-prefix"`
	EnvGlobal         *string                `json:"env-global"`
	DebugHeaders      *bool                  `json:"debug-headers"`
	Watch             *bool                  `json:"watch"`
	HTTPS             *bool                  `json:"https"`
	TLSCert           *string                `json:"tls-cert"`
	TLSKey            *string                `json:"tls-key"`
	BasicAuth         *[]string              `json:"basic-auth"`
	Sites             map[string]*fileConfig `json:"sites"`
}

func applyFieldsToConfig(file *fileConfig, explicit map[string]bool, cfg *Config) error {
	if file.LBHealthInterval != nil {
		interval, err := time.ParseDuration(*file.LBHealthInterval)
		if err != nil {
			return fmt.Errorf("lb-health-interval: %w", err)
		}
		if !explicit["lb-health-interval"] {
			cfg.LBHealthInterval = interval
		}
	}
	useFileValue(explicit["root"], &cfg.RootDir, file.RootDir)
	useFileValue(explicit["spa"], &cfg.SPAMode, file.SPAMode)
	useFileValue(explicit["list"], &cfg.DirListing, file.DirListing)
	useFileValue(explicit["dotfiles"], &cfg.AllowDotfiles, file.AllowDotfiles)
	useFileValue(explicit["gzip"], &cfg.EnableCompression, file.EnableCompression)
	useFileValue(explicit["cors"], &cfg.EnableCORS, file.EnableCORS)
	useFileValue(explicit["quiet"], &cfg.Quiet, file.Quiet)
	useFileValue(explicit["log-format"], &cfg.LogFormat, file.LogFormat)
	useFileValue(explicit["immutable"], &cfg.ImmutablePrefixes, file.ImmutablePrefixes)
	useFileValue(explicit["proxy"], &cfg.ProxyRules, file.ProxyRules)
	useFileValue(explicit["proxy-strip"], &cfg.ProxyStrip, file.ProxyStrip)
	useFileValue(explicit["lb-strategy"], &cfg.LBStrategy, file.LBStrategy)
	useFileValue(explicit["lb-health-path"], &cfg.LBHealthPath, file.LBHealthPath)
	useFileValue(explicit["rewrite"], &cfg.RewriteSpecs, file.RewriteSpecs)
	useFileValue(explicit["rate"], &cfg.RatePerSec, file.RatePerSec)
	useFileValue(explicit["burst"], &cfg.RateBurst, file.RateBurst)
	useFileValue(explicit["trust-proxy"], &cfg.TrustProxy, file.TrustProxy)
	useFileValue(explicit["trusted-proxies"], &cfg.TrustedProxies, file.TrustedProxies)
	if !explicit["max-body-bytes"] && file.MaxBodyBytes != nil {
		cfg.MaxBodyBytes = *file.MaxBodyBytes
		cfg.MaxBodyBytesUnlimited = *file.MaxBodyBytes == 0
	}
	useFileValue(explicit["env-prefix"], &cfg.EnvPrefix, file.EnvPrefix)
	useFileValue(explicit["env-global"], &cfg.EnvGlobal, file.EnvGlobal)
	useFileValue(explicit["debug-headers"], &cfg.DebugHeaders, file.DebugHeaders)
	useFileValue(explicit["watch"], &cfg.Watch, file.Watch)
	useFileValue(explicit["https"], &cfg.HTTPS, file.HTTPS)
	useFileValue(explicit["tls-cert"], &cfg.TLSCert, file.TLSCert)
	useFileValue(explicit["tls-key"], &cfg.TLSKey, file.TLSKey)
	useFileValue(explicit["basic-auth"], &cfg.BasicAuthSpecs, file.BasicAuth)
	return nil
}

func applyConfigFile(path string, flags *flag.FlagSet, cfg *Config) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	var file *fileConfig
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return err
	}
	if file == nil {
		return errors.New("expected a JSON object")
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("expected only one JSON object")
	}

	// The CLI has already populated cfg with its defaults and explicit values.
	// An explicit flag replaces the entire file option, including repeated rules.
	explicit := make(map[string]bool)
	if flags != nil {
		flags.Visit(func(fl *flag.Flag) { explicit[fl.Name] = true })
	}
	if err := applyFieldsToConfig(file, explicit, cfg); err != nil {
		return err
	}
	if flags != nil && flags.NArg() > 0 {
		cfg.RootDir = flags.Arg(0)
	} else if len(file.Sites) > 0 && file.RootDir == nil && !explicit["root"] {
		// When `sites` virtual hosts are defined without a top-level `root`,
		// do not implicitly serve the current working directory for unknown Host headers.
		cfg.RootDir = ""
	}

	if len(file.Sites) > 0 {
		sites := make(map[string]Config, len(file.Sites))
		noExplicit := map[string]bool{}
		for hostKey, siteFC := range file.Sites {
			if siteFC == nil {
				return fmt.Errorf("sites[%q]: expected a JSON object", hostKey)
			}
			if len(siteFC.Sites) > 0 {
				return fmt.Errorf("sites[%q]: nested sites are not supported", hostKey)
			}
			if siteFC.HTTPS != nil {
				return fmt.Errorf("sites[%q]: 'https' is a listener-level setting and cannot be configured per site", hostKey)
			}
			if siteFC.Watch != nil {
				return fmt.Errorf("sites[%q]: 'watch' is a listener-level setting and cannot be configured per site", hostKey)
			}
			if _, err := normalizeSitePattern(hostKey); err != nil {
				return err
			}
			siteCfg := Config{
				AllowDotfiles:         cfg.AllowDotfiles,
				EnableCompression:     cfg.EnableCompression,
				EnableCORS:            cfg.EnableCORS,
				Quiet:                 cfg.Quiet,
				LogFormat:             cfg.LogFormat,
				ImmutablePrefixes:     append([]string(nil), cfg.ImmutablePrefixes...),
				ProxyStrip:            cfg.ProxyStrip,
				LBStrategy:            cfg.LBStrategy,
				LBHealthPath:          cfg.LBHealthPath,
				LBHealthInterval:      cfg.LBHealthInterval,
				RatePerSec:            cfg.RatePerSec,
				RateBurst:             cfg.RateBurst,
				TrustProxy:            cfg.TrustProxy,
				TrustedProxies:        append([]string(nil), cfg.TrustedProxies...),
				MaxBodyBytes:          cfg.MaxBodyBytes,
				MaxBodyBytesUnlimited: cfg.MaxBodyBytesUnlimited,
				EnvPrefix:             cfg.EnvPrefix,
				EnvGlobal:             cfg.EnvGlobal,
				Environ:               cfg.Environ,
				DebugHeaders:          cfg.DebugHeaders,
				BasicAuthSpecs:        append([]string(nil), cfg.BasicAuthSpecs...),
			}
			if err := applyFieldsToConfig(siteFC, noExplicit, &siteCfg); err != nil {
				return fmt.Errorf("sites[%q]: %w", hostKey, err)
			}
			sites[hostKey] = siteCfg
		}
		cfg.Sites = sites
	}
	return nil
}

func useFileValue[T any](explicit bool, dst, value *T) {
	if !explicit && value != nil {
		*dst = *value
	}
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

// AnchorConfigPaths resolves all relative filesystem paths (`RootDir`, `TLSCert`, `TLSKey`,
// and per-vhost `Sites[*]`) deterministically against the directory containing `configFilePath`
// (without `os.Stat` / `fileExists` checks that fail under `0700` directories or `CWD=/` under systemd),
// while anchoring paths explicitly passed via CLI flags (`cliPaths`) to the caller's working directory.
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
