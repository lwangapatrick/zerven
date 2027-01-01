package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// ServiceOptions controls `zerven service` (`systemd` unit generation for Linux VMs).
type ServiceOptions struct {
	BinaryPath string
	ConfigPath string
	ListenAddr string
	TLSFiles   []string // Optional TLS cert/key paths (emits systemd LoadCredential= for 0600 root-owned Certbot keys)
	RootDirs   []string // Optional static document roots (adjusts ProtectHome when serving under /home)
}

// systemdCredentialID returns a deterministic systemd credential name (`tls-<16hex>`)
// for an absolute certificate or private-key path so `DynamicUser=yes` units can
// read `0600 root:root` Certbot files from `$CREDENTIALS_DIRECTORY` without root.
func systemdCredentialID(filePath string) string {
	clean := filepath.Clean(strings.TrimSpace(filePath))
	if abs, err := filepath.Abs(clean); err == nil {
		clean = abs
	}
	sum := sha256.Sum256([]byte(clean))
	return "tls-" + hex.EncodeToString(sum[:8])
}

// systemdQuoteArg safely quotes and escapes an argument for `ExecStart=` /
// `ExecStartPre=` or `LoadCredential=` (including `%%` specifier escaping so
// `%` in paths is never expanded as a systemd unit specifier).
func systemdQuoteArg(s string) string {
	if s == "" {
		return `""`
	}
	escaped := strings.ReplaceAll(s, "%", "%%")
	needsQuote := false
	for i := 0; i < len(escaped); i++ {
		c := escaped[i]
		if c <= ' ' || c == '"' || c == '\'' || c == '\\' || c == '$' || c == ';' {
			needsQuote = true
			break
		}
	}
	if !needsQuote {
		return escaped
	}
	var sb strings.Builder
	sb.WriteByte('"')
	for i := 0; i < len(escaped); i++ {
		c := escaped[i]
		switch c {
		case '\\', '"':
			sb.WriteByte('\\')
			sb.WriteByte(c)
		case '$':
			sb.WriteString("$$")
		default:
			if c < ' ' {
				sb.WriteByte(' ')
			} else {
				sb.WriteByte(c)
			}
		}
	}
	sb.WriteByte('"')
	return sb.String()
}

func isHomeDirectoryPath(p string) bool {
	clean := filepath.ToSlash(filepath.Clean(p))
	for _, prefix := range []string{"/home", "/Users", "/root"} {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true
		}
	}
	return false
}

func collectConfigTLSAndRootPaths(cfg Config, configFilePath string) (tlsFiles, rootDirs []string) {
	baseDir := ""
	if strings.TrimSpace(configFilePath) != "" {
		if absCfg, err := filepath.Abs(configFilePath); err == nil {
			baseDir = filepath.Dir(absCfg)
		}
	}
	resolveRel := func(p string) string {
		p = strings.TrimSpace(p)
		if p == "" {
			return ""
		}
		if !filepath.IsAbs(p) && baseDir != "" {
			if cand := filepath.Join(baseDir, p); fileExists(cand) {
				return filepath.Clean(cand)
			}
		}
		if abs, err := filepath.Abs(filepath.Clean(p)); err == nil {
			return abs
		}
		return filepath.Clean(p)
	}
	seenTLS := make(map[string]bool)
	addTLS := func(p string) {
		p = resolveRel(p)
		if p == "" {
			return
		}
		if !seenTLS[p] {
			seenTLS[p] = true
			tlsFiles = append(tlsFiles, p)
		}
	}
	addRoot := func(p string) {
		p = resolveRel(p)
		if p != "" {
			rootDirs = append(rootDirs, p)
		}
	}

	addTLS(cfg.TLSCert)
	addTLS(cfg.TLSKey)
	addRoot(cfg.RootDir)
	for _, sc := range cfg.Sites {
		addTLS(sc.TLSCert)
		addTLS(sc.TLSKey)
		addRoot(sc.RootDir)
	}
	sort.Strings(tlsFiles)
	sort.Strings(rootDirs)
	return tlsFiles, rootDirs
}

func fileExists(p string) bool {
	_, err := filepath.EvalSymlinks(p)
	return err == nil
}

// GenerateSystemdUnit produces a hardened `systemd` unit file for running `zerven`
// on Linux VMs and bare-metal servers without root privileges (`DynamicUser=yes` +
// `AmbientCapabilities=CAP_NET_BIND_SERVICE` for binding `:80` / `:443`, `LoadCredential=`
// for reading `0600 root:root` Certbot private keys, `ExecStartPre` validation, and
// `SIGHUP` reload).
func GenerateSystemdUnit(opts ServiceOptions) string {
	binPath := strings.TrimSpace(opts.BinaryPath)
	if binPath == "" {
		binPath = "/usr/local/bin/zerven"
	}
	cfgPath := strings.TrimSpace(opts.ConfigPath)
	if cfgPath == "" {
		cfgPath = "/etc/zerven/zerven.json"
	} else if abs, err := filepath.Abs(cfgPath); err == nil {
		cfgPath = abs
	}
	addr := strings.TrimSpace(opts.ListenAddr)
	if addr == "" {
		addr = ":80"
	}

	protectHome := "yes"
	for _, rd := range opts.RootDirs {
		if isHomeDirectoryPath(rd) {
			protectHome = "read-only"
			break
		}
	}

	var credLines strings.Builder
	seenCreds := make(map[string]bool)
	for _, tf := range opts.TLSFiles {
		tf = strings.TrimSpace(tf)
		if tf == "" {
			continue
		}
		if abs, err := filepath.Abs(filepath.Clean(tf)); err == nil {
			tf = abs
		}
		cid := systemdCredentialID(tf)
		if seenCreds[cid] {
			continue
		}
		seenCreds[cid] = true
		_, _ = fmt.Fprintf(&credLines, "LoadCredential=%s:%s\n", cid, systemdQuoteArg(tf))
	}
	credBlock := ""
	credHint := ""
	if credLines.Len() > 0 {
		credBlock = "# Root-owned TLS certificates/keys (e.g. Certbot 0600 privkey.pem) loaded by PID 1 into $CREDENTIALS_DIRECTORY:\n" + credLines.String()
		credHint = "# Note: After Certbot renewal with LoadCredential=, run 'sudo systemctl restart zerven' in a deploy hook so PID 1 refreshes credentials.\n"
	}

	qBin := systemdQuoteArg(binPath)
	qCfg := systemdQuoteArg(cfgPath)
	qAddr := systemdQuoteArg(addr)

	return fmt.Sprintf(`# Generated by zerven service — hardened non-root systemd unit
# Requires systemd >= 247 for LoadCredential= (Ubuntu 22.04+, Debian 11+, RHEL 9+).
# Ensure %s is world/service-readable (0644) and contains only hashed basic-auth credentials.
# Install:
#   sudo zerven service -config %s -addr %s -out /etc/systemd/system/zerven.service
#   sudo systemctl daemon-reload && sudo systemctl enable --now zerven
# Validate & reload routes/config via SIGHUP (listener HTTP<->HTTPS mode changes require restart):
#   sudo zerven validate -config %s && sudo systemctl reload zerven
%s
[Unit]
Description=zerven — Zero-Dependency Static, SPA & Reverse-Proxy HTTP Server
Documentation=https://github.com/lwangapatrick/zerven
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
UMask=0077
%sExecStartPre=%s -validate -config %s
ExecStart=%s -config %s -addr %s
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2s
LimitNOFILE=65535

# Privilege & Filesystem Sandboxing (binds :80/:443 without root)
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=%s
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
`, qCfg, qCfg, qAddr, qCfg, credHint, credBlock, qBin, qCfg, qBin, qCfg, qAddr, protectHome)
}
