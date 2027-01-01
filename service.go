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
	s := strings.TrimSpace(p)
	if s == "" {
		return false
	}
	clean := filepath.ToSlash(filepath.Clean(s))
	for _, prefix := range []string{"/home", "/Users", "/root"} {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true
		}
	}
	return false
}

// collectConfigTLSAndRootPaths resolves every configured `TLSCert`, `TLSKey`, and
// `RootDir` using `AnchorConfigPaths` (without `fileExists` gating, which would
// silently fall back to CWD when Certbot `/etc/letsencrypt/live` is `0700 root:root`),
// guaranteeing `systemdCredentialID` hashes match at both unit-generation and runtime.
func collectConfigTLSAndRootPaths(cfg Config, configFilePath string) (tlsFiles, rootDirs []string) {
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
	for _, sc := range anchored.Sites {
		addTLS(sc.TLSCert)
		addTLS(sc.TLSKey)
		addRoot(sc.RootDir)
	}
	sort.Strings(tlsFiles)
	sort.Strings(rootDirs)
	return tlsFiles, rootDirs
}

// GenerateSystemdUnit produces a hardened `systemd` unit file for running `zerven`
// on Linux VMs and bare-metal servers without root privileges (`DynamicUser=yes` +
// `AmbientCapabilities=CAP_NET_BIND_SERVICE` for binding `:80` / `:443`, `LoadCredential=`
// for reading `0600 root:root` Certbot private keys, `WorkingDirectory=` anchored to
// the config directory, `ExecStartPre` validation, and `SIGHUP` reload).
func GenerateSystemdUnit(opts ServiceOptions) string {
	binPath := strings.TrimSpace(opts.BinaryPath)
	if binPath == "" {
		binPath = "/usr/local/bin/zerven"
	} else if abs, err := filepath.Abs(binPath); err == nil {
		binPath = abs
	}
	cfgPath := strings.TrimSpace(opts.ConfigPath)
	if cfgPath == "" {
		cfgPath = "/etc/zerven/zerven.json"
	} else if abs, err := filepath.Abs(cfgPath); err == nil {
		cfgPath = abs
	}
	workDir := filepath.Dir(cfgPath)
	addr := strings.TrimSpace(opts.ListenAddr)
	if addr == "" {
		addr = ":80"
	}

	protectHome := "yes"
	checkHome := func(p string) {
		if isHomeDirectoryPath(p) {
			protectHome = "read-only"
		}
	}
	checkHome(binPath)
	checkHome(cfgPath)
	for _, rd := range opts.RootDirs {
		checkHome(rd)
	}
	for _, tf := range opts.TLSFiles {
		checkHome(tf)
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
	qWorkDir := systemdQuoteArg(workDir)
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
WorkingDirectory=%s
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
`, qCfg, qCfg, qAddr, qCfg, credHint, qWorkDir, credBlock, qBin, qCfg, qBin, qCfg, qAddr, protectHome)
}
