package proxy

import (
	"fmt"
	"net/url"
	"path"
	"strings"
)

// ParsedUpstreamTarget describes a validated TCP (`http://` / `https://`) or Unix domain
// socket (`unix:/path/to.sock[:/base]` or `http://unix:/path/to.sock[:/base]`) backend.
type ParsedUpstreamTarget struct {
	TargetURL  *url.URL
	Label      string
	IsUnix     bool
	SocketPath string
	DialKey    string
	HasUser    bool
	HasQuery   bool
}

func parseUnixUpstreamSpec(raw string, index int) (ParsedUpstreamTarget, bool, error) {
	s := strings.TrimSpace(raw)
	var rem string
	switch {
	case strings.HasPrefix(s, "http://unix:"):
		rem = strings.TrimPrefix(s, "http://unix:")
	case strings.HasPrefix(s, "https://unix:"):
		return ParsedUpstreamTarget{}, true, fmt.Errorf("unsupported TLS-over-Unix-socket scheme in %q (use unix:/path/to.sock or http://unix:/path/to.sock)", raw)
	case strings.HasPrefix(s, "unix://"):
		rem = strings.TrimPrefix(s, "unix://")
	case strings.HasPrefix(s, "unix:"):
		rem = strings.TrimPrefix(s, "unix:")
	default:
		return ParsedUpstreamTarget{}, false, nil
	}

	for i := 0; i < len(rem); i++ {
		if rem[i] < 0x20 || rem[i] == 0x7f {
			return ParsedUpstreamTarget{}, true, fmt.Errorf("unix socket target %q contains control characters", raw)
		}
	}

	sockPart := rem
	basePath := ""
	if colonIdx := strings.Index(rem, ":"); colonIdx >= 0 {
		sockPart = rem[:colonIdx]
		basePath = rem[colonIdx+1:]
		if basePath != "" && !strings.HasPrefix(basePath, "/") {
			return ParsedUpstreamTarget{}, true, fmt.Errorf("invalid unix socket URI suffix in %q (expected unix:/abs/path.sock or unix:/abs/path.sock:/base)", raw)
		}
	}

	sockPart = strings.TrimSpace(sockPart)
	if sockPart == "" || !strings.HasPrefix(sockPart, "/") {
		return ParsedUpstreamTarget{}, true, fmt.Errorf("unix socket path in %q must be an absolute path starting with '/'", raw)
	}
	if strings.Contains(sockPart, `\`) || strings.ContainsAny(sockPart, "?#") {
		return ParsedUpstreamTarget{}, true, fmt.Errorf("unix socket path in %q contains invalid characters", raw)
	}
	for _, seg := range strings.Split(sockPart, "/") {
		if seg == ".." || seg == "." {
			return ParsedUpstreamTarget{}, true, fmt.Errorf("unix socket path in %q must not contain '.' or '..' segments", raw)
		}
	}
	cleanSock := path.Clean(sockPart)
	if cleanSock == "/" || strings.HasSuffix(sockPart, "/") {
		return ParsedUpstreamTarget{}, true, fmt.Errorf("unix socket path in %q must name a socket file, not a directory", raw)
	}

	hasQuery := false
	cleanBase := ""
	if basePath != "" {
		parsedPath, err := url.ParseRequestURI(basePath)
		if err != nil {
			return ParsedUpstreamTarget{}, true, fmt.Errorf("invalid base path %q on unix socket target %q: %w", basePath, raw, err)
		}
		if parsedPath.RawQuery != "" || strings.Contains(basePath, "#") {
			hasQuery = true
		}
		cleanBase = parsedPath.Path
	}

	synthHost := fmt.Sprintf("unix-%d.zerven.internal", index)
	return ParsedUpstreamTarget{
		TargetURL: &url.URL{
			Scheme: "http",
			Host:   synthHost,
			Path:   cleanBase,
		},
		Label:      "unix:" + cleanSock,
		IsUnix:     true,
		SocketPath: cleanSock,
		DialKey:    synthHost + ":80",
		HasQuery:   hasQuery,
	}, true, nil
}

// ParseUpstreamTarget parses and validates a single upstream target specification
// (`http://host:port[/base]`, `https://host:port[/base]`, `unix:/abs/path.sock[:/base]`,
// or NGINX `http://unix:/abs/path.sock[:/base]`).
func ParseUpstreamTarget(raw string, index int) (ParsedUpstreamTarget, error) {
	if ut, matched, err := parseUnixUpstreamSpec(raw, index); matched {
		return ut, err
	}
	s := strings.TrimSpace(raw)
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ParsedUpstreamTarget{}, fmt.Errorf("expected http://, https://, or unix:/abs/path.sock")
	}
	return ParsedUpstreamTarget{
		TargetURL: u,
		Label:     FormatRedactedUpstreamLabel(u),
		IsUnix:    false,
		HasUser:   u.User != nil,
		HasQuery:  u.RawQuery != "" || u.Fragment != "",
	}, nil
}
