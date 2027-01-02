//go:build !windows

package cli

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const sdListenFDsStart = 3

type inheritedSocketEntry struct {
	name string
	ln   net.Listener
	host string
	port int
	used bool
}

// InheritedListenerPool holds pre-bound TCP listeners passed by systemd socket activation
// (LISTEN_PID + LISTEN_FDS starting at file descriptor 3).
type InheritedListenerPool struct {
	entries []inheritedSocketEntry
}

func isWildcardBindHost(h string) bool {
	s := strings.Trim(strings.TrimSpace(h), "[]")
	return s == "" || s == "*" || s == "0.0.0.0" || s == "::"
}

func splitAddrHostPort(addr string) (host string, port int) {
	s := strings.TrimSpace(addr)
	if s == "" {
		return "", 0
	}
	if p, err := strconv.Atoi(s); err == nil {
		return "", p
	}
	h, pStr, err := net.SplitHostPort(s)
	if err != nil {
		return s, 0
	}
	p, _ := strconv.Atoi(pStr)
	return strings.Trim(h, "[]"), p
}

// ConsumeSystemdListeners inspects LISTEN_PID, LISTEN_FDS, and LISTEN_FDNAMES once at startup,
// unsets them so child processes never inherit stale descriptors, and wraps inherited FDs
// (3..3+N-1) as net.Listeners. When LISTEN_PID is unset or does not match os.Getpid(), it
// returns (nil, nil).
func ConsumeSystemdListeners() (*InheritedListenerPool, error) {
	return consumeSystemdListenersAt(sdListenFDsStart, os.Getpid())
}

func consumeSystemdListenersAt(startFD, selfPID int) (*InheritedListenerPool, error) {
	pidStr := strings.TrimSpace(os.Getenv("LISTEN_PID"))
	fdsStr := strings.TrimSpace(os.Getenv("LISTEN_FDS"))
	namesStr := os.Getenv("LISTEN_FDNAMES")

	if pidStr == "" && fdsStr == "" {
		return nil, nil
	}
	defer func() {
		_ = os.Unsetenv("LISTEN_PID")
		_ = os.Unsetenv("LISTEN_FDS")
		_ = os.Unsetenv("LISTEN_FDNAMES")
	}()

	if pidStr == "" || fdsStr == "" {
		return nil, nil
	}
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid != selfPID {
		return nil, nil
	}
	n, err := strconv.Atoi(fdsStr)
	if err != nil || n < 0 || n > 64 {
		return nil, fmt.Errorf("invalid systemd LISTEN_FDS=%q", fdsStr)
	}
	if n == 0 {
		return nil, nil
	}

	var rawNames []string
	if namesStr != "" {
		rawNames = strings.Split(namesStr, ":")
	}

	pool := &InheritedListenerPool{
		entries: make([]inheritedSocketEntry, 0, n),
	}
	cleanup := func() {
		for _, e := range pool.entries {
			_ = e.ln.Close()
		}
	}

	for i := 0; i < n; i++ {
		fd := startFD + i
		syscall.CloseOnExec(fd)
		fdName := ""
		if i < len(rawNames) {
			fdName = strings.TrimSpace(rawNames[i])
		}
		fileLabel := fdName
		if fileLabel == "" {
			fileLabel = fmt.Sprintf("systemd-listen-fd-%d", fd)
		}
		f := os.NewFile(uintptr(fd), fileLabel)
		if f == nil {
			cleanup()
			return nil, fmt.Errorf("systemd LISTEN_FDS descriptor %d is invalid", fd)
		}
		ln, lErr := net.FileListener(f)
		// net.FileListener duplicates the underlying OS file descriptor; close f so original fd 3+i is released.
		_ = f.Close()
		if lErr != nil {
			cleanup()
			return nil, fmt.Errorf("systemd LISTEN_FDS descriptor %d: %w", fd, lErr)
		}
		var host string
		var port int
		if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
			if len(tcpAddr.IP) > 0 && !tcpAddr.IP.IsUnspecified() {
				host = tcpAddr.IP.String()
			}
			port = tcpAddr.Port
		} else if ln.Addr() != nil {
			host, port = splitAddrHostPort(ln.Addr().String())
		}
		pool.entries = append(pool.entries, inheritedSocketEntry{
			name: fdName,
			ln:   ln,
			host: host,
			port: port,
		})
	}
	return pool, nil
}

// AcquireTCP returns a matching pre-bound systemd socket (matched first by FileDescriptorName,
// then by TCP port and compatible bind address) or falls back to net.Listen("tcp", wantAddr).
func (p *InheritedListenerPool) AcquireTCP(wantAddr string, wantNames ...string) (ln net.Listener, inherited bool, err error) {
	if p != nil && len(p.entries) > 0 {
		for _, wantName := range wantNames {
			if wantName == "" {
				continue
			}
			for i := range p.entries {
				e := &p.entries[i]
				if !e.used && e.name != "" && strings.EqualFold(e.name, wantName) {
					e.used = true
					return e.ln, true, nil
				}
			}
		}

		wantHost, wantPort := splitAddrHostPort(wantAddr)
		if wantPort > 0 {
			for i := range p.entries {
				e := &p.entries[i]
				if e.used || e.port != wantPort {
					continue
				}
				if isWildcardBindHost(wantHost) || isWildcardBindHost(e.host) || strings.EqualFold(wantHost, e.host) {
					e.used = true
					return e.ln, true, nil
				}
			}
		}
	}
	ln, err = net.Listen("tcp", wantAddr)
	return ln, false, err
}

// CloseUnused closes any inherited systemd descriptors that were not claimed by configured listeners.
func (p *InheritedListenerPool) CloseUnused() int {
	if p == nil {
		return 0
	}
	closed := 0
	for i := range p.entries {
		if !p.entries[i].used && p.entries[i].ln != nil {
			_ = p.entries[i].ln.Close()
			p.entries[i].used = true
			closed++
		}
	}
	return closed
}
