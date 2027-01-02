//go:build windows

package cli

import "net"

// InheritedListenerPool is a no-op stub on Windows where systemd LISTEN_FDS is unavailable.
type InheritedListenerPool struct{}

// ConsumeSystemdListeners returns (nil, nil) on Windows.
func ConsumeSystemdListeners() (*InheritedListenerPool, error) {
	return nil, nil
}

// AcquireTCP delegates directly to net.Listen("tcp", wantAddr) on Windows.
func (p *InheritedListenerPool) AcquireTCP(wantAddr string, _ ...string) (net.Listener, bool, error) {
	ln, err := net.Listen("tcp", wantAddr)
	return ln, false, err
}

// CloseUnused returns 0 on Windows.
func (p *InheritedListenerPool) CloseUnused() int {
	return 0
}
