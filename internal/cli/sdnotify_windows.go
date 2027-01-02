//go:build windows

package cli

import "context"

// SystemdNotifier is a no-op stub on Windows where systemd NOTIFY_SOCKET is unavailable.
type SystemdNotifier struct{}

// ConsumeSystemdNotifier returns nil on Windows.
func ConsumeSystemdNotifier() *SystemdNotifier { return nil }

// NotifyReady is a no-op on Windows.
func (n *SystemdNotifier) NotifyReady(_ string) {}

// NotifyReloading is a no-op on Windows.
func (n *SystemdNotifier) NotifyReloading(_ string) {}

// NotifyStopping is a no-op on Windows.
func (n *SystemdNotifier) NotifyStopping(_ string) {}

// StartWatchdog is a no-op on Windows.
func (n *SystemdNotifier) StartWatchdog(_ context.Context) {}
