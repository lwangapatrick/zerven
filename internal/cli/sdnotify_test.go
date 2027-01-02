//go:build !windows

package cli

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/scaffold"
)

func TestSystemdNotifyLifecycleWatchdogAndUnitParity(t *testing.T) {
	// Use /tmp short directory so the Unix socket path stays well below macOS's 104-byte sun_path limit.
	shortDir, err := os.MkdirTemp("/tmp", "zv-sd-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(shortDir) }()

	sockPath := filepath.Join(shortDir, "notify.sock")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{
		Name: sockPath,
		Net:  "unixgram",
	})
	if err != nil {
		t.Fatalf("ListenUnixgram(%q): %v", sockPath, err)
	}
	defer func() { _ = conn.Close() }()

	t.Setenv("NOTIFY_SOCKET", sockPath)
	t.Setenv("WATCHDOG_USEC", "120000") // 120ms -> 60ms heartbeat interval
	t.Setenv("WATCHDOG_PID", strconv.Itoa(os.Getpid()))

	notifier := ConsumeSystemdNotifier()
	if notifier == nil {
		t.Fatal("expected active SystemdNotifier when NOTIFY_SOCKET is set")
	}

	// Environment variables must be scrubbed after consumption so child processes never inherit them.
	for _, k := range []string{"NOTIFY_SOCKET", "WATCHDOG_USEC", "WATCHDOG_PID"} {
		if got := os.Getenv(k); got != "" {
			t.Fatalf("expected %s to be unset after ConsumeSystemdNotifier, got %q", k, got)
		}
	}

	readDatagram := func() string {
		t.Helper()
		buf := make([]byte, 512)
		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		n, _, err := conn.ReadFromUnix(buf)
		if err != nil {
			t.Fatalf("ReadFromUnix: %v", err)
		}
		return string(buf[:n])
	}

	notifier.NotifyReady("Serving HTTPS on :443\nforged")
	if msg := readDatagram(); !strings.Contains(msg, "READY=1\n") || !strings.Contains(msg, "STATUS=Serving HTTPS on :443 forged\n") {
		t.Fatalf("unexpected NotifyReady datagram: %q", msg)
	}

	notifier.NotifyReloading("Reloading configuration")
	if msg := readDatagram(); !strings.Contains(msg, "RELOADING=1\n") || !strings.Contains(msg, "STATUS=Reloading configuration\n") {
		t.Fatalf("unexpected NotifyReloading datagram: %q", msg)
	}

	wdCtx, wdCancel := context.WithCancel(context.Background())
	notifier.StartWatchdog(wdCtx)
	if msg := readDatagram(); msg != "WATCHDOG=1\n" {
		t.Fatalf("unexpected watchdog datagram: %q, want WATCHDOG=1", msg)
	}
	wdCancel()

	notifier.NotifyStopping("Draining connections")
	for {
		msg := readDatagram()
		if msg == "WATCHDOG=1\n" {
			continue // drain any in-flight tick sent right before wdCancel
		}
		if !strings.Contains(msg, "STOPPING=1\n") || !strings.Contains(msg, "STATUS=Draining connections\n") {
			t.Fatalf("unexpected NotifyStopping datagram: %q", msg)
		}
		break
	}

	// WATCHDOG_PID mismatch must suppress watchdog heartbeats while still allowing READY=1.
	t.Setenv("NOTIFY_SOCKET", sockPath)
	t.Setenv("WATCHDOG_USEC", "120000")
	t.Setenv("WATCHDOG_PID", strconv.Itoa(os.Getpid()+99999))
	mismatch := consumeSystemdNotifierForPID(os.Getpid())
	if mismatch == nil || mismatch.watchdogInterval != 0 {
		t.Fatalf("expected watchdogInterval=0 on WATCHDOG_PID mismatch, got %+v", mismatch)
	}

	// Verify generated systemd unit enables Type=notify, NotifyAccess=main, and WatchdogSec=30s.
	unit := scaffold.GenerateSystemdUnit(scaffold.ServiceOptions{
		BinaryPath: "/usr/local/bin/zerven",
		ConfigPath: "/etc/zerven/zerven.json",
		ListenAddr: ":443",
	})
	for _, needle := range []string{"Type=notify", "NotifyAccess=main", "WatchdogSec=30s"} {
		if !strings.Contains(unit, needle) {
			t.Fatalf("GenerateSystemdUnit missing %q:\n%s", needle, unit)
		}
	}
}
