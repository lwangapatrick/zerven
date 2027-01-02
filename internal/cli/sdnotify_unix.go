//go:build !windows

package cli

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// SystemdNotifier sends pure-stdlib sd_notify(3) datagrams (`READY=1`, `RELOADING=1`,
// `STOPPING=1`, `WATCHDOG=1`) over systemd's NOTIFY_SOCKET Unix datagram endpoint.
type SystemdNotifier struct {
	socketAddr       string
	watchdogInterval time.Duration
}

// ConsumeSystemdNotifier reads NOTIFY_SOCKET, WATCHDOG_USEC, and WATCHDOG_PID once at
// startup, unsets them so child processes never inherit stale state, and returns an active
// notifier (or nil when NOTIFY_SOCKET is unset).
func ConsumeSystemdNotifier() *SystemdNotifier {
	return consumeSystemdNotifierForPID(os.Getpid())
}

func consumeSystemdNotifierForPID(selfPID int) *SystemdNotifier {
	rawSock := strings.TrimSpace(os.Getenv("NOTIFY_SOCKET"))
	rawUsec := strings.TrimSpace(os.Getenv("WATCHDOG_USEC"))
	rawWPID := strings.TrimSpace(os.Getenv("WATCHDOG_PID"))

	if rawSock == "" && rawUsec == "" && rawWPID == "" {
		return nil
	}
	_ = os.Unsetenv("NOTIFY_SOCKET")
	_ = os.Unsetenv("WATCHDOG_USEC")
	_ = os.Unsetenv("WATCHDOG_PID")

	if rawSock == "" || (!strings.HasPrefix(rawSock, "/") && !strings.HasPrefix(rawSock, "@")) {
		return nil
	}

	var wdInterval time.Duration
	if rawUsec != "" {
		pidMatch := true
		if rawWPID != "" {
			if wpid, err := strconv.Atoi(rawWPID); err != nil || wpid != selfPID {
				pidMatch = false
			}
		}
		if pidMatch {
			if usec, err := strconv.ParseInt(rawUsec, 10, 64); err == nil && usec > 0 {
				wdInterval = (time.Duration(usec) * time.Microsecond) / 2
				if wdInterval < 50*time.Millisecond {
					wdInterval = 50 * time.Millisecond
				}
			}
		}
	}

	return &SystemdNotifier{
		socketAddr:       rawSock,
		watchdogInterval: wdInterval,
	}
}

func sanitizeNotifyStatus(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func (n *SystemdNotifier) send(state string) error {
	if n == nil || n.socketAddr == "" {
		return nil
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{
		Name: n.socketAddr,
		Net:  "unixgram",
	})
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.Write([]byte(state))
	return err
}

// NotifyReady notifies systemd that all listeners are bound and serving traffic.
func (n *SystemdNotifier) NotifyReady(status string) {
	if n == nil {
		return
	}
	msg := "READY=1\n"
	if st := sanitizeNotifyStatus(status); st != "" {
		msg += "STATUS=" + st + "\n"
	}
	_ = n.send(msg)
}

// NotifyReloading notifies systemd that a SIGHUP configuration reload has begun.
func (n *SystemdNotifier) NotifyReloading(status string) {
	if n == nil {
		return
	}
	msg := "RELOADING=1\n"
	if st := sanitizeNotifyStatus(status); st != "" {
		msg += "STATUS=" + st + "\n"
	}
	_ = n.send(msg)
}

// NotifyStopping notifies systemd that graceful shutdown has started.
func (n *SystemdNotifier) NotifyStopping(status string) {
	if n == nil {
		return
	}
	msg := "STOPPING=1\n"
	if st := sanitizeNotifyStatus(status); st != "" {
		msg += "STATUS=" + st + "\n"
	}
	_ = n.send(msg)
}

// StartWatchdog launches a background WATCHDOG=1 heartbeat loop until ctx is canceled.
func (n *SystemdNotifier) StartWatchdog(ctx context.Context) {
	if n == nil || n.watchdogInterval <= 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(n.watchdogInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = n.send("WATCHDOG=1\n")
			}
		}
	}()
}
