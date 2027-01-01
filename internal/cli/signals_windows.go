//go:build windows

package cli

import "os"

func notifyReloadSignal() <-chan os.Signal {
	return nil
}
