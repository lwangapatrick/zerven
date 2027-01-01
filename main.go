// zerven — Zero-Dependency, Zero-OS (FROM scratch) Static, SPA & Reverse-Proxy HTTP Server.
package main

import (
	"os"

	"github.com/lwangapatrick/zerven/v2/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:]))
}
