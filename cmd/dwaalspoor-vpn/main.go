// Command dwaalspoor-vpn is client, server, seed server, GUI and tools in one.
package main

import (
	"os"

	"dwaalspoor-vpn/internal/cli"
)

func main() { os.Exit(cli.Main()) }
