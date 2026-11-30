// Command akpxc gives AI agents safe, approved access to KeePassXC secrets.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/derN3rd/agent-keepassxc/docs"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cmd := ""
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "", "help":
		fmt.Fprint(stdout, docs.AgentGuide)
	case "version":
		fmt.Fprintln(stdout, "akpxc dev")
	default:
		fmt.Fprintf(stderr, "akpxc: unknown command %q; run 'akpxc help'\n", cmd)
		return 2
	}
	return 0
}
