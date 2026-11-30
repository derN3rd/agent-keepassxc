// Command akpxc gives AI agents safe, approved access to KeePassXC secrets.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/derN3rd/agent-keepassxc/docs"
	"github.com/derN3rd/agent-keepassxc/internal/setup"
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
		return 0
	case "version":
		fmt.Fprintln(stdout, "akpxc dev")
		return 0
	}
	if cfg, _ := loadAdmin(); cfg.SkipApproval {
		fmt.Fprintln(stderr, "akpxc: WARNING: approvals are disabled by SUPER_DANGEROUS_SKIP_APPROVAL in /etc/agent-keepassxc/config.toml")
	}
	switch cmd {
	case "search":
		return cmdSearch(args[1:], stdout, stderr)
	case "env":
		return cmdEnv(args[1:], stdout, stderr)
	case "unenv":
		return cmdUnenv(args[1:], stdout, stderr)
	case "status":
		return cmdStatus(args[1:], stdout, stderr)
	case "daemon":
		return cmdDaemon(args[1:], stderr)
	case "setup":
		return setup.Run(args[1:], stdout, stderr, setup.DefaultDeps())
	case "--":
		return runProgram(args[1:], stdout, stderr)
	default:
		return runProgram(args, stdout, stderr)
	}
}
