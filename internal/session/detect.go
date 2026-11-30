package session

import (
	"path/filepath"
	"strings"
)

// agents maps an executable or script base name to the agent's display name.
// The label is informational only (design §5.2): a process can rename itself.
var agents = map[string]string{
	"claude":       "Claude Code",
	"claude-code":  "Claude Code",
	"codex":        "Codex",
	"gemini":       "Gemini CLI",
	"opencode":     "opencode",
	"cursor-agent": "Cursor Agent",
	"aider":        "Aider",
	"goose":        "Goose",
	"amp":          "Amp",
}

// detectAgent names the agent p runs, or returns "". It checks the base name
// of Args[0] first (Claude Code's Exe is a version number), then Exe, then
// Args[1] for interpreters such as node or python, including a `claude-code`
// path segment (node …/claude-code/cli.js).
func detectAgent(p Proc) string {
	if len(p.Args) > 0 {
		if a := agents[filepath.Base(p.Args[0])]; a != "" {
			return a
		}
	}
	if p.Exe != "" {
		if a := agents[filepath.Base(p.Exe)]; a != "" {
			return a
		}
		if strings.Contains(p.Exe, "/claude/versions/") {
			return "Claude Code"
		}
	}
	if len(p.Args) > 1 {
		if a := agents[filepath.Base(p.Args[1])]; a != "" {
			return a
		}
		if strings.Contains(p.Args[1], "/claude-code/") {
			return "Claude Code"
		}
	}
	return ""
}
