package session

import "testing"

func TestDetectAgent(t *testing.T) {
	cases := []struct {
		name string
		p    Proc
		want string
	}{
		{"claude native", Proc{Exe: "/Users/u/.local/share/claude/versions/2.1.332", Args: []string{"/Users/u/.local/bin/claude"}}, "Claude Code"},
		{"claude versions exe only", Proc{Exe: "/Users/u/.local/share/claude/versions/2.1.332", Args: []string{"2.1.332"}}, "Claude Code"},
		{"claude via node", Proc{Exe: "/opt/homebrew/bin/node", Args: []string{"node", "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js"}}, "Claude Code"},
		{"codex native", Proc{Exe: "/opt/homebrew/Caskroom/codex/0.1/bin/codex", Args: []string{"codex"}}, "Codex"},
		{"codex by exe", Proc{Exe: "/opt/homebrew/Caskroom/codex/0.1/bin/codex", Args: []string{"x"}}, "Codex"},
		{"gemini via node", Proc{Exe: "/usr/bin/node", Args: []string{"node", "/usr/local/bin/gemini"}}, "Gemini CLI"},
		{"opencode", Proc{Exe: "/usr/local/bin/opencode", Args: []string{"opencode"}}, "opencode"},
		{"cursor-agent", Proc{Exe: "/x/cursor-agent", Args: []string{"cursor-agent"}}, "Cursor Agent"},
		{"aider via python", Proc{Exe: "/usr/bin/python3", Args: []string{"python3", "/home/u/.local/bin/aider"}}, "Aider"},
		{"goose", Proc{Exe: "/usr/local/bin/goose", Args: []string{"goose", "session"}}, "Goose"},
		{"amp", Proc{Exe: "/usr/local/bin/amp", Args: []string{"amp"}}, "Amp"},
		{"shell", Proc{Exe: "/bin/zsh", Args: []string{"/bin/zsh", "-c", "claude"}}, ""},
		{"login shell", Proc{Exe: "/bin/zsh", Args: []string{"-zsh"}}, ""},
		{"empty", Proc{}, ""},
		{"node other script", Proc{Exe: "/usr/bin/node", Args: []string{"node", "/srv/app/server.js"}}, ""},
	}
	for _, c := range cases {
		if got := detectAgent(c.p); got != c.want {
			t.Errorf("%s: detectAgent = %q, want %q", c.name, got, c.want)
		}
	}
}
