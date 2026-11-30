// Package session identifies the agent session a daemon client belongs to,
// from the socket peer's PID and the process tree (design §5.2).
package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

// Proc is one process as read from the OS.
type Proc struct {
	PID, PPID int
	Start     time.Time
	Exe       string
	Args      []string
}

// Session is one running agent instance. Key is "<pid>:<start unix nanos>",
// so a reused PID never inherits a session.
type Session struct {
	Key     string
	PID     int
	Agent   string // "" if no known agent was found
	HostApp string // "" if no GUI app was found above the session
	Name    string // base name of the session process, for unknown agents
}

const maxHops = 64

func key(p Proc) string { return fmt.Sprintf("%d:%d", p.PID, p.Start.UnixNano()) }

// Identify returns the session of the process peerPID. The session is the
// first ancestor of peerPID that detectAgent names; otherwise peerPID's
// grandparent (the process that spawned the agent's shell), or its parent if
// there is no grandparent. The peer itself (akpxc) is never the session.
func Identify(peerPID int) (Session, error) { return identify(peerPID, procInfo) }

func identify(peerPID int, info func(int) (Proc, error)) (Session, error) {
	peer, err := info(peerPID)
	if err != nil {
		return Session{}, fmt.Errorf("read peer process %d: %w", peerPID, err)
	}
	// Ancestors of the peer, nearest first, stopping before pid 1.
	var chain []Proc
	for pid := peer.PPID; pid > 1 && len(chain) < maxHops; {
		p, err := info(pid)
		if err != nil {
			break // exited mid-walk; use what we have
		}
		chain = append(chain, p)
		if p.PPID == p.PID {
			break
		}
		pid = p.PPID
	}
	if len(chain) == 0 {
		return Session{}, errors.New("peer has no parent process to bind a session to")
	}

	idx, agent := -1, ""
	for i, p := range chain {
		if agent = detectAgent(p); agent != "" {
			idx = i
			break
		}
	}
	if idx < 0 {
		idx = min(1, len(chain)-1)
	}
	sp := chain[idx]
	s := Session{Key: key(sp), PID: sp.PID, Agent: agent, Name: procName(sp)}
	for _, p := range chain[idx+1:] {
		if strings.Contains(p.Exe, ".app/Contents/MacOS/") {
			// The outermost bundle names the app, even for nested helpers.
			s.HostApp = filepath.Base(p.Exe[:strings.Index(p.Exe, ".app/")])
			break
		}
	}
	return s, nil
}

// Alive reports whether the session process still runs: same PID and same
// start time.
func Alive(s Session) bool {
	if s.PID <= 1 {
		return false
	}
	p, err := procInfo(s.PID)
	return err == nil && key(p) == s.Key
}

// ProcExe returns the executable path of pid.
func ProcExe(pid int) (string, error) {
	p, err := procInfo(pid)
	if err != nil {
		return "", err
	}
	if p.Exe == "" {
		return "", fmt.Errorf("executable of process %d unknown", pid)
	}
	return p.Exe, nil
}

// ProcStart returns when pid started. The daemon compares it with the time
// it accepted a connection, so a PID reused since then is not trusted.
func ProcStart(pid int) (time.Time, error) {
	p, err := procInfo(pid)
	return p.Start, err
}

func procName(p Proc) string {
	if p.Exe != "" {
		return filepath.Base(p.Exe)
	}
	if len(p.Args) > 0 {
		return filepath.Base(p.Args[0])
	}
	return ""
}

// Origin describes where a request comes from, for approval prompts:
// "Claude Code (T3 Code, ~/git/shop)", "Claude Code (~/git/shop)", or
// "unknown agent zsh (pid 42, ~/git/shop)". Agent, process name and cwd are
// controlled by the agent, so every non-graphic rune (control, format, line
// and paragraph separators) is replaced to keep it on one prompt line.
func (s Session) Origin(cwd string) string {
	out := s.Agent
	var details []string
	if out == "" {
		out = strings.TrimSpace("unknown agent " + s.Name)
		details = append(details, fmt.Sprintf("pid %d", s.PID))
	}
	if s.HostApp != "" {
		details = append(details, s.HostApp)
	}
	if cwd != "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if cwd == home {
				cwd = "~"
			} else if rest, ok := strings.CutPrefix(cwd, home+"/"); ok {
				cwd = "~/" + rest
			}
		}
		details = append(details, cwd)
	}
	if len(details) > 0 {
		out += " (" + strings.Join(details, ", ") + ")"
	}
	return strings.Map(func(r rune) rune {
		if !unicode.IsGraphic(r) && r != ' ' {
			return '?'
		}
		return r
	}, out)
}
