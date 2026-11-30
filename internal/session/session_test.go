package session

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestOrigin(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home directory")
	}
	cwd := filepath.Join(home, "git", "shop")
	cases := []struct {
		s    Session
		cwd  string
		want string
	}{
		{Session{PID: 7, Agent: "Claude Code", HostApp: "T3 Code", Name: "claude"}, cwd, "Claude Code (T3 Code, ~/git/shop)"},
		{Session{PID: 7, Agent: "Codex", Name: "codex"}, cwd, "Codex (~/git/shop)"},
		{Session{PID: 42, Name: "zsh", HostApp: "Ghostty"}, "/tmp/x", "unknown agent zsh (pid 42, Ghostty, /tmp/x)"},
		{Session{PID: 42, Name: "zsh"}, cwd, "unknown agent zsh (pid 42, ~/git/shop)"},
		{Session{PID: 42, Name: "zsh"}, home, "unknown agent zsh (pid 42, ~)"},
		{Session{PID: 42}, "", "unknown agent (pid 42)"},
		{Session{PID: 7, Agent: "Codex"}, home + "other", "Codex (" + home + "other)"},
		{Session{PID: 7, Agent: "Codex", HostApp: "Ghostty"}, "", "Codex (Ghostty)"},
		{Session{PID: 7, Agent: "Codex"}, "", "Codex"},
		// Process names and directories are chosen by the agent: control and
		// bidi characters must not reach the approval prompt.
		{Session{PID: 9, Agent: "Codex"}, "/tmp/x\u2028\u2029y", "Codex (/tmp/x??y)"},
		{Session{PID: 9, Name: "a\nb\u202e"}, "/tmp/x\n  \"GitHub\"", "unknown agent a?b? (pid 9, /tmp/x?  \"GitHub\")"},
	}
	for _, c := range cases {
		if got := c.s.Origin(c.cwd); got != c.want {
			t.Errorf("Origin(%q) = %q, want %q", c.cwd, got, c.want)
		}
	}
}

// fakeTree serves procInfo from a map.
type fakeTree map[int]Proc

func (f fakeTree) info(pid int) (Proc, error) {
	p, ok := f[pid]
	if !ok {
		return Proc{}, errors.New("no such process")
	}
	p.PID = pid
	return p, nil
}

var t0 = time.Unix(1700000000, 123456789)

func TestIdentifyWalk(t *testing.T) {
	app := "/Applications/T3 Code.app/Contents/Frameworks/T3 Code Helper.app/Contents/MacOS/T3 Code Helper"
	tree := fakeTree{
		1:   {PPID: 0, Exe: "/sbin/launchd"},
		10:  {PPID: 1, Start: t0, Exe: app},
		20:  {PPID: 10, Start: t0, Exe: "/Users/u/.local/bin/claude", Args: []string{"/Users/u/.local/bin/claude"}},
		30:  {PPID: 20, Start: t0, Exe: "/bin/zsh", Args: []string{"/bin/zsh", "-c", "akpxc env"}},
		40:  {PPID: 30, Start: t0, Exe: "/usr/local/bin/akpxc", Args: []string{"akpxc"}},
		50:  {PPID: 1, Start: t0, Exe: "/Applications/Ghostty.app/Contents/MacOS/ghostty"},
		60:  {PPID: 50, Start: t0.Add(time.Second), Exe: "/bin/zsh", Args: []string{"-zsh"}},
		70:  {PPID: 60, Start: t0, Exe: "/bin/bash", Args: []string{"bash", "script.sh"}},
		80:  {PPID: 70, Start: t0, Exe: "/usr/local/bin/akpxc"},
		90:  {PPID: 1, Start: t0, Exe: "/usr/local/bin/akpxc"},
		100: {PPID: 100, Start: t0, Exe: "/bin/loop"},
		101: {PPID: 100, Start: t0, Exe: "/usr/local/bin/akpxc"},
		// claude itself (not its child) talks to the daemon: still not the
		// peer's own process that is matched.
		110: {PPID: 60, Start: t0, Exe: "/Users/u/.local/bin/claude", Args: []string{"claude"}},
	}

	s, err := identify(40, tree.info)
	if err != nil {
		t.Fatal(err)
	}
	want := Session{Key: "20:1700000000123456789", PID: 20, Agent: "Claude Code", HostApp: "T3 Code", Name: "claude"}
	if s != want {
		t.Errorf("agent found: got %+v, want %+v", s, want)
	}

	// No agent: the grandparent (60, the interactive shell) is the session.
	s, err = identify(80, tree.info)
	if err != nil {
		t.Fatal(err)
	}
	want = Session{Key: "60:1700000001123456789", PID: 60, HostApp: "Ghostty", Name: "zsh"}
	if s != want {
		t.Errorf("fallback: got %+v, want %+v", s, want)
	}

	// The peer itself is never the agent, even if it is named like one.
	s, err = identify(110, tree.info)
	if err != nil {
		t.Fatal(err)
	}
	if s.PID != 50 {
		t.Errorf("peer named like an agent: got session %+v, want grandparent 50", s)
	}

	// Parent is pid 1: no session process to bind to.
	if _, err := identify(90, tree.info); err == nil {
		t.Error("orphaned peer: want error")
	}
	// A PPID loop must terminate.
	if s, err := identify(101, tree.info); err != nil || s.PID != 100 {
		t.Errorf("loop: got %+v, %v", s, err)
	}
	// Unknown peer.
	if _, err := identify(999, tree.info); err == nil {
		t.Error("unknown peer: want error")
	}
}

func TestIdentifySelf(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("not supported on windows yet")
	}
	if os.Getppid() == 1 {
		t.Skip("parent is pid 1 (e.g. go test as a container's init): orphans have no session")
	}
	s, err := Identify(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if s.PID <= 1 || s.PID == os.Getpid() || !strings.HasPrefix(s.Key, strconv.Itoa(s.PID)+":") {
		t.Fatalf("bad session %+v", s)
	}
	if !Alive(s) {
		t.Fatalf("own session %+v not alive", s)
	}
	t.Logf("session: %+v", s)
}

func TestAliveRejectsReusedPID(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("not supported on windows yet")
	}
	p, err := procInfo(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	s := Session{Key: key(p), PID: p.PID}
	if !Alive(s) {
		t.Fatal("self not alive")
	}
	s.Key = key(Proc{PID: p.PID, Start: p.Start.Add(-time.Second)})
	if Alive(s) {
		t.Error("same PID with different start time reported alive")
	}
	if Alive(Session{}) {
		t.Error("zero session reported alive")
	}
}

func TestProcExe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("not supported on windows yet")
	}
	exe, err := ProcExe(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	if filepath.Base(exe) != filepath.Base(self) {
		t.Errorf("ProcExe = %q, want base of %q", exe, self)
	}
}

func TestPeerPID(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("not supported on windows yet")
	}
	dir, err := os.MkdirTemp("", "akpxc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sc, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	pid, err := PeerPID(sc)
	if err != nil {
		t.Fatal(err)
	}
	if pid != os.Getpid() {
		t.Errorf("PeerPID = %d, want %d", pid, os.Getpid())
	}
	uid, err := PeerUID(sc)
	if err != nil {
		t.Fatal(err)
	}
	if uid != os.Getuid() {
		t.Errorf("PeerUID = %d, want %d", uid, os.Getuid())
	}
}

func TestProcStart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("not supported on windows yet")
	}
	start, err := ProcStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if now := time.Now(); start.After(now) || start.Before(now.Add(-time.Hour)) {
		t.Fatalf("ProcStart = %v, now %v", start, now)
	}
	if _, err := ProcStart(1 << 30); err == nil {
		t.Fatal("ProcStart of a nonexistent pid succeeded")
	}
}

// The daemon reads the caller's cwd itself instead of trusting the request
// (I1, D30).
func TestProcCwd(t *testing.T) {
	if runtime.GOOS == "windows" {
		if _, err := ProcCwd(os.Getpid()); err == nil {
			t.Fatal("ProcCwd on windows succeeded")
		}
		return
	}
	want, err := os.Getwd()
	if err == nil {
		want, err = filepath.EvalSymlinks(want)
	}
	if err != nil {
		t.Fatal(err)
	}
	got, err := ProcCwd(os.Getpid())
	if err != nil || got != want {
		t.Fatalf("ProcCwd = %q, %v; want %q", got, err, want)
	}
	if _, err := ProcCwd(1 << 30); err == nil {
		t.Fatal("ProcCwd of a missing process succeeded")
	}
}
