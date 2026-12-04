package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/approve"
	"github.com/derN3rd/agent-keepassxc/internal/config"
	"github.com/derN3rd/agent-keepassxc/internal/kpxc"
	"github.com/derN3rd/agent-keepassxc/internal/kpxc/kpxctest"
	"github.com/derN3rd/agent-keepassxc/internal/redact"
	"github.com/derN3rd/agent-keepassxc/internal/run"
	"github.com/derN3rd/agent-keepassxc/internal/session"
)

func skipWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("not supported on windows yet")
	}
}

// tempSock returns a short socket path (macOS limits them to 104 bytes) and
// points the client at it.
func tempSock(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ak")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "d.sock")
	old := socketPathOverride
	socketPathOverride = path
	t.Cleanup(func() { socketPathOverride = old })
	setHook(t, &serviceInstalled, func() bool { return false }) // never the real LaunchAgent
	return path
}

func listen(t *testing.T, path string) *net.UnixListener {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// startServer serves st on a temp socket and returns a func that stops the
// server and waits for Serve to return.
func startServer(t *testing.T, st *State, selfExe string) (stop func()) {
	t.Helper()
	ln := listen(t, tempSock(t))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, st, selfExe) }()
	var stopped bool
	stop = func() {
		if !stopped {
			stopped = true
			cancel()
			if err := <-done; err != nil {
				t.Errorf("Serve: %v", err)
			}
		}
	}
	t.Cleanup(stop)
	return stop
}

// setHook sets *p to v until the test ends. Set hooks before startServer, so
// they are restored after the server stops.
func setHook[T any](t *testing.T, p *T, v T) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func selfExe(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

// mySession is the session the daemon will find for this test process.
func mySession(t *testing.T) session.Session {
	t.Helper()
	s, err := session.Identify(os.Getpid())
	if err != nil {
		t.Skipf("no session for the test process: %v", err)
	}
	return s
}

func newTestState(t *testing.T) (*State, session.Session) {
	t.Helper()
	skipWindows(t)
	st := NewState(newKP(), &approve.Fake{}, config.Defaults(), nil)
	s := mySession(t)
	if _, err := st.Env(context.Background(), s, EnvRequest{Bindings: []run.Binding{b("GH_PASS", ghUUID, "password"), b("GH_USER", ghUUID, "username")}}); err != nil {
		t.Fatal(err)
	}
	return st, s
}

func call(t *testing.T, r Req) Resp {
	t.Helper()
	resp, err := Call(context.Background(), r)
	if err != nil {
		t.Fatalf("Call(%s): %v", r.Op, err)
	}
	return resp
}

func TestListOverSocket(t *testing.T) {
	st, _ := newTestState(t)
	startServer(t, st, selfExe(t))
	resp := call(t, Req{Op: "list"})
	if resp.Exit != 0 || resp.Error != "" || names(resp.Active) != "GH_PASS,GH_USER" {
		t.Fatalf("list = exit %d %q, active %s", resp.Exit, resp.Error, names(resp.Active))
	}
	if resp.Secrets != nil {
		t.Fatal("list returned secrets")
	}

	resp = call(t, Req{Op: "unenv", Names: []string{"GH_USER"}})
	if resp.Exit != 0 {
		t.Fatalf("unenv = exit %d %q", resp.Exit, resp.Error)
	}
	if resp = call(t, Req{Op: "list"}); names(resp.Active) != "GH_PASS" {
		t.Fatalf("after unenv: %s", names(resp.Active))
	}
	if resp = call(t, Req{Op: "unenv"}); resp.Exit != 2 {
		t.Fatalf("unenv without names = exit %d", resp.Exit)
	}
	if resp = call(t, Req{Op: "bogus"}); resp.Exit != 2 || !strings.Contains(resp.Error, "bogus") {
		t.Fatalf("unknown op = exit %d %q", resp.Exit, resp.Error)
	}
	if resp = call(t, Req{Op: "env", Bindings: []run.Binding{b("X", ghUUID, "password")}, TTL: "soon"}); resp.Exit != 2 {
		t.Fatalf("bad ttl = exit %d %q", resp.Exit, resp.Error)
	}
}

func TestEnvSearchStatusOverSocket(t *testing.T) {
	st, s := newTestState(t)
	// The daemon reads the client's cwd itself (D30).
	setHook(t, &procCwd, func(pid int) (string, error) {
		if pid != os.Getpid() {
			return "", errors.New("not the client")
		}
		return "/tmp", nil
	})
	startServer(t, st, selfExe(t))
	resp := call(t, Req{Op: "env", Reason: "deploy", TTL: "2m", Bindings: []run.Binding{b("AWS_RC", awsUUID, "Recovery Code")}})
	if resp.Exit != 0 || names(resp.Active) != "AWS_RC" || time.Until(resp.Active[0].ExpiresAt) > 2*time.Minute {
		t.Fatalf("env = exit %d %q, active %+v", resp.Exit, resp.Error, resp.Active)
	}
	resp = call(t, Req{Op: "search", Query: "aws"})
	if resp.Exit != 0 || len(resp.Entries) != 1 || resp.Entries[0].Title != "AWS prod" {
		t.Fatalf("search = exit %d %q, entries %+v", resp.Exit, resp.Error, resp.Entries)
	}
	resp = call(t, Req{Op: "status"})
	if resp.Exit != 0 || resp.Status == nil {
		t.Fatalf("status = exit %d %q", resp.Exit, resp.Error)
	}
	if got := resp.Status; got.Origin != s.Origin("/tmp") || got.SearchGrantExpires.IsZero() || names(got.Active) != "AWS_RC,GH_PASS,GH_USER" || got.SkipApproval {
		t.Fatalf("status = %+v", got)
	}
	if o := st.ap.(*approve.Fake).Requests()[1].Origin; o != s.Origin("/tmp") {
		t.Fatalf("env prompt origin = %q", o)
	}

	// Without the client's cwd the origin has none; nothing the client
	// sends replaces it.
	setHook(t, &procCwd, func(int) (string, error) { return "", errors.New("gone") })
	if resp = call(t, Req{Op: "status"}); resp.Status == nil || resp.Status.Origin != s.Origin("") {
		t.Fatalf("status without cwd = %+v", resp.Status)
	}
}

func TestSecretsRefusedForForeignExe(t *testing.T) {
	st, _ := newTestState(t)
	startServer(t, st, "/nonexistent")
	resp := call(t, Req{Op: "secrets"})
	if resp.Exit != 3 || resp.Error != "secrets are only released to akpxc itself" || len(resp.Secrets) != 0 {
		t.Fatalf("secrets = exit %d %q, %d secrets", resp.Exit, resp.Error, len(resp.Secrets))
	}
	// An empty selfExe never matches.
	stop := startServer(t, st, "")
	defer stop()
	if resp := call(t, Req{Op: "secrets"}); resp.Exit != 3 || len(resp.Secrets) != 0 {
		t.Fatalf("secrets with empty selfExe = exit %d, %d secrets", resp.Exit, len(resp.Secrets))
	}
}

func TestSecretsAllowedForSelf(t *testing.T) {
	st, _ := newTestState(t)
	startServer(t, st, selfExe(t))
	resp := call(t, Req{Op: "secrets"})
	if resp.Exit != 0 || len(resp.Secrets) != 2 {
		t.Fatalf("secrets = exit %d %q, %d secrets", resp.Exit, resp.Error, len(resp.Secrets))
	}
	want := map[string]string{"GH_PASS": "gh-secret-pw", "GH_USER": "octocat"}
	for _, sec := range resp.Secrets {
		if string(sec.Value) != want[sec.Name] {
			t.Errorf("secret %s has the wrong value (len %d)", sec.Name, len(sec.Value))
		}
	}
}

func TestEncodeSecrets(t *testing.T) {
	in := []redact.Secret{{Name: "A", Value: []byte("x\x00\"\n")}, {Name: "B_2", Value: []byte{}}, {Name: "C", Value: bytes.Repeat([]byte{0xff}, 100)}}
	out := encodeSecrets(in)
	if cap(out) != len(out) || out[len(out)-1] != '\n' {
		t.Fatalf("len %d cap %d: the buffer grew or lacks the newline", len(out), cap(out))
	}
	var r Resp
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatal(err)
	}
	if r.Exit != 0 || len(r.Secrets) != len(in) {
		t.Fatalf("decoded exit %d, %d secrets", r.Exit, len(r.Secrets))
	}
	for i := range in {
		if r.Secrets[i].Name != in[i].Name || !bytes.Equal(r.Secrets[i].Value, in[i].Value) {
			t.Errorf("secret %d (%s) did not round-trip", i, in[i].Name)
		}
	}
}

func TestErrorMapping(t *testing.T) {
	cases := []struct {
		err  error
		exit int
		msg  string
	}{
		{approve.ErrDenied, 3, "the user denied the request or the entry does not exist; do not retry it unchanged, ask the user"},
		{fmt.Errorf("%w (code 15)", kpxc.ErrDeniedOrNotFound), 3, "the user denied the request or the entry does not exist; do not retry it unchanged, ask the user"},
		{approve.ErrTimeout, 5, "the approval prompt timed out; tell the user a prompt is waiting, then retry once"},
		{fmt.Errorf("%w: /tmp/x", kpxc.ErrNotRunning), 4, "KeePassXC is not running; ask the user to start it and unlock the database"},
		{kpxc.ErrLocked, 4, "KeePassXC is locked; ask the user to unlock it (KeePassXC shows its unlock window), then retry"},
		{kpxc.ErrNotAssociated, 4, "akpxc is not connected to this KeePassXC database; ask the user to run 'akpxc setup'"},
		{kpxc.ErrEntriesDisabled, 4, `entry listing is disabled in KeePassXC, and akpxc needs it to search and to check entries before reading them; ask the user to enable "Allow limited access to all entries in connected databases" in KeePassXC → Settings → Browser Integration → Advanced`},
		{&kpxc.NoURLError{Title: "No URL"}, 1, `KeePassXC 2.8.0 crashes when it returns an entry without a URL (https://github.com/keepassxreboot/keepassxc/issues/13865), and an entry titled "No URL" has none, so akpxc did not request it; ask the user to add a URL to it in KeePassXC (for example the service's website), then retry`},
		{kpxc.ErrNotInActiveDB, 3, "the entry is not in the active KeePassXC database; ask the user for the right entry, or to switch KeePassXC to the database that holds it"},
		{approve.ErrUnavailable, 3, "no approval prompt can be shown here, so the request was denied; ask the user to run akpxc from their logged-in desktop session"},
		{fmt.Errorf("%w (x)", approve.ErrSetup), 4, "the approval prompt is not set up on this computer, so the request was denied; ask the user to run 'akpxc setup'"},
		{fmt.Errorf("%w: TTL must not be negative", ErrUsage), 2, "usage error: TTL must not be negative"},
		{&MissingFieldError{Ref: "Internet/GitHub", Field: "pin", Available: []string{"username", "password"}}, 1, `entry Internet/GitHub has no field "pin"; available: username, password`},
		{errors.New("boom"), 1, "boom; run 'akpxc status' to check the setup"},
		{errors.New("cannot read X; run 'akpxc setup'"), 1, "cannot read X; run 'akpxc setup'"},
	}
	for _, c := range cases {
		r := errResp(c.err)
		if r.Exit != c.exit || (c.msg != "" && r.Error != c.msg) || r.Error == "" || strings.Contains(r.Error, "\n") {
			t.Errorf("errResp(%v) = %d %q, want %d %q", c.err, r.Exit, r.Error, c.exit, c.msg)
		}
	}

	// Over the socket: a denied prompt is exit 3 and stores nothing.
	skipWindows(t)
	ap := &approve.Fake{Err: approve.ErrDenied}
	st := NewState(newKP(), ap, config.Defaults(), nil)
	startServer(t, st, selfExe(t))
	if resp := call(t, Req{Op: "env", Bindings: []run.Binding{b("X", ghUUID, "password")}}); resp.Exit != 3 || len(resp.Active) != 0 {
		t.Fatalf("denied env = exit %d %q", resp.Exit, resp.Error)
	}
	if !st.Empty() {
		t.Fatal("state not empty after a denied request")
	}
}

func TestClientRejectsForeignDaemon(t *testing.T) {
	st, _ := newTestState(t)
	startServer(t, st, selfExe(t))
	old := expectedExe
	expectedExe = "/nonexistent"
	defer func() { expectedExe = old }()
	t0 := time.Now()
	resp := call(t, Req{Op: "secrets"})
	want := "the process behind " + socketPathOverride + " is not akpxc; stop it and run 'akpxc setup'"
	if resp.Exit != 4 || resp.Error != want || len(resp.Secrets) != 0 {
		t.Fatalf("Call = exit %d %q, %d secrets", resp.Exit, resp.Error, len(resp.Secrets))
	}
	if d := time.Since(t0); d < restartWait || d > restartWait+2*time.Second {
		t.Fatalf("gave up after %v, want about %v", d, restartWait)
	}
}

// Right after an upgrade the old daemon still answers: the client waits for
// the new one instead of failing.
func TestClientWaitsForUpgradedDaemon(t *testing.T) {
	st, _ := newTestState(t)
	startServer(t, st, selfExe(t))
	t0 := time.Now()
	setHook(t, &peerIsAkpxc, func(*net.UnixConn) bool { return time.Since(t0) > 500*time.Millisecond })
	resp := call(t, Req{Op: "list"})
	if resp.Exit != 0 || names(resp.Active) != "GH_PASS,GH_USER" {
		t.Fatalf("list = exit %d %q", resp.Exit, resp.Error)
	}
	if d := time.Since(t0); d < 500*time.Millisecond || d > 2*time.Second {
		t.Fatalf("answered after %v, want about 500ms", d)
	}
}

func TestWatchBinary(t *testing.T) {
	p := filepath.Join(t.TempDir(), "akpxc")
	install := func(content string) { // like brew, dpkg, or rpm: a new file
		os.WriteFile(p+".new", []byte(content), 0o755)
		os.Rename(p+".new", p)
	}
	watch := func() context.Context {
		ctx, done := context.WithCancelCause(context.Background())
		t.Cleanup(func() { done(nil) })
		watchBinary(ctx, done, p, 10*time.Millisecond)
		return ctx
	}
	exited := func(ctx context.Context, want bool) {
		t.Helper()
		select {
		case <-ctx.Done():
			if !want || !errors.Is(context.Cause(ctx), errUpgraded) {
				t.Fatalf("exited: %v", context.Cause(ctx))
			}
		case <-time.After(300 * time.Millisecond):
			if want {
				t.Fatal("still running after the binary was replaced")
			}
		}
	}

	install("v1")
	ctx := watch()
	exited(ctx, false)
	os.Remove(p) // mid-upgrade
	exited(ctx, false)
	install("v2")
	exited(ctx, true)

	ctx = watch()
	os.WriteFile(p, []byte("v3, written in place"), 0o755)
	exited(ctx, true)

	os.Remove(p)
	exited(watch(), false) // no binary at start: nothing to watch
}

func TestPeerStartedAfterAccept(t *testing.T) {
	st, _ := newTestState(t)
	setHook(t, &procStart, func(int) (time.Time, error) { return time.Now().Add(time.Hour), nil })
	startServer(t, st, selfExe(t))
	resp := call(t, Req{Op: "list"})
	if resp.Exit != 1 || !strings.HasPrefix(resp.Error, "cannot identify the calling process") || len(resp.Active) != 0 {
		t.Fatalf("list = exit %d %q", resp.Exit, resp.Error)
	}
}

func TestPeerOtherUser(t *testing.T) {
	st, _ := newTestState(t)
	setHook(t, &peerUID, func(*net.UnixConn) (int, error) { return os.Getuid() + 1, nil })
	startServer(t, st, selfExe(t))
	if resp, err := Call(context.Background(), Req{Op: "list"}); err == nil {
		t.Fatalf("Call from another user = exit %d, active %s; want an error", resp.Exit, names(resp.Active))
	}
}

func TestRequestTooLarge(t *testing.T) {
	st, _ := newTestState(t)
	startServer(t, st, selfExe(t))
	c, err := net.Dial("unix", socketPathOverride)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go c.Write(bytes.Repeat([]byte("x"), maxRequest+10)) // no newline
	var r Resp
	if err := json.NewDecoder(c).Decode(&r); err != nil {
		t.Fatal(err)
	}
	if r.Exit != 2 {
		t.Fatalf("oversized request = exit %d %q", r.Exit, r.Error)
	}
}

func TestShutdownZeroes(t *testing.T) {
	st, s := newTestState(t)
	var held [][]byte
	st.mu.Lock()
	for _, sec := range st.sessions[s.Key].secrets {
		held = append(held, sec.value)
	}
	st.mu.Unlock()
	stop := startServer(t, st, selfExe(t))
	call(t, Req{Op: "list"})
	stop()
	if !st.Empty() {
		t.Fatal("state not empty after shutdown")
	}
	for i, v := range held {
		if strings.Trim(string(v), "\x00") != "" {
			t.Errorf("value %d (len %d) not zeroed", i, len(v))
		}
	}
}

func TestFallbackStart(t *testing.T) {
	st, _ := newTestState(t)
	path := tempSock(t)
	exe := selfExe(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	starts := 0
	defer func() {
		cancel()
		if starts > 0 {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}()
	oldStart, oldErr := startFallback, stderr
	defer func() { startFallback, stderr = oldStart, oldErr }()
	startFallback = func() error {
		starts++
		go func() {
			time.Sleep(200 * time.Millisecond) // the client must retry
			ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				done <- err
				return
			}
			done <- Serve(ctx, ln, st, exe)
		}()
		return nil
	}
	var errBuf bytes.Buffer
	stderr = &errBuf
	resp := call(t, Req{Op: "list"})
	if resp.Exit != 0 || names(resp.Active) != "GH_PASS,GH_USER" || starts != 1 {
		t.Fatalf("list = exit %d %q, starts %d", resp.Exit, resp.Error, starts)
	}
	if got := errBuf.String(); got != "akpxc: no daemon service installed; started a temporary one. Run 'akpxc setup' to install it.\n" {
		t.Fatalf("stderr = %q", got)
	}
}

func TestDaemonUnreachable(t *testing.T) {
	skipWindows(t)
	tempSock(t)
	oldStart, oldErr := startFallback, stderr
	defer func() { startFallback, stderr = oldStart, oldErr }()
	startFallback = func() error { return nil } // starts nothing
	stderr = &bytes.Buffer{}
	t0 := time.Now()
	if _, err := Call(context.Background(), Req{Op: "list"}); err == nil {
		t.Fatal("Call without a daemon succeeded")
	}
	if d := time.Since(t0); d < 2*time.Second || d > 4*time.Second {
		t.Fatalf("gave up after %v, want about 2s", d)
	}
}

// With the LaunchAgent installed, launchd starts the daemon: the client
// waits for it and never starts a fallback that would race it (R20).
func TestServiceInstalledNoFallback(t *testing.T) {
	st, _ := newTestState(t)
	path := tempSock(t)
	setHook(t, &serviceInstalled, func() bool { return true })
	starts := 0
	setHook(t, &startFallback, func() error { starts++; return nil })
	var errBuf bytes.Buffer
	setHook[io.Writer](t, &stderr, &errBuf)

	t0 := time.Now()
	_, err := Call(context.Background(), Req{Op: "list"})
	if err == nil || err.Error() != "the akpxc service is installed but not answering; ask the user to run 'akpxc setup'" {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(t0); d < 3*time.Second || d > 5*time.Second {
		t.Fatalf("gave up after %v, want about 3s", d)
	}

	// launchd's daemon comes up while the client waits.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		time.Sleep(500 * time.Millisecond)
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			done <- err
			return
		}
		done <- Serve(ctx, ln, st, selfExe(t))
	}()
	resp := call(t, Req{Op: "list"})
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if resp.Exit != 0 || names(resp.Active) != "GH_PASS,GH_USER" || starts != 0 || errBuf.Len() != 0 {
		t.Fatalf("list = exit %d %q, fallback starts %d, stderr %q", resp.Exit, resp.Error, starts, errBuf.String())
	}
}

func TestPlistPath(t *testing.T) {
	if got := PlistPath("/Users/me"); got != "/Users/me/Library/LaunchAgents/io.github.agentkeepassxc.daemon.plist" {
		t.Fatalf("PlistPath = %q", got)
	}
}

func TestSocketPath(t *testing.T) {
	p, err := SocketPath()
	switch runtime.GOOS {
	case "darwin":
		if err != nil || !strings.HasSuffix(p, "/Library/Application Support/agent-keepassxc/daemon.sock") {
			t.Fatalf("SocketPath = %q, %v", p, err)
		}
	case "linux":
		if err != nil || !strings.HasSuffix(p, "/agent-keepassxc/daemon.sock") || !filepath.IsAbs(p) {
			t.Fatalf("SocketPath = %q, %v", p, err)
		}
	case "windows":
		if err == nil {
			t.Fatal("SocketPath on windows succeeded")
		}
	}
}

// TestKeePassAdapter runs the adapter against the fake KeePassXC.
func TestKeePassAdapter(t *testing.T) {
	skipWindows(t)
	ctx := context.Background()
	entries := []kpxctest.Entry{{UUID: ghUUID, Title: "GitHub", URL: "https://github.com", Group: "Internet", Username: "octo", Password: "pw-secret"}}
	srv2 := kpxctest.New(t, entries)
	assoc := func(s *kpxctest.Server) kpxc.Association {
		nc, err := net.Dial("unix", s.Path())
		if err != nil {
			t.Fatal(err)
		}
		c, err := kpxc.NewConn(nc)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.ChangePublicKeys(ctx); err != nil {
			t.Fatal(err)
		}
		a, err := c.Associate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	store := config.MemStore()
	var target string
	dials := 0
	kp := newKeePass(store, func(ctx context.Context) (net.Conn, error) {
		dials++
		if target == "" {
			return nil, fmt.Errorf("%w: test", kpxc.ErrNotRunning)
		}
		return (&net.Dialer{}).DialContext(ctx, "unix", target)
	})

	// srv1 is a KeePassXC that quits when the subtest ends.
	t.Run("first KeePassXC", func(t *testing.T) {
		srv1 := kpxctest.New(t, entries)
		target = srv1.Path()
		if _, err := kp.DatabaseEntries(ctx); !errors.Is(err, kpxc.ErrNotAssociated) {
			t.Fatalf("no associations: err = %v", err)
		}
		if got := kp.Probe(ctx); got != "not set up" {
			t.Fatalf("Probe without associations = %q", got)
		}
		// Added while the daemon runs (akpxc setup db add): no restart needed.
		if err := store.Save([]kpxc.Association{assoc(srv1), assoc(srv2)}); err != nil {
			t.Fatal(err)
		}
		if got := kp.Probe(ctx); got != "connected" {
			t.Fatalf("Probe = %q", got)
		}
		dials = 0
		metas, err := kp.DatabaseEntries(ctx)
		if err != nil || len(metas) != 1 || metas[0].Title != "GitHub" {
			t.Fatalf("DatabaseEntries = %+v, %v", metas, err)
		}
		e, err := kp.Logins(ctx, "Internet/GitHub")
		if err != nil || string(e.Fields["password"]) != "pw-secret" {
			t.Fatalf("Logins: %v (password len %d)", err, len(e.Fields["password"]))
		}
		if dials != 0 {
			t.Fatalf("dials = %d, want 0 (connection reused)", dials)
		}
		if err := kp.Ready(ctx); err != nil {
			t.Fatalf("Ready = %v", err)
		}
		srv1.Locked = true
		if got := kp.Probe(ctx); got != "locked" || srv1.UnlockTriggers() != 0 {
			t.Fatalf("Probe locked = %q, unlock triggers %d", got, srv1.UnlockTriggers())
		}
		if err := kp.Ready(ctx); !errors.Is(err, kpxc.ErrLocked) || srv1.UnlockTriggers() != 1 {
			t.Fatalf("Ready locked = %v, unlock triggers %d", err, srv1.UnlockTriggers())
		}
		if _, err := kp.Logins(ctx, ghUUID); !errors.Is(err, kpxc.ErrLocked) {
			t.Fatalf("Logins locked: err = %v", err)
		}
		srv1.Locked = false
		if _, err := kp.Logins(ctx, ghUUID); err != nil {
			t.Fatalf("Logins after unlock: %v", err)
		}
	})

	// KeePassXC restarted: the old connection is dead, so the call retries
	// once on a fresh one.
	target = srv2.Path()
	dials = 0
	if _, err := kp.Logins(ctx, ghUUID); err != nil {
		t.Fatalf("Logins after restart: %v", err)
	}
	if dials != 1 {
		t.Fatalf("dials after restart = %d, want 1", dials)
	}

	// KeePassXC quit.
	target = ""
	kp.acquire(ctx)
	kp.drop()
	kp.release()
	if got := kp.Probe(ctx); got != "not running" {
		t.Fatalf("Probe not running = %q", got)
	}
	if _, err := kp.DatabaseEntries(ctx); !errors.Is(err, kpxc.ErrNotRunning) {
		t.Fatalf("not running: err = %v", err)
	}
	if err := kp.Ready(ctx); !errors.Is(err, kpxc.ErrNotRunning) {
		t.Fatalf("Ready not running: err = %v", err)
	}
}

func TestListenPrivate(t *testing.T) {
	skipWindows(t)
	base, err := os.MkdirTemp("", "ak")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	path := filepath.Join(base, "d", "s")
	if pid, held, err := LockHolder(path); err != nil || held || pid != 0 {
		t.Fatalf("LockHolder before the daemon = %d, %v, %v", pid, held, err)
	}
	ln, err := listenPrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	// The lock names its holder, so setup can stop a fallback daemon.
	if pid, held, err := LockHolder(path); err != nil || !held || pid != os.Getpid() {
		t.Fatalf("LockHolder = %d, %v, %v; want %d, true", pid, held, err, os.Getpid())
	}
	for p, want := range map[string]os.FileMode{filepath.Dir(path): 0o700, path: 0o600} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != want {
			t.Fatalf("%s: mode %v, %v; want %v", p, fi.Mode().Perm(), err, want)
		}
	}
	// A second daemon on the same directory gets no lock and leaves the
	// first one's socket alone.
	if ln2, err := listenPrivate(path); !errors.Is(err, errDaemonRunning) {
		if ln2 != nil {
			ln2.Close()
		}
		t.Fatalf("second daemon: err = %v, want errDaemonRunning", err)
	}
	if c, err := net.Dial("unix", path); err != nil {
		t.Fatalf("first daemon's socket gone: %v", err)
	} else {
		c.Close()
	}
	ln.SetUnlinkOnClose(false)
	ln.Close() // leaves a stale socket and releases the lock
	if _, held, err := LockHolder(path); err != nil || held {
		t.Fatalf("LockHolder after close = %v, %v", held, err)
	}
	if ln, err = listenPrivate(path); err != nil {
		t.Fatalf("stale socket: %v", err)
	}
	ln.Close()
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenPrivate(path); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("regular file: err = %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("the regular file was removed")
	}
}

// TestKeePassSlot: status must not wait behind a long KeePassXC call, and a
// queued call whose client is gone must not either.
func TestKeePassSlot(t *testing.T) {
	store := config.MemStore()
	if err := store.Save([]kpxc.Association{{ID: "a", IDKey: make([]byte, 32)}}); err != nil {
		t.Fatal(err)
	}
	dialing, unblock := make(chan struct{}), make(chan struct{})
	kp := newKeePass(store, func(ctx context.Context) (net.Conn, error) {
		close(dialing)
		<-unblock
		return nil, fmt.Errorf("%w: test", kpxc.ErrNotRunning)
	})
	held := make(chan error, 1)
	go func() { _, err := kp.Logins(context.Background(), ghUUID); held <- err }()
	<-dialing // Logins holds the slot

	t0 := time.Now()
	if got := kp.Probe(context.Background()); got != "busy" {
		t.Fatalf("Probe = %q, want busy", got)
	}
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("Probe took %v", d)
	}
	// Ready skips the check when KeePassXC is busy; the waiting call reports.
	t0 = time.Now()
	if err := kp.Ready(context.Background()); err != nil || time.Since(t0) > 2*time.Second {
		t.Fatalf("Ready while busy = %v after %v", err, time.Since(t0))
	}

	ctx, cancel := context.WithCancel(context.Background())
	queued := make(chan error, 1)
	go func() { _, err := kp.DatabaseEntries(ctx); queued <- err }()
	cancel()
	select {
	case err := <-queued:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("queued call: err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queued call ignored its cancelled ctx")
	}
	close(unblock)
	if err := <-held; !errors.Is(err, kpxc.ErrNotRunning) {
		t.Fatalf("Logins: err = %v", err)
	}
}

// TestKeePassCancelledKeepsConn: a call whose ctx is already done must not
// drop the healthy shared connection.
func TestKeePassCancelledKeepsConn(t *testing.T) {
	skipWindows(t)
	srv := kpxctest.New(t, []kpxctest.Entry{{UUID: ghUUID, Title: "GitHub", URL: "https://github.com", Password: "pw"}})
	store := config.MemStore()
	dials := 0
	kp := newKeePass(store, func(ctx context.Context) (net.Conn, error) {
		dials++
		return (&net.Dialer{}).DialContext(ctx, "unix", srv.Path())
	})
	nc, err := net.Dial("unix", srv.Path())
	if err != nil {
		t.Fatal(err)
	}
	c, _ := kpxc.NewConn(nc)
	defer c.Close()
	if err := c.ChangePublicKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	a, err := c.Associate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	store.Save([]kpxc.Association{a})
	if _, err := kp.DatabaseEntries(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := kp.Logins(ctx, ghUUID); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Logins: err = %v", err)
	}
	if _, err := kp.Logins(context.Background(), ghUUID); err != nil {
		t.Fatal(err)
	}
	if dials != 1 {
		t.Fatalf("dials = %d, want 1 (connection kept)", dials)
	}
}
