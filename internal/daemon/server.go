package daemon

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/approve"
	"github.com/derN3rd/agent-keepassxc/internal/config"
	"github.com/derN3rd/agent-keepassxc/internal/kpxc"
	"github.com/derN3rd/agent-keepassxc/internal/redact"
	"github.com/derN3rd/agent-keepassxc/internal/session"
	"github.com/derN3rd/agent-keepassxc/internal/transport"
)

const (
	maxRequest   = 1 << 20          // bytes in one request line
	requestWait  = 10 * time.Second // to read the request line, and to write the reply
	tick         = 15 * time.Second // session liveness and expiry
	shutdownWait = 5 * time.Second
	fallbackIdle = 10 * time.Minute
	binaryCheck  = time.Second // how often the daemon looks for an upgraded binary
)

// Hooks for tests.
var (
	peerUID   = session.PeerUID
	procStart = session.ProcStart
	procCwd   = session.ProcCwd
)

// Serve answers requests on ln until ctx ends. Only the user's own processes
// are answered, and the secrets op only when the peer runs selfExe (the
// daemon's own resolved executable). On return every secret is zeroed.
func Serve(ctx context.Context, ln *net.UnixListener, st *State, selfExe string) error {
	return serve(ctx, ln, st, selfExe, 0)
}

type server struct {
	st       *State
	selfExe  string
	inflight atomic.Int64
	last     atomic.Int64 // unix nanos of the last request
}

// serve is Serve; with idle > 0 it also returns after idle without requests
// while st is empty (the fallback daemon).
func serve(ctx context.Context, ln *net.UnixListener, st *State, selfExe string, idle time.Duration) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	sv := &server{st: st, selfExe: selfExe}
	sv.last.Store(time.Now().UnixNano())

	var wg sync.WaitGroup
	acceptErr := make(chan error, 1)
	go func() {
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				acceptErr <- err
				return
			}
			accepted := session.Now() // on the clock procStart uses
			sv.inflight.Add(1)
			sv.last.Store(time.Now().UnixNano())
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer sv.inflight.Add(-1)
				sv.handle(ctx, c, accepted)
				sv.last.Store(time.Now().UnixNano())
			}()
		}
	}()

	t := time.NewTicker(tick)
	defer t.Stop()
	var err error
	acceptDone := false
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case err = <-acceptErr:
			acceptDone = true
			break loop
		case <-t.C:
			st.DropDead(session.Alive)
			st.Sweep()
			if idle > 0 && sv.inflight.Load() == 0 && st.Empty() && time.Since(time.Unix(0, sv.last.Load())) >= idle {
				break loop
			}
		}
	}

	cancel() // ends pending prompts and KeePassXC calls
	ln.Close()
	if !acceptDone {
		<-acceptErr
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(shutdownWait):
	}
	st.DropDead(func(session.Session) bool { return false }) // invariant 2: zero everything
	return err
}

func (sv *server) handle(ctx context.Context, c *net.UnixConn, accepted time.Time) {
	defer c.Close()
	if uid, err := peerUID(c); err != nil || uid != os.Getuid() {
		return // not this user: no answer at all
	}
	resp := sv.respond(ctx, c, accepted)
	var b []byte
	if resp.Secrets != nil {
		b = encodeSecrets(resp.Secrets)
		for _, s := range resp.Secrets {
			clear(s.Value)
		}
	} else {
		b, _ = json.Marshal(resp)
		b = append(b, '\n')
	}
	c.SetWriteDeadline(time.Now().Add(requestWait))
	c.Write(b)
	clear(b)
}

func (sv *server) respond(ctx context.Context, c *net.UnixConn, accepted time.Time) Resp {
	// Read the request before any answer: closing a connection with unread
	// data can turn the answer into a reset.
	c.SetReadDeadline(time.Now().Add(requestWait))
	line, err := bufio.NewReader(io.LimitReader(c, maxRequest)).ReadBytes('\n')
	var r Req
	if err == nil {
		err = json.Unmarshal(line, &r)
	}
	if err != nil {
		return Resp{Exit: 2, Error: "invalid request; make sure akpxc and its daemon are the same version (run 'akpxc setup')"}
	}
	c.SetReadDeadline(time.Time{})

	const unknownPeer = "cannot identify the calling process; run akpxc again"
	pid, err := session.PeerPID(c)
	if err != nil {
		return Resp{Exit: 1, Error: unknownPeer}
	}
	// A process that started after accept reuses the PID of the one that
	// connected.
	if start, err := procStart(pid); err != nil || start.After(accepted) {
		return Resp{Exit: 1, Error: unknownPeer}
	}
	sess, err := session.Identify(pid)
	if err != nil {
		return Resp{Exit: 1, Error: fmt.Sprintf("cannot identify the agent session (%v); run akpxc from the agent's shell", err)}
	}

	// The client sends nothing more; a read returns when it hangs up, and
	// then a prompt for it is pointless.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		c.Read(make([]byte, 1))
		cancel()
	}()
	// The prompt shows the client's cwd as the kernel reports it, never a
	// string from the request (D30). Unknown means none.
	cwd, err := procCwd(pid)
	if err != nil {
		cwd = ""
	}
	return sv.dispatch(ctx, sess, pid, cwd, r)
}

func (sv *server) dispatch(ctx context.Context, sess session.Session, pid int, cwd string, r Req) Resp {
	st := sv.st
	switch r.Op {
	case "search":
		metas, err := st.Search(ctx, sess, cwd, r.Query)
		if err != nil {
			return errResp(err)
		}
		return Resp{Entries: metas}
	case "env":
		var ttl time.Duration
		if r.TTL != "" {
			var err error
			if ttl, err = time.ParseDuration(r.TTL); err != nil {
				return Resp{Exit: 2, Error: fmt.Sprintf("invalid --ttl %q; use a duration such as 10m", r.TTL)}
			}
		}
		act, err := st.Env(ctx, sess, EnvRequest{Bindings: r.Bindings, TTL: ttl, Reason: r.Reason, Cwd: cwd})
		if err != nil {
			return errResp(err)
		}
		return Resp{Active: act}
	case "unenv":
		if err := st.Unenv(sess, r.Names, r.All); err != nil {
			return errResp(err)
		}
		return Resp{}
	case "list":
		return Resp{Active: st.List(sess)}
	case "status":
		s := &Status{
			Origin:             sess.Origin(cwd),
			SearchGrantExpires: st.GrantExpiry(sess),
			Active:             st.List(sess),
			AdminWarnings:      st.warnings,
			SkipApproval:       st.cfg.SkipApproval,
		}
		if p, ok := st.kp.(interface{ Probe(context.Context) string }); ok {
			s.KeePassXC = p.Probe(ctx)
		}
		return Resp{Status: s}
	case "secrets":
		if !sv.isSelf(pid) {
			return Resp{Exit: 3, Error: "secrets are only released to akpxc itself"}
		}
		secs := st.Secrets(sess)
		if secs == nil {
			secs = []redact.Secret{}
		}
		return Resp{Secrets: secs}
	default:
		return Resp{Exit: 2, Error: fmt.Sprintf("unknown request %q; make sure akpxc and its daemon are the same version (run 'akpxc setup')", r.Op)}
	}
}

// isSelf reports whether pid runs the daemon's own executable.
func (sv *server) isSelf(pid int) bool {
	exe, err := session.ProcExe(pid)
	if err != nil {
		return false
	}
	exe, err = filepath.EvalSymlinks(exe)
	return err == nil && sv.selfExe != "" && exe == sv.selfExe
}

// errResp maps an error to an exit code and a one-line message ending with
// one next step. Errors in this package never carry secret values.
func errResp(err error) Resp {
	var mf *MissingFieldError
	var nu *kpxc.NoURLError
	switch {
	case errors.Is(err, ErrUsage):
		return Resp{Exit: 2, Error: err.Error()}
	case errors.Is(err, kpxc.ErrNotInActiveDB):
		return Resp{Exit: 3, Error: "the entry is not in the active KeePassXC database; ask the user for the right entry, or to switch KeePassXC to the database that holds it"}
	case errors.Is(err, approve.ErrDenied), errors.Is(err, kpxc.ErrDeniedOrNotFound):
		return Resp{Exit: 3, Error: "the user denied the request or the entry does not exist; do not retry it unchanged, ask the user"}
	case errors.Is(err, approve.ErrTimeout):
		return Resp{Exit: 5, Error: "the approval prompt timed out; tell the user a prompt is waiting, then retry once"}
	case errors.Is(err, kpxc.ErrNotRunning):
		return Resp{Exit: 4, Error: "KeePassXC is not running; ask the user to start it and unlock the database"}
	case errors.Is(err, kpxc.ErrLocked):
		return Resp{Exit: 4, Error: "KeePassXC is locked; ask the user to unlock it (KeePassXC shows its unlock window), then retry"}
	case errors.Is(err, kpxc.ErrNotAssociated):
		return Resp{Exit: 4, Error: "akpxc is not connected to this KeePassXC database; ask the user to run 'akpxc setup'"}
	case errors.Is(err, kpxc.ErrEntriesDisabled):
		return Resp{Exit: 4, Error: `entry listing is disabled in KeePassXC, and akpxc needs it to search and to check entries before reading them; ask the user to enable "Allow limited access to all entries in connected databases" in KeePassXC → Settings → Browser Integration → Advanced`}
	case errors.As(err, &nu):
		return Resp{Exit: 1, Error: fmt.Sprintf("KeePassXC 2.8.0 crashes when it returns an entry without a URL (https://github.com/keepassxreboot/keepassxc/issues/13865), and an entry titled %q has none, so akpxc did not request it; ask the user to add a URL to it in KeePassXC (for example the service's website), then retry", nu.Title)}
	case errors.Is(err, approve.ErrSetup):
		return Resp{Exit: 4, Error: "the approval prompt is not set up on this computer, so the request was denied; ask the user to run 'akpxc setup'"}
	case errors.Is(err, approve.ErrUnavailable): // a denial (D12)
		return Resp{Exit: 3, Error: "no approval prompt can be shown here, so the request was denied; ask the user to run akpxc from their logged-in desktop session"}
	case errors.As(err, &mf):
		return Resp{Exit: 1, Error: mf.Error()}
	case errors.Is(err, context.DeadlineExceeded):
		return Resp{Exit: 1, Error: "KeePassXC did not answer in time; ask the user to check KeePassXC for an open dialog, then retry"}
	default:
		msg := err.Error()
		if !strings.Contains(msg, "; ") { // "; " starts a next step; give only one
			msg += "; run 'akpxc status' to check the setup"
		}
		return Resp{Exit: 1, Error: msg}
	}
}

// encodeSecrets returns {"Exit":0,"Secrets":[{"Name":…,"Value":"<base64>"},…]}
// and a newline in one buffer sized up front. Unlike encoding/json, it
// leaves no copy of a value in a pooled or outgrown buffer; the caller
// zeroes the result after writing it.
func encodeSecrets(ss []redact.Secret) []byte {
	const head, item, tail = `{"Exit":0,"Secrets":[`, `{"Name":,"Value":""},`, "]}\n"
	names := make([][]byte, len(ss))
	n := len(head) + len(tail) - 1 // the last item has no comma
	for i, s := range ss {
		names[i], _ = json.Marshal(s.Name)
		n += len(item) + len(names[i]) + base64.StdEncoding.EncodedLen(len(s.Value))
	}
	if len(ss) == 0 {
		n++
	}
	b := make([]byte, 0, n)
	b = append(b, head...)
	for i, s := range ss {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, `{"Name":`...)
		b = append(b, names[i]...)
		b = append(b, `,"Value":"`...)
		b = base64.StdEncoding.AppendEncode(b, s.Value)
		b = append(b, `"}`...)
	}
	return append(b, tail...)
}

// RunDaemon runs the per-user daemon until SIGINT or SIGTERM. The fallback
// daemon, started by the CLI when no service is installed, also exits after
// 10 minutes without requests or secrets.
func RunDaemon(fallback bool) error {
	path, err := SocketPath()
	if err != nil {
		return err
	}
	cfg, warnings := config.LoadAdmin(config.AdminPath)
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "akpxc: admin config %s: %s\n", config.AdminPath, w)
	}
	selfExe, err := os.Executable()
	if err == nil {
		selfExe, err = filepath.EvalSymlinks(selfExe)
	}
	if err != nil {
		return fmt.Errorf("cannot find the akpxc executable: %w", err)
	}

	ln, err := listenPrivate(path)
	if errors.Is(err, errDaemonRunning) {
		fmt.Fprintln(os.Stderr, "akpxc: another akpxc daemon is running")
		return nil
	}
	if err != nil {
		return err
	}
	defer ln.Close()
	st := NewState(newKeePass(config.KeyringStore(), transport.DialKeePassXC), approve.System(), cfg, nil)
	st.warnings = warnings
	st.lang = approve.UserLang() // read once; a language change takes effect after the next login

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, upgraded := context.WithCancelCause(ctx)
	defer upgraded(nil)
	// The service starts the daemon by its stable path (Homebrew's opt link,
	// /usr/bin/akpxc); an upgrade puts a new file there.
	start := os.Args[0]
	if !filepath.IsAbs(start) {
		start = selfExe
	}
	watchBinary(ctx, upgraded, start, binaryCheck)
	idle := time.Duration(0)
	if fallback {
		idle = fallbackIdle
	}
	if err := serve(ctx, ln.UnixListener, st, selfExe, idle); err != nil {
		return err
	}
	if errors.Is(context.Cause(ctx), errUpgraded) {
		return errUpgraded
	}
	return nil
}

// errUpgraded ends the daemon after an upgrade with exit code 1: launchd
// (KeepAlive) and systemd (Restart=on-failure) then start the new binary,
// and the next client starts a new fallback daemon.
var errUpgraded = errors.New("the akpxc binary was replaced; exiting so that the new version starts")

// watchBinary calls done(errUpgraded) once the file at path is no longer the
// one that was there when watchBinary was called (design §5.1.1). A missing
// file may be mid-upgrade: it looks again next time.
func watchBinary(ctx context.Context, done context.CancelCauseFunc, path string, every time.Duration) {
	start, err := os.Stat(path)
	if err != nil {
		return
	}
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				fi, err := os.Stat(path)
				if err == nil && !(os.SameFile(fi, start) && fi.Size() == start.Size() && fi.ModTime().Equal(start.ModTime())) {
					done(errUpgraded)
					return
				}
			}
		}
	}()
}

// errDaemonRunning means another daemon holds the lock: this one must exit.
var errDaemonRunning = errors.New("another akpxc daemon is running")

// lockedListener holds the daemon lock for as long as it listens.
type lockedListener struct {
	*net.UnixListener
	lock *os.File
}

func (l lockedListener) Close() error {
	err := l.UnixListener.Close()
	l.lock.Close()
	return err
}

// listenPrivate listens on path inside a 0700 directory owned by this user.
// It first takes an exclusive lock on daemon.lock in that directory, so only
// one daemon per user runs and only the lock holder replaces a stale socket;
// it never replaces a socket that answers or another kind of file. Close the
// listener to release the lock.
func listenPrivate(path string) (*lockedListener, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() || !ownedByMe(fi) {
		return nil, fmt.Errorf("%s is not a directory owned by you; remove it and start the daemon again", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	lk, err := lock(filepath.Join(dir, "daemon.lock"))
	if err != nil {
		return nil, err
	}
	ln, err := listenLocked(path)
	if err != nil {
		lk.Close()
		return nil, err
	}
	return &lockedListener{ln, lk}, nil
}

// listenLocked does the socket part of listenPrivate; the caller holds the
// lock.
func listenLocked(path string) (*net.UnixListener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket; remove it and start the daemon again", path)
		}
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return nil, fmt.Errorf("an akpxc daemon already listens on %s; stop it first", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}
