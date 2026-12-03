package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/session"
)

const (
	maxResponse  = 64 << 20 // bytes; a big database's search results fit
	quickTimeout = 10 * time.Second
	startWait    = 2 * time.Second
	serviceWait  = 3 * time.Second // launchd or systemd may still be starting the daemon
	restartWait  = 3 * time.Second // an upgraded daemon may still be replacing itself
)

// Hooks for tests.
var (
	expectedExe   string    // "" means this binary's own resolved path
	stderr        io.Writer = os.Stderr
	startFallback           = spawnFallback
	peerIsAkpxc             = isAkpxc
	// serviceInstalled reports whether the LaunchAgent plist or systemd
	// unit exists: then the service manager starts the daemon, and a
	// fallback one would race it.
	serviceInstalled = func() bool {
		u, err := user.Current()
		if err != nil || !filepath.IsAbs(u.HomeDir) {
			return false
		}
		switch runtime.GOOS {
		case "darwin":
			_, err = os.Stat(PlistPath(u.HomeDir))
		case "linux":
			_, err = os.Stat(UnitPath(u.HomeDir))
		default:
			return false
		}
		return err == nil
	}
)

var ownExe = sync.OnceValues(func() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
})

// Call sends r to the daemon and returns its answer. If no daemon listens,
// it starts a temporary one. A daemon socket held by any process other than
// this user's akpxc binary yields Resp{Exit: 4}. An error means the daemon
// could not be reached or answered nothing usable.
//
// The caller must zero every Resp.Secrets value when done with it.
func Call(ctx context.Context, r Req) (Resp, error) {
	path, err := SocketPath()
	if err != nil {
		return Resp{}, err
	}
	switch r.Op {
	case "list", "unenv", "status", "secrets":
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, quickTimeout)
		defer cancel()
	} // search and env may wait for the user; only ctx limits them

	c, ok, err := dialAkpxc(ctx, path)
	if err != nil {
		return Resp{}, err
	}
	defer c.Close()
	if !ok {
		return Resp{Exit: 4, Error: fmt.Sprintf("the process behind %s is not akpxc; stop it and run 'akpxc setup'", path)}, nil
	}
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	b, err := json.Marshal(r)
	if err != nil {
		return Resp{}, err
	}
	if _, err := c.Write(append(b, '\n')); err != nil {
		return Resp{}, callErr(ctx, err)
	}
	// ponytail: io.ReadAll may leave outgrown copies of a secrets reply in
	// this short-lived process; the server side avoids that (encodeSecrets).
	buf, err := io.ReadAll(io.LimitReader(c, maxResponse))
	defer clear(buf)
	if err != nil {
		return Resp{}, callErr(ctx, err)
	}
	if len(buf) == 0 {
		return Resp{}, errors.New("the akpxc daemon closed the connection without an answer; run 'akpxc status'")
	}
	var resp Resp
	if err := json.Unmarshal(buf, &resp); err != nil {
		// Not wrapped: the error could quote the reply.
		return Resp{}, errors.New("invalid answer from the akpxc daemon; make sure akpxc and its daemon are the same version (run 'akpxc setup')")
	}
	return resp, nil
}

func callErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return fmt.Errorf("talking to the akpxc daemon: %w; run 'akpxc status'", err)
}

// dialDaemon connects to path. If nothing listens there and the service is
// installed, it waits up to 3 seconds for the service's daemon; otherwise it
// starts the fallback daemon and retries for up to 2 seconds.
func dialDaemon(ctx context.Context, path string) (*net.UnixConn, error) {
	c, err := dialUnix(ctx, path)
	if err == nil {
		return c, nil
	}
	if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ECONNREFUSED) {
		return nil, fmt.Errorf("cannot reach the akpxc daemon at %s: %w; allow this socket in the agent's sandbox, or run 'akpxc setup'", path, err)
	}
	if serviceInstalled() {
		// A fallback daemon would race the service's for the lock.
		if c, err = redial(ctx, path, serviceWait); err != nil && ctx.Err() == nil {
			err = errors.New("the akpxc service is installed but not answering; ask the user to run 'akpxc setup'")
		}
		return c, err
	}
	if err := startFallback(); err != nil {
		return nil, fmt.Errorf("cannot start the akpxc daemon: %w; run 'akpxc setup'", err)
	}
	fmt.Fprintln(stderr, "akpxc: no daemon service installed; started a temporary one. Run 'akpxc setup' to install it.")
	if c, err = redial(ctx, path, startWait); err != nil && ctx.Err() == nil {
		err = fmt.Errorf("the akpxc daemon did not start at %s: %w; run 'akpxc setup'", path, err)
	}
	return c, err
}

// dialAkpxc is dialDaemon, but while another binary answers it retries for
// up to restartWait, and ok reports whether the peer is this akpxc. Right
// after an upgrade the old daemon still answers until it notices
// (watchBinary) and exits, and its service starts the new binary.
func dialAkpxc(ctx context.Context, path string) (c *net.UnixConn, ok bool, err error) {
	deadline := time.Now().Add(restartWait)
	for {
		if c, err = dialDaemon(ctx, path); err != nil {
			return nil, false, err
		}
		if peerIsAkpxc(c) {
			return c, true, nil
		}
		if time.Now().After(deadline) {
			return c, false, nil
		}
		c.Close()
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// redial dials path every 50 ms until it answers or wait has passed.
func redial(ctx context.Context, path string, wait time.Duration) (*net.UnixConn, error) {
	deadline := time.Now().Add(wait)
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
		c, err := dialUnix(ctx, path)
		if err == nil || time.Now().After(deadline) {
			return c, err
		}
	}
}

func dialUnix(ctx context.Context, path string) (*net.UnixConn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	return c.(*net.UnixConn), nil
}

// isAkpxc reports whether the peer of c runs as this user from this binary
// (design §5.1.1), so a process squatting the socket gets no request.
func isAkpxc(c *net.UnixConn) bool {
	if uid, err := session.PeerUID(c); err != nil || uid != os.Getuid() {
		return false
	}
	pid, err := session.PeerPID(c)
	if err != nil {
		return false
	}
	exe, err := session.ProcExe(pid)
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	want := expectedExe
	if want == "" {
		want, _ = ownExe()
	}
	return err == nil && want != "" && exe == want
}

// spawnFallback starts "akpxc daemon --fallback" detached, with stdio on
// /dev/null and a clean environment: the agent's environment must not reach
// the daemon (design §5.1.1).
func spawnFallback() error {
	exe, err := ownExe()
	if err != nil {
		return err
	}
	u, err := user.Current()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "daemon", "--fallback")
	cmd.Env = []string{"HOME=" + u.HomeDir, "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	cmd.Dir = "/"
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait() // reap it should it exit while this process runs
	return nil
}
