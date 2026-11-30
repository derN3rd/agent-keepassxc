package setup

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	osexec "os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/daemon"
	"github.com/derN3rd/agent-keepassxc/internal/session"
)

func userHome() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

func exec(args []string) ([]byte, error) {
	return osexec.Command(args[0], args[1:]...).CombinedOutput()
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func plistPath(d Deps) string { return daemon.PlistPath(d.Home) }

// plist is the LaunchAgent. It logs nothing to disk and passes only HOME and
// a fixed PATH. Interactive: LocalAuthentication prompts need a GUI session.
func plist(exe, home string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + label + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + esc(exe) + `</string>
		<string>daemon</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>HOME</key>
		<string>` + esc(home) + `</string>
		<key>PATH</key>
		<string>/usr/bin:/bin:/usr/sbin:/sbin</string>
	</dict>
</dict>
</plist>
`
}

var (
	reState = regexp.MustCompile(`(?m)^\s*state = running$`)
	rePID   = regexp.MustCompile(`(?m)^\s*pid = (\d+)$`)
)

// serviceState parses "launchctl print"; ok is always true on macOS.
func serviceState(d Deps) (string, bool) {
	out, err := d.Launchctl("print", target(label))
	if err != nil {
		return "not installed", true
	}
	if m := rePID.FindSubmatch(out); m != nil && reState.Match(out) {
		return "installed, running (pid " + string(m[1]) + ")", true
	}
	return "installed, not running", true
}

func target(suffix string) string {
	return "gui/" + strconv.Itoa(os.Getuid()) + "/" + suffix
}

func (d Deps) sleep(t time.Duration) {
	if d.Sleep != nil {
		d.Sleep(t)
		return
	}
	time.Sleep(t)
}

// writePlist writes p atomically through a fresh temp file (no predictable name).
func writePlist(p, content string) error {
	f, err := os.CreateTemp(filepath.Dir(p), label+".*.tmp")
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), p)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// bootout unloads the service and waits until launchctl no longer knows it.
func bootout(d Deps) {
	_, _ = d.Launchctl("bootout", target(label)) // not loaded yet is fine
	for i := 0; i < 30; i++ {
		if _, err := d.Launchctl("print", target(label)); err != nil {
			return
		}
		d.sleep(100 * time.Millisecond)
	}
}

// stopFallback stops an akpxc daemon that holds the daemon lock and waits
// up to 6 seconds for the lock to be free, so launchd's daemon can take it.
// Called after bootout, so the holder is never launchd's daemon.
func stopFallback(d Deps) error {
	sock, err := d.SocketPath()
	if err != nil {
		return err
	}
	signalled := false
	for i := 0; ; i++ {
		pid, held, err := daemon.LockHolder(sock)
		if err != nil || !held {
			return err
		}
		if i == 60 {
			return fmt.Errorf("an akpxc daemon (pid %d) does not stop", pid)
		}
		if !signalled && pid > 0 {
			if !sameBinary(pid) {
				return fmt.Errorf("process %d holds the akpxc daemon lock but is not akpxc", pid)
			}
			if err := syscall.Kill(pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
				return fmt.Errorf("cannot stop the temporary akpxc daemon (pid %d): %w", pid, err)
			}
			signalled = true
		}
		d.sleep(100 * time.Millisecond)
	}
}

// sameBinary reports whether pid runs a binary named like this one; an
// upgrade may have moved it (Homebrew keeps one path per version).
func sameBinary(pid int) bool {
	exe, err := session.ProcExe(pid)
	own, err2 := os.Executable()
	return err == nil && err2 == nil && filepath.Base(exe) == filepath.Base(own)
}

// serviceAnswers waits up to 3 seconds until the daemon socket answers from
// the pid launchd reports for the service.
func serviceAnswers(d Deps) bool {
	sock, err := d.SocketPath()
	if err != nil {
		return false
	}
	for i := 0; i < 30; i++ {
		if i > 0 {
			d.sleep(100 * time.Millisecond)
		}
		out, err := d.Launchctl("print", target(label))
		m := rePID.FindSubmatch(out)
		if err != nil || m == nil {
			continue
		}
		c, err := net.DialTimeout("unix", sock, time.Second)
		if err != nil {
			continue
		}
		pid, err := session.PeerPID(c.(*net.UnixConn))
		c.Close()
		if err == nil && strconv.Itoa(pid) == string(m[1]) {
			return true
		}
	}
	return false
}

func service(sub string, stdout, stderr io.Writer, d Deps) int {
	const again = "run 'akpxc setup service install' again from a terminal in your login session"
	switch sub {
	case "status":
		st, _ := serviceState(d)
		fmt.Fprintln(stdout, st)
		return 0
	case "install":
		if !filepath.IsAbs(d.Home) {
			return fail(stderr, 1, "no home directory for the current user; check your user account, then %s", again)
		}
		exe, err := d.Exe()
		if err == nil && !filepath.IsAbs(exe) {
			err = fmt.Errorf("%q is not an absolute path", exe)
		}
		if err != nil {
			return fail(stderr, 1, "cannot resolve the akpxc binary path: %v; run akpxc by its full path, then %s", err, again)
		}
		p := plistPath(d)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return fail(stderr, 1, "%v; fix the permissions of ~/Library/LaunchAgents, then %s", err, again)
		}
		if err := writePlist(p, plist(exe, d.Home)); err != nil {
			return fail(stderr, 1, "%v; fix the permissions of ~/Library/LaunchAgents, then %s", err, again)
		}
		bootout(d)
		if err := stopFallback(d); err != nil {
			return fail(stderr, 1, "%v; quit it, then %s", err, again)
		}
		if out, err := d.Launchctl("bootstrap", "gui/"+strconv.Itoa(os.Getuid()), p); err != nil {
			return fail(stderr, 1, "launchctl bootstrap failed: %s; %s", strings.TrimSpace(string(out)), again)
		}
		if !serviceAnswers(d) {
			fmt.Fprintf(stdout, "✗ service installed, but its daemon is not answering — check 'akpxc setup service status', then %s\n", again)
			return 1
		}
		fmt.Fprintf(stdout, "✓ service installed (%s)\n", exe)
		return 0
	case "uninstall":
		_, _ = d.Launchctl("bootout", target(label))
		if err := os.Remove(plistPath(d)); err != nil && !os.IsNotExist(err) {
			return fail(stderr, 1, "%v; remove %s by hand", err, plistPath(d))
		}
		fmt.Fprintln(stdout, "✓ service removed")
		return 0
	}
	return fail(stderr, 2, "%s", usageText)
}
