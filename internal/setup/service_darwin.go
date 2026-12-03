package setup

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/daemon"
)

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

// launchdPID returns the pid launchd reports for the service, or "".
func launchdPID(d Deps) string {
	out, err := d.Launchctl("print", target(label))
	if m := rePID.FindSubmatch(out); err == nil && m != nil {
		return string(m[1])
	}
	return ""
}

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
		if err := writeAtomic(p, plist(exe, d.Home)); err != nil {
			return fail(stderr, 1, "%v; fix the permissions of ~/Library/LaunchAgents, then %s", err, again)
		}
		bootout(d)
		if err := stopFallback(d); err != nil {
			return fail(stderr, 1, "%v; quit it, then %s", err, again)
		}
		if out, err := d.Launchctl("bootstrap", "gui/"+strconv.Itoa(os.Getuid()), p); err != nil {
			return fail(stderr, 1, "launchctl bootstrap failed: %s; %s", strings.TrimSpace(string(out)), again)
		}
		if !serviceAnswers(d, launchdPID) {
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
