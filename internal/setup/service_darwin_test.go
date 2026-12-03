package setup

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/derN3rd/agent-keepassxc/internal/config"
	"github.com/derN3rd/agent-keepassxc/internal/kpxc/kpxctest"
)

func TestServiceInstallCallsLaunchctl(t *testing.T) {
	d := testDeps(t, kpxctest.New(t, nil), config.MemStore())
	fakeService(t, &d, os.Getpid())
	inner := d.Launchctl
	var calls []string
	// The old service stays visible for two prints after bootout.
	d.Launchctl = func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		if args[0] == "print" && len(calls) <= 3 {
			return []byte("state = running\n\tpid = 1\n"), nil
		}
		return inner(args...)
	}
	code, out, e := run(d, "service", "install")
	if code != 0 || out != "✓ service installed (/opt/akpxc)\n" {
		t.Fatalf("code %d out %q err %q", code, out, e)
	}
	p := filepath.Join(d.Home, "Library/LaunchAgents/io.github.agentkeepassxc.daemon.plist")
	uid := strconv.Itoa(os.Getuid())
	tgt := "gui/" + uid + "/io.github.agentkeepassxc.daemon"
	// bootout, wait until gone, bootstrap, then wait until launchd's daemon answers.
	want := []string{"bootout " + tgt, "print " + tgt, "print " + tgt, "print " + tgt, "bootstrap gui/" + uid + " " + p, "print " + tgt}
	if strings.Join(calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls %v", calls)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("plist: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(p); string(b) != plist("/opt/akpxc", d.Home) {
		t.Fatalf("plist on disk: %s", b)
	}
	if m, _ := filepath.Glob(p[:len(p)-len(".plist")] + ".*.tmp"); len(m) != 0 {
		t.Fatalf("temp files left: %v", m)
	}
	calls = nil
	if code, _, _ := run(d, "service", "uninstall"); code != 0 || len(calls) != 1 || !strings.HasPrefix(calls[0], "bootout ") {
		t.Fatalf("uninstall calls %v", calls)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("plist not removed")
	}
}

// The socket answers, but not from the pid launchd reports: a fallback
// daemon or a stale process, not the service.
func TestServiceInstallNotAnswering(t *testing.T) {
	d := testDeps(t, kpxctest.New(t, nil), config.MemStore())
	fakeService(t, &d, 7)
	code, out, _ := run(d, "service", "install")
	if code != 1 || !strings.HasPrefix(out, "✗ service installed, but its daemon is not answering — ") {
		t.Fatalf("code %d out %q", code, out)
	}
}

func TestServiceStatus(t *testing.T) {
	d := testDeps(t, kpxctest.New(t, nil), config.MemStore())
	out := "state = running\n\tpid = 4242\n"
	d.Launchctl = func(args ...string) ([]byte, error) { return []byte(out), nil }
	if _, o, _ := run(d, "service", "status"); !strings.Contains(o, "installed, running (pid 4242)") {
		t.Fatalf("out %q", o)
	}
	out = "state = waiting\n"
	if _, o, _ := run(d, "service", "status"); !strings.Contains(o, "installed, not running") {
		t.Fatalf("out %q", o)
	}
	d.Launchctl = func(args ...string) ([]byte, error) { return []byte("Could not find service"), os.ErrNotExist }
	if _, o, _ := run(d, "service", "status"); !strings.Contains(o, "not installed") {
		t.Fatalf("out %q", o)
	}
}

func TestPlistContent(t *testing.T) {
	got := plist("/opt/a&b/akpxc", "/Users/me")
	want := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>io.github.agentkeepassxc.daemon</string>
	<key>ProgramArguments</key>
	<array>
		<string>/opt/a&amp;b/akpxc</string>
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
		<string>/Users/me</string>
		<key>PATH</key>
		<string>/usr/bin:/bin:/usr/sbin:/sbin</string>
	</dict>
</dict>
</plist>
`
	if got != want {
		t.Fatalf("plist mismatch:\n%s", got)
	}
}
