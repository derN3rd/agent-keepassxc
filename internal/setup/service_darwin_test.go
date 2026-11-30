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
	var calls []string
	loaded := true // "print" finds the service twice after bootout, then not
	prints := 0
	d.Launchctl = func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		if args[0] == "print" {
			if prints++; prints > 2 {
				loaded = false
			}
			if !loaded {
				return nil, os.ErrNotExist
			}
		}
		return nil, nil
	}
	code, _, e := run(d, "service", "install")
	if code != 0 {
		t.Fatalf("code %d err %q", code, e)
	}
	p := filepath.Join(d.Home, "Library/LaunchAgents/io.github.agentkeepassxc.daemon.plist")
	uid := strconv.Itoa(os.Getuid())
	tgt := "gui/" + uid + "/io.github.agentkeepassxc.daemon"
	want := []string{"bootout " + tgt, "print " + tgt, "print " + tgt, "print " + tgt, "bootstrap gui/" + uid + " " + p}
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
