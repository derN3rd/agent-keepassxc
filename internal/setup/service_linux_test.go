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

// TestMain points the polkit checks at a fake pkcheck and a policy that
// lists this user, so check passes unless a test changes them.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "akpxc-polkit")
	if err != nil {
		panic(err)
	}
	pkcheckPath, policyFile = filepath.Join(dir, "pkcheck"), filepath.Join(dir, "policy")
	os.WriteFile(pkcheckPath, nil, 0o755)
	os.WriteFile(policyFile, []byte(policy(uid)), 0o644)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func TestUnitContent(t *testing.T) {
	got := unit(`/opt/a b/"x"/50%$/akpxc`, "/home/me", []string{"LANG=de_DE.UTF-8"})
	want := `[Unit]
Description=akpxc daemon (agent-keepassxc)

[Service]
ExecStart=/usr/bin/env -i "HOME=/home/me" "PATH=/usr/bin:/bin:/usr/sbin:/sbin" "LANG=de_DE.UTF-8" "/opt/a b/\"x\"/50%%$$/akpxc" daemon
Restart=on-failure
RestartSec=1
StandardOutput=null
StandardError=null

[Install]
WantedBy=default.target
`
	if got != want {
		t.Fatalf("unit mismatch:\n%s", got)
	}
}

func TestLocaleEnv(t *testing.T) {
	t.Setenv("LANGUAGE", "de_DE:en")
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_MESSAGES", "x\ny")
	t.Setenv("LANG", "de_DE.UTF-8")
	if got := strings.Join(localeEnv(), " "); got != "LANGUAGE=de_DE:en LANG=de_DE.UTF-8" {
		t.Fatalf("got %q", got)
	}
}

func TestServiceInstallCallsSystemctl(t *testing.T) {
	d := testDeps(t, kpxctest.New(t, nil), config.MemStore())
	fakeService(t, &d, os.Getpid())
	inner := d.Systemctl
	var calls []string
	d.Systemctl = func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return inner(args...)
	}
	t.Setenv("LANG", "C.UTF-8")
	code, out, e := run(d, "service", "install")
	if code != 0 || out != "✓ service installed (/opt/akpxc)\n" {
		t.Fatalf("code %d out %q err %q", code, out, e)
	}
	show := "show -p LoadState -p ActiveState -p MainPID agent-keepassxc.service"
	want := []string{"daemon-reload", "stop agent-keepassxc.service", "enable --now agent-keepassxc.service", show}
	if strings.Join(calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls %v", calls)
	}
	p := filepath.Join(d.Home, ".config/systemd/user/agent-keepassxc.service")
	if b, _ := os.ReadFile(p); string(b) != unit("/opt/akpxc", d.Home, localeEnv()) {
		t.Fatalf("unit on disk: %s", b)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Fatalf("unit mode %v", fi.Mode())
	}
	if _, o, _ := run(d, "service", "status"); o != "installed, running (pid "+strconv.Itoa(os.Getpid())+")\n" {
		t.Fatalf("status %q", o)
	}
	calls = nil
	if code, _, _ := run(d, "service", "uninstall"); code != 0 || strings.Join(calls, "|") != "disable --now agent-keepassxc.service|daemon-reload" {
		t.Fatalf("uninstall calls %v", calls)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("unit not removed")
	}
	if _, o, _ := run(d, "service", "status"); o != "not installed\n" {
		t.Fatalf("status %q", o)
	}
}

// systemd reports another pid than the one answering on the socket.
func TestServiceInstallNotAnsweringLinux(t *testing.T) {
	d := testDeps(t, kpxctest.New(t, nil), config.MemStore())
	fakeService(t, &d, 7)
	code, out, _ := run(d, "service", "install")
	if code != 1 || !strings.HasPrefix(out, "✗ service installed, but its daemon is not answering — ") {
		t.Fatalf("code %d out %q", code, out)
	}
}

func TestServiceStatusLinux(t *testing.T) {
	d := testDeps(t, kpxctest.New(t, nil), config.MemStore())
	for out, want := range map[string]string{
		"LoadState=loaded\nActiveState=active\nMainPID=4242\n":   "installed, running (pid 4242)",
		"LoadState=loaded\nActiveState=failed\nMainPID=0\n":      "installed, not running",
		"LoadState=not-found\nActiveState=inactive\nMainPID=0\n": "not installed",
	} {
		d.Systemctl = func(args ...string) ([]byte, error) { return []byte(out), nil }
		if _, o, _ := run(d, "service", "status"); o != want+"\n" {
			t.Errorf("%q: got %q, want %q", out, o, want)
		}
	}
	d.Systemctl = func(args ...string) ([]byte, error) { return []byte("Failed to connect to bus"), os.ErrNotExist }
	if _, o, _ := run(d, "service", "status"); !strings.HasPrefix(o, "unknown") {
		t.Errorf("no user bus: %q", o)
	}
}

// setPolicy installs content as the policy for one test.
func setPolicy(t *testing.T, content string) {
	t.Helper()
	old := policyFile
	policyFile = filepath.Join(t.TempDir(), "policy")
	if content != "" {
		os.WriteFile(policyFile, []byte(content), 0o644)
	}
	t.Cleanup(func() { policyFile = old })
}

func TestPolkitPolicy(t *testing.T) {
	code, out, _ := run(Deps{}, "polkit")
	if code != 0 || out != policy(uid) {
		t.Fatalf("code %d out:\n%s", code, out)
	}
	for _, want := range []string{
		`<action id="io.github.agentkeepassxc.approve.u` + strconv.Itoa(uid) + `">`,
		`<annotate key="org.freedesktop.policykit.owner">unix-user:` + strconv.Itoa(uid) + `</annotate>`,
		"<allow_any>no</allow_any>", "<allow_inactive>no</allow_inactive>", "<allow_active>auth_self</allow_active>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("policy lacks %s", want)
		}
	}
}

func TestCheckPolkit(t *testing.T) {
	d := testDeps(t, kpxctest.New(t, nil), config.MemStore())
	for _, c := range []struct{ policy, want string }{
		{"", "✗ polkit policy not installed — run: akpxc setup polkit | sudo tee /usr/share/polkit-1/actions/io.github.agentkeepassxc.approve.u" + strconv.Itoa(uid) + ".policy >/dev/null"},
		{policy(4242), "✗ polkit policy outdated — run: " + installCmd()},
		{policy(uid), "✓ polkit policy installed"},
	} {
		setPolicy(t, c.policy)
		if _, out, _ := run(d, "check"); !strings.Contains(out, c.want) {
			t.Errorf("policy %.40q: out %q", c.policy, out)
		}
	}
	old := pkcheckPath
	pkcheckPath = filepath.Join(t.TempDir(), "missing")
	defer func() { pkcheckPath = old }()
	if _, out, _ := run(d, "check"); !strings.Contains(out, "✗ polkit not installed") {
		t.Errorf("no pkcheck: out %q", out)
	}
}
