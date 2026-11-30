package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/derN3rd/agent-keepassxc/docs"
	"github.com/derN3rd/agent-keepassxc/internal/config"
	"github.com/derN3rd/agent-keepassxc/internal/daemon"
	"github.com/derN3rd/agent-keepassxc/internal/kpxc"
	"github.com/derN3rd/agent-keepassxc/internal/redact"
	runner "github.com/derN3rd/agent-keepassxc/internal/run"
)

// TestMain keeps tests away from the real daemon and the real admin config.
func TestMain(m *testing.M) {
	call = func(context.Context, daemon.Req) (daemon.Resp, error) {
		return daemon.Resp{}, errors.New("no daemon in tests")
	}
	loadAdmin = func() (config.Admin, []string) { return config.Defaults(), nil }
	os.Exit(m.Run())
}

const secretVal = "s3cr3t-value-xyz"

// fake replaces call for one test and records the requests.
func fake(t *testing.T, f func(daemon.Req) daemon.Resp) *[]daemon.Req {
	t.Helper()
	var reqs []daemon.Req
	old := call
	call = func(_ context.Context, r daemon.Req) (daemon.Resp, error) {
		reqs = append(reqs, r)
		return f(r), nil
	}
	t.Cleanup(func() { call = old })
	return &reqs
}

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func noSecret(t *testing.T, outputs ...string) {
	t.Helper()
	for _, s := range outputs {
		if strings.Contains(s, secretVal) {
			t.Fatal("output contains the secret value")
		}
	}
}

var entries = []kpxc.EntryMeta{
	{UUID: "4f9c0000000000000000000000000e21", Title: "GitHub", URL: "https://github.com/login"},
	{UUID: "aa000000000000000000000000000001", Title: "Router", URL: "https://u:p@h.example"},
}

func TestSearchOutput(t *testing.T) {
	reqs := fake(t, func(daemon.Req) daemon.Resp { return daemon.Resp{Entries: entries} })
	code, out, errOut := runCLI("search", "git", "hub")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	want := "4f9c0000000000000000000000000e21\tGitHub\tgithub.com\naa000000000000000000000000000001\tRouter\t\n"
	if out != want {
		t.Fatalf("stdout %q", out)
	}
	if r := (*reqs)[0]; r.Op != "search" || r.Query != "git hub" || r.Cwd == "" {
		t.Fatalf("req %+v", r)
	}
}

func TestSearchStripsCredentials(t *testing.T) {
	fake(t, func(daemon.Req) daemon.Resp { return daemon.Resp{Entries: entries} })
	for _, args := range [][]string{{"search", "r"}, {"search", "--json", "r"}} {
		_, out, _ := runCLI(args...)
		if strings.Contains(out, "u:p") {
			t.Fatalf("%v: output contains URL credentials: %q", args, out)
		}
	}
}

func TestSearchJSON(t *testing.T) {
	fake(t, func(daemon.Req) daemon.Resp { return daemon.Resp{Entries: entries} })
	code, out, errOut := runCLI("search", "git", "--json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var got []map[string]string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if len(got) != 2 || got[0]["uuid"] != entries[0].UUID || got[0]["title"] != "GitHub" || got[0]["url"] != "github.com" || got[1]["url"] != "" {
		t.Fatalf("got %v", got)
	}

	fake(t, func(daemon.Req) daemon.Resp { return daemon.Resp{} })
	if _, out, _ := runCLI("search", "none", "--json"); strings.TrimSpace(out) != "[]" {
		t.Fatalf("empty result %q", out)
	}
}

func TestEnvListNeverPrintsValues(t *testing.T) {
	fake(t, func(daemon.Req) daemon.Resp {
		return daemon.Resp{
			Active:  []daemon.Active{{Name: "GH_TOKEN", Field: "password", ExpiresAt: time.Now().Add(4*time.Minute + 12*time.Second + 500*time.Millisecond)}},
			Secrets: []redact.Secret{{Name: "GH_TOKEN", Value: []byte(secretVal)}},
		}
	})
	code, out, errOut := runCLI("env")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	noSecret(t, out, errOut)
	if out != "GH_TOKEN\tpassword\texpires in 4m12s\n" {
		t.Fatalf("stdout %q", out)
	}
}

// envFake answers env like the daemon: TTL from the request (default
// "def"), 30s for TOTP.
func envFake(t *testing.T, def time.Duration) *[]daemon.Req {
	return fake(t, func(r daemon.Req) daemon.Resp {
		ttl := def
		if r.TTL != "" {
			ttl, _ = time.ParseDuration(r.TTL)
		}
		var act []daemon.Active
		for _, b := range r.Bindings {
			d := ttl
			if b.Field == "totp" {
				d = 30 * time.Second
			}
			act = append(act, daemon.Active{Name: b.Name, Field: b.Field, ExpiresAt: time.Now().Add(d)})
		}
		return daemon.Resp{Active: act}
	})
}

func TestEnvSetMessage(t *testing.T) {
	reqs := envFake(t, 5*time.Minute)
	code, out, errOut := runCLI("env", "--ttl", "10m", "GH_USER=4f9c:username", "GH_TOKEN=/Internet/GitHub:password", "--reason=push a tag")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if out != "GH_USER, GH_TOKEN set for 10m (values hidden)\n" {
		t.Fatalf("stdout %q", out)
	}
	r := (*reqs)[0]
	if r.Op != "env" || r.TTL != "10m" || r.Reason != "push a tag" || len(r.Bindings) != 2 ||
		r.Bindings[1] != (runner.Binding{Name: "GH_TOKEN", Ref: "Internet/GitHub", Field: "password"}) {
		t.Fatalf("req %+v", r)
	}

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"env", "U=4f9c:username", "CODE=4f9c:totp", "--ttl=1h"}, "U, CODE set for 1h (values hidden) (TOTP: about 30s)\n"},
		{[]string{"env", "CODE=4f9c:totp", "--ttl=1h"}, "CODE set for 30s (values hidden) (TOTP: about 30s)\n"},
		{[]string{"env", "U=4f9c:username"}, "U set for 5m (values hidden)\n"},
	} {
		if code, out, _ := runCLI(c.args...); code != 0 || out != c.want {
			t.Errorf("%v: exit %d, stdout %q", c.args, code, out)
		}
	}

	// The daemon caps the default TTL at the admin max_ttl; print what it applied.
	envFake(t, 2*time.Minute)
	if code, out, _ := runCLI("env", "U=4f9c:username"); code != 0 || out != "U set for 2m (values hidden)\n" {
		t.Fatalf("exit %d, stdout %q", code, out)
	}
}

func TestShortDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		5 * time.Minute: "5m", time.Hour: "1h", 90 * time.Second: "1m30s", 30 * time.Second: "30s",
		90 * time.Minute: "1h30m", 0: "0s", -time.Second: "0s",
	} {
		if got := short(d); got != want {
			t.Errorf("short(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestUnenvAll(t *testing.T) {
	reqs := fake(t, func(r daemon.Req) daemon.Resp {
		if r.Op == "list" {
			return daemon.Resp{Active: []daemon.Active{{Name: "A", Field: "username"}, {Name: "B", Field: "password"}}}
		}
		return daemon.Resp{}
	})
	code, out, errOut := runCLI("unenv", "--all")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if out != "removed A\nremoved B\n" {
		t.Fatalf("stdout %q", out)
	}
	if last := (*reqs)[len(*reqs)-1]; last.Op != "unenv" || !last.All {
		t.Fatalf("req %+v", last)
	}

	reqs = fake(t, func(daemon.Req) daemon.Resp { return daemon.Resp{} })
	if code, out, _ := runCLI("unenv", "X", "Y"); code != 0 || out != "removed X\nremoved Y\n" {
		t.Fatalf("exit %d, stdout %q", code, out)
	}
	if r := (*reqs)[0]; r.Op != "unenv" || r.All || strings.Join(r.Names, ",") != "X,Y" {
		t.Fatalf("req %+v", r)
	}
}

func TestDaemonErrorPassesExitCode(t *testing.T) {
	fake(t, func(daemon.Req) daemon.Resp {
		return daemon.Resp{Exit: 3, Error: "the user denied the request; ask the user"}
	})
	code, out, errOut := runCLI("env", "A=x:password")
	if code != 3 || out != "" || errOut != "akpxc: the user denied the request; ask the user\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestDaemonDown(t *testing.T) {
	// call is the TestMain stub: an error without a next step.
	code, _, errOut := runCLI("status")
	if code != 4 || errOut != "akpxc: cannot reach the akpxc daemon (no daemon in tests); ask the user to run 'akpxc setup'\n" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}

	old := call
	t.Cleanup(func() { call = old })
	call = func(context.Context, daemon.Req) (daemon.Resp, error) {
		return daemon.Resp{}, errors.New("talking to the akpxc daemon: EOF; run 'akpxc status'")
	}
	code, _, errOut = runCLI("status")
	if code != 4 || errOut != "akpxc: talking to the akpxc daemon: EOF; run 'akpxc status'\n" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
}

func TestStatusNeverPrintsValues(t *testing.T) {
	exp := time.Now().Add(4*time.Minute + 12*time.Second + 500*time.Millisecond)
	fake(t, func(daemon.Req) daemon.Resp {
		return daemon.Resp{
			Secrets: []redact.Secret{{Name: "GH_TOKEN", Value: []byte(secretVal)}},
			Status: &daemon.Status{
				Origin:             "Claude Code (~/git/shop)",
				SearchGrantExpires: exp,
				Active:             []daemon.Active{{Name: "GH_TOKEN", Field: "password", ExpiresAt: exp}},
				KeePassXC:          "connected",
				AdminWarnings:      []string{"config is group-writable"},
				SkipApproval:       true,
			},
		}
	})
	code, out, errOut := runCLI("status")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	noSecret(t, out, errOut)
	want := "daemon: running\n" +
		"session: Claude Code (~/git/shop)\n" +
		"search grant: until " + exp.Format("15:04:05") + " (4m12s left)\n" +
		"secrets:\n  GH_TOKEN\tpassword\texpires in 4m12s\n" +
		"KeePassXC: connected\n" +
		"admin config: config is group-writable\n" +
		"WARNING: approvals are disabled by SUPER_DANGEROUS_SKIP_APPROVAL in /etc/agent-keepassxc/config.toml\n"
	if out != want {
		t.Fatalf("stdout %q\nwant   %q", out, want)
	}

	fake(t, func(daemon.Req) daemon.Resp {
		return daemon.Resp{Status: &daemon.Status{Origin: "o", KeePassXC: "locked"}}
	})
	_, out, _ = runCLI("status")
	if want := "daemon: running\nsession: o\nsearch grant: none\nsecrets: none\nKeePassXC: locked\n"; out != want {
		t.Fatalf("stdout %q", out)
	}
}

func TestSkipApprovalWarning(t *testing.T) {
	old := loadAdmin
	loadAdmin = func() (config.Admin, []string) { return config.Admin{SkipApproval: true}, nil }
	t.Cleanup(func() { loadAdmin = old })
	fake(t, func(daemon.Req) daemon.Resp { return daemon.Resp{} })
	const warn = "akpxc: WARNING: approvals are disabled by SUPER_DANGEROUS_SKIP_APPROVAL in /etc/agent-keepassxc/config.toml\n"
	for _, args := range [][]string{{"env"}, {"search", "x"}, {"unenv", "--all"}, {"true"}, {"--", "true"}} {
		if _, _, errOut := runCLI(args...); !strings.HasPrefix(errOut, warn) {
			t.Errorf("%v: stderr %q", args, errOut)
		}
	}
	for _, args := range [][]string{nil, {"help"}, {"version"}} {
		if _, _, errOut := runCLI(args...); errOut != "" {
			t.Errorf("%v: stderr %q", args, errOut)
		}
	}
}

func TestRunDaemonDown(t *testing.T) {
	code, out, errOut := runCLI("echo", "hi")
	if code != 125 || out != "" || !strings.HasPrefix(errOut, "akpxc: cannot reach the akpxc daemon") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	fake(t, func(daemon.Req) daemon.Resp {
		return daemon.Resp{Exit: 3, Error: "secrets are only released to akpxc itself"}
	})
	if code, out, _ := runCLI("echo", "hi"); code != 125 || out != "" {
		t.Fatalf("exit %d, stdout %q", code, out)
	}
}

func TestRunUnknownPlaceholder(t *testing.T) {
	fake(t, func(daemon.Req) daemon.Resp { return daemon.Resp{} })
	code, out, errOut := runCLI("echo", "{{NOPE}}")
	if code != 125 || out != "" || !strings.Contains(errOut, "{{NOPE}}") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestUsageErrors(t *testing.T) {
	reqs := fake(t, func(daemon.Req) daemon.Resp { return daemon.Resp{} })
	for _, args := range [][]string{
		{"env", "BADNAME"},
		{"env", "PATH=x:password"},
		{"env", "A=x:password", "--ttl"},
		{"env", "A=x:password", "--bogus"},
		{"env", "A=x:password", "--ttl", "0"},
		{"env", "A=x:password", "--ttl=-1m"},
		{"env", "A=x:password", "--ttl", "soon"},
		{"env", "--reason", "why"},
		{"unenv"},
		{"unenv", "A", "--all"},
		{"unenv", "--bogus"},
		{"search"},
		{"search", "x", "--bogus"},
		{"status", "extra"},
		{"daemon", "--bogus"},
		{"--"},
		{"-x"},
		{"--bogus", "env"},
	} {
		code, out, errOut := runCLI(args...)
		if code != 2 || out != "" || !strings.HasPrefix(errOut, "akpxc: ") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
	if len(*reqs) != 0 {
		t.Fatalf("usage errors reached the daemon: %+v", *reqs)
	}
}

func TestOptions(t *testing.T) {
	for _, a := range []string{"-h", "--help"} {
		if code, out, _ := runCLI(a); code != 0 || out != docs.AgentGuide {
			t.Errorf("%s: exit %d", a, code)
		}
	}
	if code, out, _ := runCLI("--version"); code != 0 || out != "akpxc dev\n" {
		t.Errorf("--version: exit %d, stdout %q", code, out)
	}
	if code, _, errOut := runCLI("-x"); code != 2 || errOut != "akpxc: unknown option \"-x\"; run 'akpxc help'\n" {
		t.Errorf("-x: exit %d, stderr %q", code, errOut)
	}
}
