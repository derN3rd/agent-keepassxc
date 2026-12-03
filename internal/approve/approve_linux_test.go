package approve

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakePkcheck installs a pkcheck that records its arguments and environment
// and runs body, and an installed policy file. It returns the record path.
func fakePkcheck(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	rec := filepath.Join(dir, "rec")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" >" + rec + "\nenv >>" + rec + "\n" + body + "\n"
	p := filepath.Join(dir, "pkcheck")
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	pol := filepath.Join(dir, "policy")
	if err := os.WriteFile(pol, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	oldP, oldPol := pkcheck, policyPath
	pkcheck, policyPath = p, pol
	t.Cleanup(func() { pkcheck, policyPath = oldP, oldPol })
	return rec
}

func TestPolkitApproveArgsAndEnv(t *testing.T) {
	rec := fakePkcheck(t, "exit 0")
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	r := Request{Kind: KindRead, Origin: "<b>agent</b> $(x)", Items: []Item{github}, TTL: time.Minute, Reason: "deploy"}
	if err := System().Approve(context.Background(), r); err != nil {
		t.Fatalf("approve: %v", err)
	}
	b, _ := os.ReadFile(rec)
	got := string(b)
	text := polkitText("", Message(r))
	want := strings.Join([]string{"--action-id", "io.github.agentkeepassxc.approve.u" + strconv.Itoa(os.Getuid()), "--process", strconv.Itoa(os.Getpid()),
		"--allow-user-interaction", "--detail", "polkit.message", text}, "\n") + "\n"
	if !strings.HasPrefix(got, want) {
		t.Fatalf("args:\n%s\nwant prefix:\n%s", got, want)
	}
	if !strings.HasPrefix(text, "akpxc is trying to allow ‹b›agent‹/b› $ (x) to read") || !strings.HasSuffix(text, "(unverified): deploy.") {
		t.Fatalf("text %q", text)
	}
	if strings.Contains(got, "LD_PRELOAD") {
		t.Fatalf("daemon environment reached pkcheck:\n%s", got)
	}
}

func TestPolkitExitCodes(t *testing.T) {
	r := Request{Kind: KindSearch, Origin: "o", TTL: time.Minute}
	for _, c := range []struct {
		body string
		want error
	}{
		{"exit 1", ErrDenied},
		{"exit 3", ErrDenied},
		{"exit 42", ErrDenied},
		{"kill -9 $$", ErrDenied},
		{"exit 2", ErrUnavailable},
		{"echo 'Error checking for authorization: GDBus.Error:org.freedesktop.PolicyKit1.Error.Failed: Action io.github.agentkeepassxc.approve is not registered' >&2; exit 127", ErrSetup},
		{"echo 'Only trusted callers (e.g. uid 0 or an action owner) can use CheckAuthorization() and pass details' >&2; exit 127", ErrSetup},
		{"exit 127", ErrUnavailable},
	} {
		fakePkcheck(t, c.body)
		if err := System().Approve(context.Background(), r); !errors.Is(err, c.want) {
			t.Errorf("%q: %v, want %v", c.body, err, c.want)
		}
	}
}

func TestPolkitNotSetUp(t *testing.T) {
	r := Request{Kind: KindSearch, Origin: "o", TTL: time.Minute}
	fakePkcheck(t, "exit 0")
	policyPath = filepath.Join(t.TempDir(), "missing")
	if err := System().Approve(context.Background(), r); !errors.Is(err, ErrSetup) {
		t.Errorf("no policy: %v, want ErrSetup", err)
	}
	fakePkcheck(t, "exit 0")
	pkcheck = filepath.Join(t.TempDir(), "missing")
	if err := System().Approve(context.Background(), r); !errors.Is(err, ErrSetup) {
		t.Errorf("no pkcheck: %v, want ErrSetup", err)
	}
}

func TestPolkitTimeoutKillsPkcheck(t *testing.T) {
	fakePkcheck(t, "exec sleep 30")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := System().Approve(ctx, Request{Kind: KindSearch, Origin: "o", TTL: time.Minute})
	if !errors.Is(err, ErrTimeout) || time.Since(start) > 5*time.Second {
		t.Fatalf("%v after %v, want ErrTimeout at once", err, time.Since(start))
	}
}

func TestPreferredLanguageLinux(t *testing.T) {
	for _, c := range []struct{ language, lcAll, lang, want string }{
		{"", "", "de_DE.UTF-8", "de"},
		{"", "", "pt_BR.UTF-8@euro", "pt-BR"},
		{"fr:de", "", "de_DE.UTF-8", "fr"},
		{"", "ja_JP.UTF-8", "de_DE.UTF-8", "ja"},
		{"", "", "C.UTF-8", "en"},
		{"", "", "", "en"},
	} {
		t.Setenv("LANGUAGE", c.language)
		t.Setenv("LC_ALL", c.lcAll)
		t.Setenv("LC_MESSAGES", "")
		t.Setenv("LANG", c.lang)
		if got := UserLang(); got != c.want {
			t.Errorf("%+v: %q, want %q", c, got, c.want)
		}
	}
}
