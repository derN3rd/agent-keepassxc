package run

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/derN3rd/agent-keepassxc/internal/redact"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

var fixture = []redact.Secret{{Name: "P", Value: []byte("hunter22")}}

func runSh(t *testing.T, script string, secrets []redact.Secret) (int, string, string, error) {
	t.Helper()
	var out, errb syncBuf
	code, err := Run(context.Background(), []string{"sh", "-c", script}, secrets, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String(), err
}

func TestEnvInjected(t *testing.T) {
	code, out, _, err := runSh(t, `test "$P" = hunter22 && echo ok`, fixture)
	if err != nil || code != 0 || out != "ok\n" {
		t.Fatalf("code=%d out=%q err=%v", code, out, err)
	}
}

func TestStdoutAndStderrRedacted(t *testing.T) {
	_, out, errs, err := runSh(t, `echo $P; echo $P >&2`, fixture)
	if err != nil || out != "[REDACTED:P]\n" || errs != "[REDACTED:P]\n" {
		t.Fatalf("out=%q err=%q runerr=%v", out, errs, err)
	}
}

func TestPlaceholderExpanded(t *testing.T) {
	var out, errb syncBuf
	code, err := Run(context.Background(), []string{"sh", "-c", "echo {{P}}"}, fixture, strings.NewReader(""), &out, &errb)
	if err != nil || code != 0 || out.String() != "[REDACTED:P]\n" {
		t.Fatalf("code=%d out=%q err=%v", code, out.String(), err)
	}
}

func TestUnknownPlaceholderStartsNothing(t *testing.T) {
	var out, errb syncBuf
	code, err := Run(context.Background(), []string{"sh", "-c", "echo started; echo {{NOPE}}"}, fixture, strings.NewReader(""), &out, &errb)
	if !errors.Is(err, ErrUnknownPlaceholder) || code != 0 || out.String() != "" {
		t.Fatalf("code=%d out=%q err=%v", code, out.String(), err)
	}
}

func TestSecretOverridesParentEnv(t *testing.T) {
	t.Setenv("P", "parent")
	code, out, _, err := runSh(t, `env | grep -c '^P='; echo $P`, fixture)
	if err != nil || code != 0 || out != "1\n[REDACTED:P]\n" {
		t.Fatalf("code=%d out=%q err=%v", code, out, err)
	}
}

func TestExitCodePassthrough(t *testing.T) {
	code, _, _, err := runSh(t, `exit 7`, nil)
	if err != nil || code != 7 {
		t.Fatalf("code=%d err=%v", code, err)
	}
}

func TestKilledBySignal(t *testing.T) {
	code, _, _, err := runSh(t, `kill -INT $$`, nil)
	if err != nil || code != 130 {
		t.Fatalf("code=%d err=%v", code, err)
	}
}

func TestNotFound(t *testing.T) {
	var out, errb syncBuf
	_, err := Run(context.Background(), []string{"akpxc-no-such-program"}, nil, nil, &out, &errb)
	if err == nil {
		t.Fatal("expected error")
	}
}
