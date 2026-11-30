//go:build !windows

package main

// Tests here start real programs (sh, echo, true).

import (
	"bytes"
	"strconv"
	"syscall"
	"testing"

	"github.com/derN3rd/agent-keepassxc/internal/daemon"
	"github.com/derN3rd/agent-keepassxc/internal/redact"
)

func TestRunDoesNotLeakInheritedFDs(t *testing.T) {
	fd, err := syscall.Dup(2) // dup(2) clears close-on-exec, like an fd from akpxc's parent
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	fake(t, func(daemon.Req) daemon.Resp { return daemon.Resp{} })
	n := strconv.Itoa(fd)
	if code, _, errOut := runCLI("sh", "-c", "if [ -e /dev/fd/"+n+" ]; then exit 9; fi"); code != 0 {
		t.Fatalf("child inherited fd %s: exit %d, stderr %q", n, code, errOut)
	}
}

func TestRunUsesSecrets(t *testing.T) {
	reqs := fake(t, func(daemon.Req) daemon.Resp {
		return daemon.Resp{Secrets: []redact.Secret{{Name: "P", Value: []byte(secretVal)}}}
	})
	code, out, errOut := runCLI("sh", "-c", "echo $P; echo '{{P}}' >&2; exit 7")
	if code != 7 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	noSecret(t, out, errOut)
	if out != "[REDACTED:P]\n" || errOut != "[REDACTED:P]\n" {
		t.Fatalf("stdout %q, stderr %q", out, errOut)
	}
	if (*reqs)[0].Op != "secrets" {
		t.Fatalf("req %+v", (*reqs)[0])
	}
}

func TestRunZeroesSecrets(t *testing.T) {
	val := []byte(secretVal)
	fake(t, func(daemon.Req) daemon.Resp {
		return daemon.Resp{Secrets: []redact.Secret{{Name: "P", Value: val}}}
	})
	if code, _, errOut := runCLI("true"); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !bytes.Equal(val, make([]byte, len(val))) {
		t.Fatal("secret value not zeroed after run")
	}

	// Also when the program cannot start.
	val = []byte(secretVal)
	if code, _, _ := runCLI("/nonexistent/akpxc-test-program"); code != 125 {
		t.Fatalf("exit %d", code)
	}
	if !bytes.Equal(val, make([]byte, len(val))) {
		t.Fatal("secret value not zeroed after a failed start")
	}
}

func TestDoubleDashRunsReservedName(t *testing.T) {
	reqs := fake(t, func(daemon.Req) daemon.Resp { return daemon.Resp{} })
	code, out, errOut := runCLI("--", "echo", "env")
	if code != 0 || out != "env\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if (*reqs)[0].Op != "secrets" {
		t.Fatalf("req %+v", (*reqs)[0])
	}
}
