//go:build !windows

package main

import (
	"strconv"
	"syscall"
	"testing"

	"github.com/derN3rd/agent-keepassxc/internal/daemon"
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
