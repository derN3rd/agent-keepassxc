//go:build !windows

package run

import (
	"context"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSignalForwarded(t *testing.T) {
	var out, errb syncBuf
	type res struct {
		code int
		err  error
	}
	done := make(chan res, 1)
	go func() {
		c, err := Run(context.Background(),
			[]string{"sh", "-c", `sleep 5 & trap 'echo got; kill $!; exit 0' TERM; echo ready; wait`},
			nil, strings.NewReader(""), &out, &errb)
		done <- res{c, err}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), "ready\n") {
		if time.Now().After(deadline) {
			t.Fatal("child never became ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Run registered Notify before starting the child, so this does not kill the test binary.
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil || r.code != 0 || out.String() != "ready\ngot\n" {
			t.Fatalf("code=%d out=%q err=%v", r.code, out.String(), r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
}

func TestCloseInheritedFDs(t *testing.T) {
	fd, err := syscall.Dup(2) // dup(2) clears close-on-exec
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if cloexec(t, fd) {
		t.Fatal("dup'd fd already close-on-exec")
	}
	CloseInheritedFDs()
	if !cloexec(t, fd) {
		t.Fatal("inherited fd is not close-on-exec")
	}
	if cloexec(t, 2) {
		t.Fatal("stderr must stay inheritable")
	}
}

func cloexec(t *testing.T, fd int) bool {
	t.Helper()
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		t.Fatal(err)
	}
	return flags&unix.FD_CLOEXEC != 0
}
