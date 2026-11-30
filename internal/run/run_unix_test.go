//go:build !windows

package run

import (
	"context"
	"strings"
	"syscall"
	"testing"
	"time"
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
