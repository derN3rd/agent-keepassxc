//go:build darwin || linux

package setup

import (
	"bufio"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/config"
	"github.com/derN3rd/agent-keepassxc/internal/daemon"
	"github.com/derN3rd/agent-keepassxc/internal/kpxc/kpxctest"
)

// TestHelperHoldLock is a child process for TestServiceInstallStopsFallback:
// it holds the daemon lock like a fallback daemon.
func TestHelperHoldLock(t *testing.T) {
	p := os.Getenv("AKPXC_TEST_HOLD_LOCK")
	if p == "" {
		t.Skip("helper process only")
	}
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(f, "%d\n", os.Getpid())
	fmt.Println("locked")
	time.Sleep(time.Minute)
}

// A fallback daemon holding the lock would keep the service's daemon
// from starting: install stops it first (R20).
func TestServiceInstallStopsFallback(t *testing.T) {
	d := testDeps(t, kpxctest.New(t, nil), config.MemStore())
	fakeService(t, &d, os.Getpid())
	d.Sleep = time.Sleep
	sock, _ := d.SocketPath()
	cmd := osexec.Command(os.Args[0], "-test.run=^TestHelperHoldLock$")
	cmd.Env = append(os.Environ(), "AKPXC_TEST_HOLD_LOCK="+filepath.Join(filepath.Dir(sock), "daemon.lock"))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	for sc := bufio.NewScanner(stdout); sc.Scan() && sc.Text() != "locked"; {
	}
	if _, held, _ := daemon.LockHolder(sock); !held {
		t.Fatal("helper does not hold the lock")
	}
	code, out, e := run(d, "service", "install")
	if code != 0 || !strings.Contains(out, "✓ service installed") {
		t.Fatalf("code %d out %q err %q", code, out, e)
	}
	err = cmd.Wait()
	if ee, ok := err.(*osexec.ExitError); !ok || ee.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM {
		t.Fatalf("helper: %v, want killed by SIGTERM", err)
	}
	if _, held, _ := daemon.LockHolder(sock); held {
		t.Fatal("lock still held")
	}
}
