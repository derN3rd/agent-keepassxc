//go:build darwin || linux

package setup

import (
	"errors"
	"fmt"
	"net"
	"os"
	osexec "os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/daemon"
	"github.com/derN3rd/agent-keepassxc/internal/session"
)

func userHome() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

func exec(args []string) ([]byte, error) {
	return osexec.Command(args[0], args[1:]...).CombinedOutput()
}

func (d Deps) sleep(t time.Duration) {
	if d.Sleep != nil {
		d.Sleep(t)
		return
	}
	time.Sleep(t)
}

// writeAtomic writes p (mode 0644) through a fresh temp file (no
// predictable name).
func writeAtomic(p, content string) error {
	f, err := os.CreateTemp(filepath.Dir(p), filepath.Base(p)+".*.tmp")
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), p)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// stopFallback stops an akpxc daemon that holds the daemon lock and waits
// up to 6 seconds for the lock to be free, so the service's daemon can take
// it. Called after the service is stopped, so the holder is never the
// service's daemon.
func stopFallback(d Deps) error {
	sock, err := d.SocketPath()
	if err != nil {
		return err
	}
	signalled := false
	for i := 0; ; i++ {
		pid, held, err := daemon.LockHolder(sock)
		if err != nil || !held {
			return err
		}
		if i == 60 {
			return fmt.Errorf("an akpxc daemon (pid %d) does not stop", pid)
		}
		if !signalled && pid > 0 {
			if !sameBinary(pid) {
				return fmt.Errorf("process %d holds the akpxc daemon lock but is not akpxc", pid)
			}
			if err := syscall.Kill(pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
				return fmt.Errorf("cannot stop the temporary akpxc daemon (pid %d): %w", pid, err)
			}
			signalled = true
		}
		d.sleep(100 * time.Millisecond)
	}
}

// sameBinary reports whether pid runs a binary named like this one; an
// upgrade may have moved or deleted it (Homebrew keeps one path per version;
// Linux then reports "<path> (deleted)").
func sameBinary(pid int) bool {
	exe, err := session.ProcExe(pid)
	own, err2 := os.Executable()
	exe = strings.TrimSuffix(exe, " (deleted)")
	return err == nil && err2 == nil && filepath.Base(exe) == filepath.Base(own)
}

// serviceAnswers waits up to 3 seconds until the daemon socket answers from
// the pid the service manager reports ("" while it reports none).
func serviceAnswers(d Deps, servicePID func(Deps) string) bool {
	sock, err := d.SocketPath()
	if err != nil {
		return false
	}
	for i := 0; i < 30; i++ {
		if i > 0 {
			d.sleep(100 * time.Millisecond)
		}
		want := servicePID(d)
		if want == "" {
			continue
		}
		c, err := net.DialTimeout("unix", sock, time.Second)
		if err != nil {
			continue
		}
		pid, err := session.PeerPID(c.(*net.UnixConn))
		c.Close()
		if err == nil && strconv.Itoa(pid) == want {
			return true
		}
	}
	return false
}
