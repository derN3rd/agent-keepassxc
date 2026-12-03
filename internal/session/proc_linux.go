package session

import (
	"bufio"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// ponytail: USER_HZ is 100 on every mainstream Linux arch; Go has no sysconf without cgo.
const clkTck = 100

// bootTime is read once so start times stay stable for the daemon's lifetime
// (btime in /proc/stat can shift by a second between reads).
var bootTime = sync.OnceValues(func() (int64, error) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if v, ok := strings.CutPrefix(s.Text(), "btime "); ok {
			return strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		}
	}
	return 0, errors.New("btime missing from /proc/stat")
})

// Now returns the current time on the clock that process start times use:
// the cached btime plus CLOCK_BOOTTIME. Comparing a start time with
// time.Now() would be off by up to a second, btime's precision (design §5.2).
func Now() time.Time {
	bt, err := bootTime()
	var ts unix.Timespec
	if err != nil || unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return time.Now() // procInfo fails too, so the peer is rejected
	}
	return time.Unix(bt, 0).Add(time.Duration(ts.Nano()))
}

func procInfo(pid int) (Proc, error) {
	dir := "/proc/" + strconv.Itoa(pid)
	stat, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return Proc{}, err
	}
	ppid, ticks, err := parseStat(string(stat))
	if err != nil {
		return Proc{}, err
	}
	bt, err := bootTime()
	if err != nil {
		return Proc{}, err
	}
	p := Proc{PID: pid, PPID: ppid, Start: time.Unix(bt, 0).Add(time.Duration(ticks) * (time.Second / clkTck))}
	// Other users' exe links are not readable; they are only needed for labels.
	p.Exe, _ = os.Readlink(dir + "/exe")
	if b, err := os.ReadFile(dir + "/cmdline"); err == nil && len(b) > 0 {
		p.Args = strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00")
	}
	return p, nil
}

// ProcCwd returns the current directory of pid.
func ProcCwd(pid int) (string, error) { return os.Readlink("/proc/" + strconv.Itoa(pid) + "/cwd") }

// parseStat returns ppid (field 4) and starttime (field 22) of a
// /proc/<pid>/stat line. comm (field 2) may contain spaces and ')'.
func parseStat(s string) (ppid int, start uint64, err error) {
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, 0, errors.New("malformed stat")
	}
	f := strings.Fields(s[i+1:]) // f[0] is field 3
	if len(f) < 20 {
		return 0, 0, errors.New("malformed stat")
	}
	if ppid, err = strconv.Atoi(f[1]); err != nil {
		return 0, 0, err
	}
	start, err = strconv.ParseUint(f[19], 10, 64)
	return ppid, start, err
}

func ucred(c *net.UnixConn) (*unix.Ucred, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var u *unix.Ucred
	var uerr error
	if err := rc.Control(func(fd uintptr) {
		u, uerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	return u, uerr
}

// PeerPID returns the PID of the process on the other end of c.
func PeerPID(c *net.UnixConn) (int, error) {
	u, err := ucred(c)
	if err != nil {
		return 0, err
	}
	return int(u.Pid), nil
}

// PeerUID returns the user ID of the process on the other end of c.
func PeerUID(c *net.UnixConn) (int, error) {
	u, err := ucred(c)
	if err != nil {
		return 0, err
	}
	return int(u.Uid), nil
}
