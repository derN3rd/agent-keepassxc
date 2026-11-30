package session

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

func procInfo(pid int) (Proc, error) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return Proc{}, err
	}
	if int(k.Proc.P_pid) != pid {
		return Proc{}, errors.New("no such process")
	}
	st := k.Proc.P_starttime
	p := Proc{PID: pid, PPID: int(k.Eproc.Ppid), Start: time.Unix(st.Sec, int64(st.Usec)*1000)}
	// Arguments of other users' processes are not readable; they are only
	// needed for labels, so leave them empty.
	if b, err := unix.SysctlRaw("kern.procargs2", pid); err == nil {
		p.Exe, p.Args = parseProcargs(b)
	}
	return p, nil
}

// parseProcargs parses kern.procargs2: argc (int32), the exec path, NUL
// padding, then argc NUL-terminated arguments (environment follows).
func parseProcargs(b []byte) (exe string, args []string) {
	if len(b) < 4 {
		return "", nil
	}
	argc := int(int32(binary.NativeEndian.Uint32(b)))
	b = b[4:]
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", nil
	}
	exe, b = string(b[:i]), bytes.TrimLeft(b[i:], "\x00")
	for ; argc > 0 && len(args) < 4096; argc-- {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			break
		}
		args, b = append(args, string(b[:i])), b[i+1:]
	}
	return exe, args
}

func sockopt(c *net.UnixConn, f func(fd int) error) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = f(int(fd)) }); err != nil {
		return err
	}
	return ferr
}

// PeerPID returns the PID of the process on the other end of c.
func PeerPID(c *net.UnixConn) (pid int, err error) {
	err = sockopt(c, func(fd int) (e error) {
		pid, e = unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		return e
	})
	return pid, err
}

// PeerUID returns the user ID of the process on the other end of c.
func PeerUID(c *net.UnixConn) (uid int, err error) {
	err = sockopt(c, func(fd int) error {
		x, e := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if e == nil {
			uid = int(x.Uid)
		}
		return e
	})
	return uid, err
}
