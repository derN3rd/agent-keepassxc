package session

// #include <libproc.h>
// #include <sys/proc_info.h>
import "C"

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
	"unsafe"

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
	// Exe is the kernel's resolved path of the running image, not the
	// (relative or symlinked) path passed to execve: the daemon compares it
	// with its own executable. Other users' processes may be unreadable;
	// Exe and Args are then left empty (they are only labels for those).
	var buf [C.PROC_PIDPATHINFO_MAXSIZE]C.char
	if n := C.proc_pidpath(C.int(pid), unsafe.Pointer(&buf[0]), C.uint32_t(len(buf))); n > 0 {
		p.Exe = C.GoStringN(&buf[0], n)
	}
	if b, err := unix.SysctlRaw("kern.procargs2", pid); err == nil {
		p.Args = parseProcargs(b)
	}
	return p, nil
}

// ProcCwd returns the current directory of pid (the kernel's path, not
// anything the process reports about itself).
func ProcCwd(pid int) (string, error) {
	var vi C.struct_proc_vnodepathinfo
	n := C.proc_pidinfo(C.int(pid), C.PROC_PIDVNODEPATHINFO, 0, unsafe.Pointer(&vi), C.int(C.sizeof_struct_proc_vnodepathinfo))
	if n != C.sizeof_struct_proc_vnodepathinfo {
		return "", fmt.Errorf("current directory of process %d unknown", pid)
	}
	return C.GoString(&vi.pvi_cdir.vip_path[0]), nil
}

// parseProcargs returns the arguments from kern.procargs2: argc (int32), the
// exec path, NUL padding, then argc NUL-terminated arguments (environment
// follows).
func parseProcargs(b []byte) (args []string) {
	if len(b) < 4 {
		return nil
	}
	argc := int(int32(binary.NativeEndian.Uint32(b)))
	b = b[4:]
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return nil
	}
	b = bytes.TrimLeft(b[i:], "\x00")
	for ; argc > 0 && len(args) < 4096; argc-- {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			break
		}
		args, b = append(args, string(b[:i])), b[i+1:]
	}
	return args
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

// Now returns the current time; macOS start times have microsecond precision.
func Now() time.Time { return time.Now() }
