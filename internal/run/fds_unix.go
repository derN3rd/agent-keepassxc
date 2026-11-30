//go:build !windows

package run

import (
	"os"
	"strconv"
	"syscall"
)

// CloseInheritedFDs marks every descriptor above stderr close-on-exec, so a
// child never inherits one that akpxc's own parent passed in (e.g. a socket).
func CloseInheritedFDs() {
	ents, err := os.ReadDir("/dev/fd")
	if err != nil {
		for fd := 3; fd < 1024; fd++ { // ponytail: misses fds ≥ 1024 when /dev/fd is unavailable
			syscall.CloseOnExec(fd)
		}
		return
	}
	for _, e := range ents {
		if fd, err := strconv.Atoi(e.Name()); err == nil && fd > 2 {
			syscall.CloseOnExec(fd)
		}
	}
}
