package daemon

import (
	"errors"
	"os"
	"os/exec"
)

// The daemon is not supported on windows yet; SocketPath fails first.

func detach(*exec.Cmd) {}

func ownedByMe(os.FileInfo) bool { return false }

func lock(string) (*os.File, error) { return nil, errors.New("not supported on windows yet") }

// LockHolder reports no daemon on windows yet.
func LockHolder(string) (pid int, held bool, err error) { return 0, false, nil }
