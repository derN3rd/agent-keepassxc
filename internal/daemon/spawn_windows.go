package daemon

import (
	"os"
	"os/exec"
)

// detach is a no-op: the daemon is not supported on windows yet (SocketPath
// fails first).
func detach(*exec.Cmd) {}

func ownedByMe(os.FileInfo) bool { return false }
