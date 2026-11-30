//go:build !windows

package run

import (
	"os"
	"syscall"
)

var forwardSignals = []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}
