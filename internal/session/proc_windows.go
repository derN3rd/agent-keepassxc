package session

import (
	"errors"
	"net"
	"time"
)

var errUnsupported = errors.New("session identification is not supported on windows yet")

func procInfo(int) (Proc, error) { return Proc{}, errUnsupported }

// PeerPID is not supported on windows yet.
func PeerPID(*net.UnixConn) (int, error) { return 0, errUnsupported }

// PeerUID is not supported on windows yet.
func PeerUID(*net.UnixConn) (int, error) { return 0, errUnsupported }

// ProcCwd is not supported on windows yet.
func ProcCwd(int) (string, error) { return "", errUnsupported }

// Now returns the current time.
func Now() time.Time { return time.Now() }
