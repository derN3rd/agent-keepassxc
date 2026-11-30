// Package transport locates and dials the KeePassXC browser-integration socket.
package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"

	"github.com/derN3rd/agent-keepassxc/internal/kpxc"
)

// socketPathOverride is set by tests only. Never from env or flags (AGENTS.md invariant 4).
var socketPathOverride string

const socketName = "org.keepassxc.KeePassXC.BrowserServer"

// KeePassXCSocket returns the path of the KeePassXC browser socket.
func KeePassXCSocket() (string, error) {
	if socketPathOverride != "" {
		return socketPathOverride, nil
	}
	return platformSocket()
}

// DialKeePassXC connects to KeePassXC. The error wraps kpxc.ErrNotRunning when nothing listens.
func DialKeePassXC(ctx context.Context) (net.Conn, error) {
	path, err := KeePassXCSocket()
	if err != nil {
		return nil, err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("%w: %s", kpxc.ErrNotRunning, path)
		}
		return nil, fmt.Errorf("dial %s: %w", path, err)
	}
	return conn, nil
}
