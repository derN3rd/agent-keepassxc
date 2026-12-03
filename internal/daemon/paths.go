package daemon

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
)

// ServiceLabel is the launchd label of the daemon service (macOS).
const ServiceLabel = "io.github.agentkeepassxc.daemon"

// PlistPath returns the LaunchAgent plist path below home (macOS).
func PlistPath(home string) string {
	return filepath.Join(home, "Library", "LaunchAgents", ServiceLabel+".plist")
}

// UnitName is the systemd user unit of the daemon service (Linux).
const UnitName = "agent-keepassxc.service"

// UnitPath returns the systemd user unit path below home (Linux).
func UnitPath(home string) string {
	return filepath.Join(home, ".config", "systemd", "user", UnitName)
}

// socketPathOverride is set by tests only. Never from env or flags (AGENTS.md
// invariant 4).
var socketPathOverride string

// SocketPath returns the daemon socket path. On macOS the home directory
// comes from the user database, not $HOME, which the agent controls.
func SocketPath() (string, error) {
	if socketPathOverride != "" {
		return socketPathOverride, nil
	}
	switch runtime.GOOS {
	case "darwin":
		u, err := user.Current()
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(u.HomeDir) {
			return "", errors.New("no home directory for the current user")
		}
		return filepath.Join(u.HomeDir, "Library", "Application Support", "agent-keepassxc", "daemon.sock"), nil
	case "windows":
		return "", errors.New("the akpxc daemon is not supported on windows yet")
	default:
		// ponytail: XDG_RUNTIME_DIR is env; the client's peer check (same uid,
		// same binary) is what protects a redirected path.
		dir := os.Getenv("XDG_RUNTIME_DIR")
		if !filepath.IsAbs(dir) {
			dir = filepath.Join("/run/user", strconv.Itoa(os.Getuid()))
		}
		return filepath.Join(dir, "agent-keepassxc", "daemon.sock"), nil
	}
}
