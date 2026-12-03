package transport

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
)

// platformSocket returns the first existing KeePassXC socket: native and
// Flatpak builds use $XDG_RUNTIME_DIR/app/org.keepassxc.KeePassXC/ (older
// ones $XDG_RUNTIME_DIR), the Snap $SNAP_USER_COMMON (~/snap/keepassxc/common).
func platformSocket() (string, error) {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	cands := []string{
		filepath.Join(dir, "app", "org.keepassxc.KeePassXC", socketName),
		filepath.Join(dir, socketName),
	}
	if u, err := user.Current(); err == nil && filepath.IsAbs(u.HomeDir) {
		cands = append(cands, filepath.Join(u.HomeDir, "snap", "keepassxc", "common", socketName))
	}
	for _, c := range cands {
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}
	return cands[0], nil
}
