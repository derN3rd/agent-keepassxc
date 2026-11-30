package transport

import (
	"fmt"
	"os"
	"path/filepath"
)

func platformSocket() (string, error) {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	cands := []string{
		filepath.Join(dir, "app", "org.keepassxc.KeePassXC", socketName),
		filepath.Join(dir, socketName),
	}
	for _, c := range cands {
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}
	return cands[0], nil
}
