package setup

import (
	"path/filepath"
	"strings"
)

// stableExe maps a Homebrew Cellar path (<prefix>/Cellar/akpxc/<version>/bin/akpxc)
// to the version-independent <prefix>/opt/akpxc/bin/akpxc, so the LaunchAgent
// keeps working after `brew upgrade`. The opt path is used only when it
// currently resolves to the same binary; otherwise p is returned unchanged.
func stableExe(p string) string {
	dir, file := filepath.Split(p)
	parts := strings.Split(filepath.Clean(dir), string(filepath.Separator))
	n := len(parts)
	if file != "akpxc" || n < 4 || parts[n-1] != "bin" || parts[n-3] != "akpxc" || parts[n-4] != "Cellar" {
		return p
	}
	prefix := string(filepath.Separator) + filepath.Join(parts[:n-4]...)
	opt := filepath.Join(prefix, "opt", "akpxc", "bin", "akpxc")
	if real, err := filepath.EvalSymlinks(opt); err != nil || real != p {
		return p
	}
	return opt
}
