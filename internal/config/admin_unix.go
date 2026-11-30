//go:build !windows

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// checkFileInfo returns a warning if fi is not a regular file owned by uid
// and closed to group/others for writing.
func checkFileInfo(fi os.FileInfo, uid uint32) string {
	if !fi.Mode().IsRegular() {
		return "admin config is not a regular file"
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uid {
		return "admin config is not owned by root"
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return "admin config is writable by group or others"
	}
	return ""
}

// checkTrust checks the file and its parent directory (else a user could swap the file).
func checkTrust(path string, fi os.FileInfo) string {
	if w := checkFileInfo(fi, 0); w != "" {
		return w + ": " + path + "; ignoring it"
	}
	dfi, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return fmt.Sprintf("admin config directory: %v; ignoring config", err)
	}
	if !dfi.IsDir() {
		return "admin config directory is not a directory; ignoring config"
	}
	st, ok := dfi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return "admin config directory is not owned by root; ignoring config"
	}
	if dfi.Mode().Perm()&0o022 != 0 {
		return "admin config directory is writable by group or others; ignoring config"
	}
	return ""
}
