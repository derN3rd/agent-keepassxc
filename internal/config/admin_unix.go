//go:build !windows

package config

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// checkOwnerMode returns a warning if fi is not owned by uid or is writable
// by group or others. what names the object in the warning.
func checkOwnerMode(fi os.FileInfo, uid uint32, what string) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uid {
		return what + " is not owned by root"
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return what + " is writable by group or others"
	}
	return ""
}

func checkFileInfo(fi os.FileInfo, uid uint32) string {
	if !fi.Mode().IsRegular() {
		return "admin config is not a regular file"
	}
	return checkOwnerMode(fi, uid, "admin config")
}

func checkDirInfo(fi os.FileInfo, uid uint32) string {
	if !fi.IsDir() {
		return "admin config directory is not a directory"
	}
	return checkOwnerMode(fi, uid, "admin config directory")
}

// openTrusted opens path without following symlinks and, if checkOwner,
// verifies the open file and its parent directory. Returns a warning on failure.
func openTrusted(path string, checkOwner bool) (*os.File, string) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, "admin config is not a regular file: " + path + "; ignoring it"
		}
		return nil, "admin config " + path + ": " + err.Error()
	}
	if !checkOwner {
		return f, ""
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, "admin config " + path + ": " + err.Error()
	}
	w := checkFileInfo(fi, 0)
	if w == "" {
		var dfi os.FileInfo
		if dfi, err = os.Lstat(filepath.Dir(path)); err != nil {
			w = "admin config directory: " + err.Error()
		} else {
			w = checkDirInfo(dfi, 0)
		}
	}
	if w != "" {
		f.Close()
		return nil, w + "; ignoring config"
	}
	return f, ""
}
