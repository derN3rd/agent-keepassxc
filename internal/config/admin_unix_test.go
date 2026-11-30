//go:build !windows

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckFileInfoPerm(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.toml")
	os.WriteFile(p, nil, 0o600)
	os.Chmod(p, 0o664)
	fi, _ := os.Lstat(p)
	w := checkFileInfo(fi, uint32(os.Getuid()))
	if !strings.Contains(w, "writable by group or others") {
		t.Fatalf("got %q", w)
	}
	os.Chmod(p, 0o644)
	fi, _ = os.Lstat(p)
	if w := checkFileInfo(fi, uint32(os.Getuid())); w != "" {
		t.Fatalf("got %q", w)
	}
}
