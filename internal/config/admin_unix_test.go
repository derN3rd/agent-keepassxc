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
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o664); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	w := checkFileInfo(fi, uint32(os.Getuid()))
	if !strings.Contains(w, "writable by group or others") {
		t.Fatalf("got %q", w)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if fi, err = os.Lstat(p); err != nil {
		t.Fatal(err)
	}
	if w := checkFileInfo(fi, uint32(os.Getuid())); w != "" {
		t.Fatalf("got %q", w)
	}
}

func TestCheckDirInfoPerm(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0o775); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(d)
	if err != nil {
		t.Fatal(err)
	}
	if w := checkDirInfo(fi, uint32(os.Getuid())); !strings.Contains(w, "directory is writable by group or others") {
		t.Fatalf("got %q", w)
	}
}
