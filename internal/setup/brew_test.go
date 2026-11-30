package setup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStableExeHomebrew(t *testing.T) {
	prefix, _ := filepath.EvalSymlinks(t.TempDir())
	cellar := filepath.Join(prefix, "Cellar", "akpxc", "0.1.0", "bin", "akpxc")
	opt := filepath.Join(prefix, "opt", "akpxc")
	if err := os.MkdirAll(filepath.Dir(cellar), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cellar, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(opt), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "Cellar", "akpxc", "0.1.0"), opt); err != nil {
		t.Fatal(err)
	}

	if got, want := stableExe(cellar), filepath.Join(opt, "bin", "akpxc"); got != want {
		t.Errorf("Cellar path: got %q, want %q", got, want)
	}
	other := filepath.Join(prefix, "bin", "akpxc")
	if got := stableExe(other); got != other {
		t.Errorf("non-Homebrew path changed: %q", got)
	}
	// opt link pointing elsewhere: keep the real path.
	os.Remove(opt)
	os.Symlink(filepath.Join("..", "Cellar", "akpxc", "9.9.9"), opt)
	if got := stableExe(cellar); got != cellar {
		t.Errorf("mismatching opt link: got %q, want %q", got, cellar)
	}
}
