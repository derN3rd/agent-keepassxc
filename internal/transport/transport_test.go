package transport

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/derN3rd/agent-keepassxc/internal/kpxc"
)

func TestDialNotRunning(t *testing.T) {
	dir, err := os.MkdirTemp("", "kp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	old := socketPathOverride
	socketPathOverride = filepath.Join(dir, "s")
	defer func() { socketPathOverride = old }()

	_, err = DialKeePassXC(context.Background())
	if !errors.Is(err, kpxc.ErrNotRunning) {
		t.Fatalf("got %v, want ErrNotRunning", err)
	}
}
