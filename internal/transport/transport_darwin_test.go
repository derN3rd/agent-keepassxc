package transport

import (
	"strings"
	"testing"
)

func TestSocketPathDarwin(t *testing.T) {
	p, err := KeePassXCSocket()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(p, "/var/folders/") || !strings.HasSuffix(p, "/org.keepassxc.KeePassXC.BrowserServer") {
		t.Fatalf("unexpected path %q", p)
	}
}
