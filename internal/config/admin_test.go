package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hasWarn(ws []string, sub string) bool {
	for _, w := range ws {
		if strings.Contains(w, sub) {
			return true
		}
	}
	return false
}

func TestAdminMissing(t *testing.T) {
	a, ws := LoadAdmin(filepath.Join(t.TempDir(), "nope.toml"))
	if a != Defaults() || len(ws) != 0 {
		t.Fatalf("got %+v %v", a, ws)
	}
	if d := Defaults(); d.SkipApproval || d.MaxTTL != 60*time.Minute || d.SearchGrant != 5*time.Minute {
		t.Fatalf("defaults %+v", d)
	}
}

func TestAdminWrongOwner(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("needs non-root")
	}
	p := filepath.Join(t.TempDir(), "c.toml")
	if err := os.WriteFile(p, []byte("SUPER_DANGEROUS_SKIP_APPROVAL = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a, ws := LoadAdmin(p)
	if a != Defaults() || !hasWarn(ws, "not owned by root") {
		t.Fatalf("got %+v %v", a, ws)
	}
}

func TestAdminSymlinkRejected(t *testing.T) {
	d := t.TempDir()
	real := filepath.Join(d, "real.toml")
	if err := os.WriteFile(real, []byte("max_ttl = \"1m\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	l := filepath.Join(d, "l.toml")
	if err := os.Symlink(real, l); err != nil {
		t.Fatal(err)
	}
	a, ws := LoadAdmin(l)
	if a != Defaults() || !hasWarn(ws, "not a regular file") {
		t.Fatalf("got %+v %v", a, ws)
	}
}

func TestAdminParse(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.toml")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("SUPER_DANGEROUS_SKIP_APPROVAL = true\nmax_ttl = \"30m\"\nsearch_grant = \"2m\"\n")
	a, ws := loadAdmin(p, false)
	if !a.SkipApproval || a.MaxTTL != 30*time.Minute || a.SearchGrant != 2*time.Minute || len(ws) != 0 {
		t.Fatalf("got %+v %v", a, ws)
	}

	write("max_ttl = \"45m\"\nbogus = 1\n")
	a, ws = loadAdmin(p, false)
	if a.MaxTTL != 45*time.Minute || !hasWarn(ws, "unknown key bogus") {
		t.Fatalf("got %+v %v", a, ws)
	}

	for _, bad := range []string{"max_ttl = \"abc\"", "max_ttl = \"0s\"", "max_ttl = \"25h\"", "max_ttl = \"-5m\""} {
		write(bad)
		a, ws = loadAdmin(p, false)
		if a.MaxTTL != 60*time.Minute || len(ws) != 1 {
			t.Fatalf("%s: got %+v %v", bad, a, ws)
		}
	}
	write("search_grant = \"48h\"")
	a, ws = loadAdmin(p, false)
	if a.SearchGrant != 5*time.Minute || len(ws) != 1 {
		t.Fatalf("got %+v %v", a, ws)
	}

	write("super_dangerous_skip_approval = true\nMax_TTL = \"1m\"")
	a, ws = loadAdmin(p, false)
	if a != Defaults() || !hasWarn(ws, "unknown key super_dangerous_skip_approval") || !hasWarn(ws, "unknown key Max_TTL") {
		t.Fatalf("got %+v %v", a, ws)
	}

	write("max_ttl = [")
	a, ws = loadAdmin(p, false)
	if a != Defaults() || !hasWarn(ws, "invalid config:") {
		t.Fatalf("got %+v %v", a, ws)
	}
}
