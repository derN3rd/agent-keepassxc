package setup

import (
	"bytes"
	"context"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/derN3rd/agent-keepassxc/internal/config"
	"github.com/derN3rd/agent-keepassxc/internal/kpxc/kpxctest"
)

const sock = "/tmp/x/daemon.sock"

func testDeps(t *testing.T, srv *kpxctest.Server, store config.AssocStore) Deps {
	t.Helper()
	return Deps{
		Dial: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", srv.Path())
		},
		Store:      store,
		Launchctl:  func(args ...string) ([]byte, error) { return nil, os.ErrNotExist },
		Exe:        func() (string, error) { return "/opt/akpxc", nil },
		Home:       t.TempDir(),
		SocketPath: func() (string, error) { return sock, nil },
		LoadAdmin:  func() (config.Admin, []string) { return config.Defaults(), nil },
	}
}

func run(d Deps, args ...string) (int, string, string) {
	var o, e bytes.Buffer
	c := Run(args, &o, &e, d)
	return c, o.String(), e.String()
}

func TestDBAddAppends(t *testing.T) {
	store := config.MemStore()
	// Two fake databases: the second server does not know the first's association.
	for i := 1; i <= 2; i++ {
		srv := kpxctest.New(t, nil)
		code, out, errOut := run(testDeps(t, srv, store), "db", "add")
		if code != 0 || !strings.Contains(out, "connected") {
			t.Fatalf("add %d: code %d out %q err %q", i, code, out, errOut)
		}
	}
	as, _ := store.Load()
	if len(as) != 2 {
		t.Fatalf("want 2 associations, got %d", len(as))
	}
}

func TestDBAddAlreadyConnected(t *testing.T) {
	store := config.MemStore()
	srv := kpxctest.New(t, nil)
	d := testDeps(t, srv, store)
	run(d, "db", "add")
	code, out, _ := run(d, "db", "add")
	if code != 0 || !strings.Contains(out, "already connected") {
		t.Fatalf("code %d out %q", code, out)
	}
	if as, _ := store.Load(); len(as) != 1 {
		t.Fatalf("want 1 association, got %d", len(as))
	}
}

func TestDBListAndRemove(t *testing.T) {
	store := config.MemStore()
	d := testDeps(t, kpxctest.New(t, nil), store)
	if _, out, _ := run(d, "db", "list"); !strings.Contains(out, "no connections") {
		t.Fatalf("out %q", out)
	}
	run(d, "db", "add")
	_, out, _ := run(d, "db", "list")
	if !strings.HasPrefix(out, "akpxc-test-1\t"+kpxctest.DBHash[:12]+"\t") {
		t.Fatalf("list %q", out)
	}
	if code, _, _ := run(d, "db", "remove", "nope"); code != 2 {
		t.Fatalf("unknown remove code %d", code)
	}
	code, out, _ := run(d, "db", "remove", "akpxc-test-1")
	if code != 0 || !strings.Contains(out, `Database → Database Settings → Browser Integration`) {
		t.Fatalf("code %d out %q", code, out)
	}
	if as, _ := store.Load(); len(as) != 0 {
		t.Fatalf("still %d associations", len(as))
	}
}

func TestCheckEntriesDisabledHint(t *testing.T) {
	store := config.MemStore()
	srv := kpxctest.New(t, nil)
	d := testDeps(t, srv, store)
	run(d, "db", "add")
	srv.EntriesDisabled = true
	code, out, _ := run(d, "check")
	want := `enable "Allow limited access to all entries in connected databases" in KeePassXC → Settings → Browser Integration → Advanced`
	if code != 1 || !strings.Contains(out, want) || !strings.Contains(out, "Always allow access") {
		t.Fatalf("code %d out %q", code, out)
	}
}

func TestCheckNoConnection(t *testing.T) {
	d := testDeps(t, kpxctest.New(t, nil), config.MemStore())
	code, out, _ := run(d, "check")
	if code != 1 || !strings.Contains(out, "akpxc setup db add") {
		t.Fatalf("code %d out %q", code, out)
	}
}

func TestSandbox(t *testing.T) {
	d := testDeps(t, kpxctest.New(t, nil), config.MemStore())
	_, out, _ := run(d, "sandbox")
	if !strings.Contains(out, "daemon socket: "+sock) || !strings.Contains(out, `"allowUnixSockets": ["`+sock+`"]`) {
		t.Fatalf("out %q", out)
	}
	if _, out, _ = run(d, "sandbox", "codex"); !strings.Contains(out, "Codex:") {
		t.Fatalf("out %q", out)
	}
	if code, _, _ := run(d, "sandbox", "vim"); code != 2 {
		t.Fatalf("code %d", code)
	}
}

func TestUnknownSubcommand(t *testing.T) {
	d := testDeps(t, kpxctest.New(t, nil), config.MemStore())
	if code, _, e := run(d, "bogus"); code != 2 || !strings.Contains(e, "usage") {
		t.Fatalf("code %d err %q", code, e)
	}
}

func TestVersionAtLeast(t *testing.T) {
	for v, ok := range map[string]bool{"2.8.0": true, "2.10.1": true, "3.0": true, "2.7.9": false, "": false, "x": false} {
		if versionOK(v) != ok {
			t.Errorf("versionOK(%q) != %v", v, ok)
		}
	}
}
