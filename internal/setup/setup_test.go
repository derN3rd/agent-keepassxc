package setup

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/config"
	"github.com/derN3rd/agent-keepassxc/internal/kpxc"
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
		Systemctl:  func(args ...string) ([]byte, error) { return nil, os.ErrNotExist },
		Exe:        func() (string, error) { return "/opt/akpxc", nil },
		Home:       t.TempDir(),
		SocketPath: func() (string, error) { return sock, nil },
		LoadAdmin:  func() (config.Admin, []string) { return config.Defaults(), nil },
		Sleep:      func(time.Duration) {},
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
	_, out, _ := run(d, "check")
	want := `! search is off (optional): to use 'akpxc search', enable "Allow limited access to all entries in connected databases" in KeePassXC → Settings → Browser Integration → Advanced.`
	if !strings.Contains(out, want) || !strings.Contains(out, "Always allow access") || strings.Contains(out, "✗ search") {
		t.Fatalf("out %q", out)
	}
	d.Launchctl = func(args ...string) ([]byte, error) { return []byte("state = running\n\tpid = 7\n"), nil }
	d.Systemctl = func(args ...string) ([]byte, error) {
		return []byte("LoadState=loaded\nActiveState=active\nMainPID=7\n"), nil
	}
	if code, _, _ := run(d, "check"); code != 0 {
		t.Fatalf("search off must not fail check: code %d", code)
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
	for v, ok := range map[string]bool{"2.8.0": true, "2.10.1": true, "3.0": true, "2.8.0-snapshot": true, "2.9.0-beta1": true, "2.7.9": false, "": false, "x": false} {
		if versionOK(v) != ok {
			t.Errorf("versionOK(%q) != %v", v, ok)
		}
	}
}

func TestDBRemoveDuplicateNames(t *testing.T) {
	store := config.MemStore()
	store.Save([]kpxc.Association{
		{Name: "work", DBHash: "aaaa1111bbbb2222", Created: time.Now()},
		{Name: "work", DBHash: "cccc3333dddd4444", Created: time.Now()},
	})
	d := testDeps(t, kpxctest.New(t, nil), store)
	code, out, e := run(d, "db", "remove", "work")
	if code != 2 || !strings.Contains(out, "aaaa1111bbbb") || !strings.Contains(out, "cccc3333dddd") || !strings.Contains(e, "<hash-prefix>") {
		t.Fatalf("code %d out %q err %q", code, out, e)
	}
	if as, _ := store.Load(); len(as) != 2 {
		t.Fatalf("removed despite ambiguity: %d left", len(as))
	}
	if code, _, _ := run(d, "db", "remove", "work", "cc"); code != 2 {
		t.Fatalf("short prefix code %d", code)
	}
	if code, _, e := run(d, "db", "remove", "work", "cccc"); code != 0 {
		t.Fatalf("code %d err %q", code, e)
	}
	if as, _ := store.Load(); len(as) != 1 || as[0].DBHash != "aaaa1111bbbb2222" {
		t.Fatalf("wrong survivor: %+v", as)
	}
}

type failStore struct{ config.AssocStore }

func (failStore) Load() ([]kpxc.Association, error) { return nil, os.ErrPermission }

func TestCheckLoadFailureOneLine(t *testing.T) {
	d := testDeps(t, kpxctest.New(t, nil), failStore{})
	_, out, _ := run(d, "check")
	if !strings.Contains(out, "stored connections unreadable") || strings.Contains(out, "not connected") {
		t.Fatalf("out %q", out)
	}
}

func TestSandboxJSONEscapes(t *testing.T) {
	d := testDeps(t, kpxctest.New(t, nil), config.MemStore())
	d.SocketPath = func() (string, error) { return `/a"b/s`, nil }
	if _, out, _ := run(d, "sandbox"); !strings.Contains(out, `["/a\"b/s"]`) {
		t.Fatalf("out %q", out)
	}
}

func TestSetupAllHappyPath(t *testing.T) {
	store := config.MemStore()
	d := testDeps(t, kpxctest.New(t, nil), store)
	run(d, "db", "add")
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("no service on " + runtime.GOOS)
	}
	fakeService(t, &d, os.Getpid())
	code, out, e := run(d)
	if code != 0 || strings.Contains(out, "✗") || !strings.Contains(out, "already connected") || !strings.Contains(out, "service installed") || !strings.Contains(out, "daemon socket:") {
		t.Fatalf("code %d out %q err %q", code, out, e)
	}
}

// fakeService points d at a fresh daemon socket that answers from this
// process, and at a launchctl and a systemctl that report pid for the
// service once it is bootstrapped or enabled.
func fakeService(t *testing.T, d *Deps, pid int) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ak") // short: macOS limits socket paths to 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "daemon.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Like the real daemon, keep the connection open until the
			// client hangs up; closing at once races the client's
			// LOCAL_PEERPID lookup.
			go func() { io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	d.SocketPath = func() (string, error) { return sock, nil }
	loaded := false
	d.Launchctl = func(args ...string) ([]byte, error) {
		switch args[0] {
		case "bootstrap":
			loaded = true
		case "bootout":
			loaded = false
		case "print":
			if !loaded {
				return nil, os.ErrNotExist
			}
			return []byte("state = running\n\tpid = " + strconv.Itoa(pid) + "\n"), nil
		}
		return nil, nil
	}
	installed, active := false, false
	d.Systemctl = func(args ...string) ([]byte, error) {
		switch args[0] {
		case "enable":
			installed, active = true, true
		case "disable":
			installed, active = false, false
		case "stop":
			active = false
		case "show":
			switch {
			case !installed:
				return []byte("LoadState=not-found\nActiveState=inactive\nMainPID=0\n"), nil
			case !active:
				return []byte("LoadState=loaded\nActiveState=inactive\nMainPID=0\n"), nil
			}
			return []byte("LoadState=loaded\nActiveState=active\nMainPID=" + strconv.Itoa(pid) + "\n"), nil
		}
		return nil, nil
	}
}
