// Package setup implements "akpxc setup": the daemon service, KeePassXC
// connections, diagnostics, and sandbox hints. The human user runs it, never
// the agent.
package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/config"
	"github.com/derN3rd/agent-keepassxc/internal/daemon"
	"github.com/derN3rd/agent-keepassxc/internal/kpxc"
	"github.com/derN3rd/agent-keepassxc/internal/transport"
	"github.com/zalando/go-keyring"
)

const (
	label     = daemon.ServiceLabel
	usageText = "usage: akpxc setup [check | service install|uninstall|status | db add|list|remove <name> | sandbox [claude|codex] | polkit]"
)

// Deps are the outside world; tests replace them.
type Deps struct {
	Dial       func(ctx context.Context) (net.Conn, error)
	Store      config.AssocStore
	Launchctl  func(args ...string) ([]byte, error) // macOS
	Systemctl  func(args ...string) ([]byte, error) // Linux, runs "systemctl --user"
	Exe        func() (string, error)
	Home       string
	SocketPath func() (string, error)
	LoadAdmin  func() (config.Admin, []string)
	Sleep      func(time.Duration) // nil means time.Sleep
}

// DefaultDeps wires the real system.
func DefaultDeps() Deps {
	home, _ := userHome() // an empty home makes service install fail with a clear error
	return Deps{
		Dial:  transport.DialKeePassXC,
		Store: config.KeyringStore(),
		Launchctl: func(args ...string) ([]byte, error) {
			return exec(append([]string{"/bin/launchctl"}, args...))
		},
		Systemctl: func(args ...string) ([]byte, error) {
			return exec(append([]string{"/usr/bin/systemctl", "--user"}, args...))
		},
		Exe: func() (string, error) {
			p, err := os.Executable()
			if err != nil {
				return "", err
			}
			real, err := filepath.EvalSymlinks(p)
			if err != nil {
				return "", err
			}
			return stableExe(real), nil
		},
		Home:       home,
		SocketPath: daemon.SocketPath,
		LoadAdmin:  func() (config.Admin, []string) { return config.LoadAdmin(config.AdminPath) },
	}
}

func fail(stderr io.Writer, code int, format string, a ...any) int {
	fmt.Fprintf(stderr, "akpxc: "+format+"\n", a...)
	return code
}

// Run executes "akpxc setup args..." and returns the exit code.
func Run(args []string, stdout, stderr io.Writer, d Deps) int {
	if len(args) == 0 {
		return runAll(stdout, stderr, d)
	}
	rest := args[1:]
	switch args[0] {
	case "check":
		if len(rest) == 0 {
			return check(stdout, d)
		}
	case "service":
		if len(rest) == 1 {
			return service(rest[0], stdout, stderr, d)
		}
	case "db":
		switch {
		case len(rest) == 1 && rest[0] == "add":
			return dbAdd(stdout, stderr, d)
		case len(rest) == 1 && rest[0] == "list":
			return dbList(stdout, stderr, d)
		case (len(rest) == 2 || len(rest) == 3) && rest[0] == "remove":
			return dbRemove(rest[1:], stdout, stderr, d)
		}
	case "sandbox":
		if len(rest) <= 1 {
			return sandbox(rest, stdout, stderr, d)
		}
	case "polkit":
		if len(rest) == 0 {
			return polkitCmd(stdout, stderr)
		}
	}
	return fail(stderr, 2, "%s", usageText)
}

// runAll is plain "akpxc setup". Every step is idempotent. db add runs before
// check so the final check reflects the new connection.
func runAll(stdout, stderr io.Writer, d Deps) int {
	code := 0
	for _, step := range []func() int{
		func() int { return service("install", stdout, stderr, d) },
		func() int { return dbAdd(stdout, stderr, d) },
		func() int { return check(stdout, d) },
		func() int { return sandbox(nil, stdout, stderr, d) },
	} {
		if c := step(); c != 0 {
			code = 1
		}
	}
	return code
}

func connect(ctx context.Context, d Deps) (*kpxc.Conn, error) {
	nc, err := d.Dial(ctx)
	if err != nil {
		return nil, err
	}
	c, err := kpxc.NewConn(nc)
	if err != nil {
		nc.Close()
		return nil, err
	}
	if err := c.ChangePublicKeys(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// active returns the stored association KeePassXC accepts for its active database.
func active(ctx context.Context, c *kpxc.Conn, assocs []kpxc.Association) (kpxc.Association, error) {
	err := kpxc.ErrNotAssociated
	for _, a := range assocs {
		if err = c.TestAssociate(ctx, a); err == nil {
			return a, nil
		}
		if !errors.Is(err, kpxc.ErrNotAssociated) {
			return kpxc.Association{}, err
		}
	}
	return kpxc.Association{}, err
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func reachErr(stderr io.Writer, err error) int {
	if errors.Is(err, kpxc.ErrNotRunning) {
		return fail(stderr, 4, "KeePassXC is not reachable; start KeePassXC and enable Settings → Browser Integration → Enable browser integration")
	}
	if errors.Is(err, kpxc.ErrLocked) {
		return fail(stderr, 4, "the KeePassXC database is locked; unlock KeePassXC and run 'akpxc setup db add' again")
	}
	return fail(stderr, 1, "%v; run 'akpxc setup db add' again", err)
}

func dbAdd(stdout, stderr io.Writer, d Deps) int {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	assocs, err := d.Store.Load()
	if err != nil {
		return fail(stderr, 1, "read stored connections: %v; check that your keychain or keyring is unlocked, then run this again", err)
	}
	c, err := connect(ctx, d)
	if err != nil {
		return reachErr(stderr, err)
	}
	defer c.Close()
	a, err := active(ctx, c, assocs)
	switch {
	case err == nil:
		fmt.Fprintf(stdout, "✓ this database is already connected as %q\n", a.Name)
		return 0
	case errors.Is(err, kpxc.ErrNotAssociated):
	default:
		return reachErr(stderr, err)
	}
	fmt.Fprintln(stdout, "KeePassXC will ask you to name this connection; confirm the dialog in KeePassXC.")
	na, err := c.Associate(ctx)
	if err != nil {
		return reachErr(stderr, err)
	}
	if err := d.Store.Save(append(assocs, na)); err != nil {
		if errors.Is(err, keyring.ErrSetDataTooBig) {
			return fail(stderr, 1, "too many connections for the keychain or keyring; remove one with 'akpxc setup db remove <name>' and run 'akpxc setup db add' again")
		}
		return fail(stderr, 1, "could not store the connection: %v; check that your keychain or keyring is unlocked, then run 'akpxc setup db add' again", err)
	}
	fmt.Fprintf(stdout, "✓ connected %q (database %s)\n", na.Name, short(na.DBHash))
	return 0
}

func dbList(stdout, stderr io.Writer, d Deps) int {
	assocs, err := d.Store.Load()
	if err != nil {
		return fail(stderr, 1, "read stored connections: %v; check that your keychain or keyring is unlocked, then run this again", err)
	}
	if len(assocs) == 0 {
		fmt.Fprintln(stdout, "no connections; run 'akpxc setup db add'")
		return 0
	}
	for _, a := range assocs {
		fmt.Fprintf(stdout, "%s\t%s\t%s\n", a.Name, short(a.DBHash), a.Created.Format("2006-01-02"))
	}
	return 0
}

func dbRemove(args []string, stdout, stderr io.Writer, d Deps) int {
	name, prefix := args[0], ""
	if len(args) == 2 {
		prefix = strings.ToLower(args[1])
		if len(prefix) < 4 {
			return fail(stderr, 2, "hash prefix %q is too short; use at least 4 characters from 'akpxc setup db list'", prefix)
		}
	}
	assocs, err := d.Store.Load()
	if err != nil {
		return fail(stderr, 1, "read stored connections: %v; check that your keychain or keyring is unlocked, then run this again", err)
	}
	var keep, match []kpxc.Association
	for _, a := range assocs {
		if a.Name == name && strings.HasPrefix(strings.ToLower(a.DBHash), prefix) {
			match = append(match, a)
		} else {
			keep = append(keep, a)
		}
	}
	switch {
	case len(match) == 0:
		return fail(stderr, 2, "no connection named %q matches; run 'akpxc setup db list'", name)
	case len(match) > 1:
		for _, a := range match {
			fmt.Fprintf(stdout, "%s\t%s\t%s\n", a.Name, short(a.DBHash), a.Created.Format("2006-01-02"))
		}
		return fail(stderr, 2, "%d connections are named %q; run 'akpxc setup db remove %s <hash-prefix>' with one of the hashes above", len(match), name, name)
	}
	if err := d.Store.Save(keep); err != nil {
		return fail(stderr, 1, "store connections: %v; check that your keychain or keyring is unlocked, then run this again", err)
	}
	fmt.Fprintf(stdout, "removed %q. Also remove it in KeePassXC: Database → Database Settings → Browser Integration → select %q → Remove.\n", name, name)
	return 0
}

func sandbox(args []string, stdout, stderr io.Writer, d Deps) int {
	agent := "claude"
	if len(args) == 1 {
		agent = strings.ToLower(args[0])
	}
	if agent != "claude" && agent != "codex" {
		return fail(stderr, 2, "unknown agent %q; supported: claude, codex", agent)
	}
	p, err := d.SocketPath()
	if err != nil {
		return fail(stderr, 1, "%v; run this command again from your own terminal", err)
	}
	fmt.Fprintf(stdout, "daemon socket: %s\n", p)
	if agent == "codex" {
		fmt.Fprintln(stdout, "Codex: the setting to allow a Unix socket is not confirmed yet; allow this path in your sandbox configuration if Codex blocks it.")
		return 0
	}
	jp, _ := json.Marshal(p)
	fmt.Fprintf(stdout, "Claude Code: add this to ~/.claude/settings.json\n{\"sandbox\": {\"network\": {\"allowUnixSockets\": [%s]}}}\n", jp)
	return 0
}
