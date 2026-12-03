package setup

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/derN3rd/agent-keepassxc/internal/daemon"
)

func unitPath(d Deps) string { return daemon.UnitPath(d.Home) }

// sdQuote quotes s as one word of a systemd command line.
func sdQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$").Replace(s) + `"`
}

var reLocale = regexp.MustCompile(`^[A-Za-z0-9_.@:-]{1,64}$`)

// localeEnv returns the installing user's locale variables, so the daemon
// writes the prompt in their language. Not a security setting (D33).
func localeEnv() []string {
	var env []string
	for _, k := range []string{"LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(k); reLocale.MatchString(v) {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// unit is the systemd user unit. Like the LaunchAgent, the daemon gets only
// HOME, a fixed PATH, and the locale: "env -i" drops the user manager's
// environment, which "systemctl --user set-environment" can change. Output
// goes nowhere, so nothing reaches the journal on disk.
func unit(exe, home string, locale []string) string {
	words := []string{"/usr/bin/env", "-i", sdQuote("HOME=" + home), sdQuote("PATH=/usr/bin:/bin:/usr/sbin:/sbin")}
	for _, kv := range locale {
		words = append(words, sdQuote(kv))
	}
	words = append(words, sdQuote(exe), "daemon")
	return `[Unit]
Description=akpxc daemon (agent-keepassxc)

[Service]
ExecStart=` + strings.Join(words, " ") + `
Restart=on-failure
RestartSec=1
StandardOutput=null
StandardError=null

[Install]
WantedBy=default.target
`
}

// show runs "systemctl --user show" for the unit and returns its properties.
func show(d Deps) (map[string]string, error) {
	out, err := d.Systemctl("show", "-p", "LoadState", "-p", "ActiveState", "-p", "MainPID", daemon.UnitName)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			m[k] = v
		}
	}
	return m, nil
}

// systemdPID returns the pid systemd reports for the running service, or "".
func systemdPID(d Deps) string {
	m, err := show(d)
	if err != nil || m["ActiveState"] != "active" || m["MainPID"] == "" || m["MainPID"] == "0" {
		return ""
	}
	return m["MainPID"]
}

// serviceState parses "systemctl --user show"; ok is always true on Linux.
func serviceState(d Deps) (string, bool) {
	m, err := show(d)
	switch {
	case err != nil:
		return "unknown (systemctl --user failed)", true
	case m["LoadState"] == "not-found" || m["LoadState"] == "":
		return "not installed", true
	case systemdPID(d) != "":
		return "installed, running (pid " + m["MainPID"] + ")", true
	}
	return "installed, not running", true
}

func service(sub string, stdout, stderr io.Writer, d Deps) int {
	const again = "run 'akpxc setup service install' again from a terminal in your graphical login session"
	switch sub {
	case "status":
		st, _ := serviceState(d)
		fmt.Fprintln(stdout, st)
		return 0
	case "install":
		if !filepath.IsAbs(d.Home) {
			return fail(stderr, 1, "no home directory for the current user; check your user account, then %s", again)
		}
		exe, err := d.Exe()
		if err == nil && !filepath.IsAbs(exe) {
			err = fmt.Errorf("%q is not an absolute path", exe)
		}
		if err != nil {
			return fail(stderr, 1, "cannot resolve the akpxc binary path: %v; run akpxc by its full path, then %s", err, again)
		}
		p := unitPath(d)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return fail(stderr, 1, "%v; fix the permissions of ~/.config/systemd/user, then %s", err, again)
		}
		if err := writeAtomic(p, unit(exe, d.Home, localeEnv())); err != nil {
			return fail(stderr, 1, "%v; fix the permissions of ~/.config/systemd/user, then %s", err, again)
		}
		if out, err := d.Systemctl("daemon-reload"); err != nil {
			return fail(stderr, 1, "systemctl --user daemon-reload failed: %s; %s", strings.TrimSpace(string(out)), again)
		}
		_, _ = d.Systemctl("stop", daemon.UnitName) // not running yet is fine
		if err := stopFallback(d); err != nil {
			return fail(stderr, 1, "%v; quit it, then %s", err, again)
		}
		if out, err := d.Systemctl("enable", "--now", daemon.UnitName); err != nil {
			return fail(stderr, 1, "systemctl --user enable failed: %s; %s", strings.TrimSpace(string(out)), again)
		}
		if !serviceAnswers(d, systemdPID) {
			fmt.Fprintf(stdout, "✗ service installed, but its daemon is not answering — check 'akpxc setup service status', then %s\n", again)
			return 1
		}
		fmt.Fprintf(stdout, "✓ service installed (%s)\n", exe)
		return 0
	case "uninstall":
		_, _ = d.Systemctl("disable", "--now", daemon.UnitName)
		if err := os.Remove(unitPath(d)); err != nil && !os.IsNotExist(err) {
			return fail(stderr, 1, "%v; remove %s by hand", err, unitPath(d))
		}
		_, _ = d.Systemctl("daemon-reload")
		fmt.Fprintln(stdout, "✓ service removed")
		return 0
	}
	return fail(stderr, 2, "%s", usageText)
}
