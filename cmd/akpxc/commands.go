package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/approve"
	"github.com/derN3rd/agent-keepassxc/internal/config"
	"github.com/derN3rd/agent-keepassxc/internal/daemon"
	"github.com/derN3rd/agent-keepassxc/internal/redact"
	runner "github.com/derN3rd/agent-keepassxc/internal/run"
)

// Hooks for tests.
var (
	call      = daemon.Call
	loadAdmin = func() (config.Admin, []string) { return config.LoadAdmin(config.AdminPath) }
)

func usage(stderr io.Writer, msg string) int {
	fmt.Fprintf(stderr, "akpxc: %s; run 'akpxc help'\n", msg)
	return 2
}

// request sends r to the daemon and returns its answer and the exit code:
// 0, the daemon's code, or 4 if the daemon cannot be reached. It prints the
// error itself.
func request(stderr io.Writer, r daemon.Req) (daemon.Resp, int) {
	r.Cwd, _ = os.Getwd()
	resp, err := call(context.Background(), r)
	if err != nil {
		// daemon.Call ends most errors with "; <next step>"; add one where it does not.
		if msg := err.Error(); strings.Contains(msg, "; ") {
			fmt.Fprintf(stderr, "akpxc: %s\n", msg)
		} else {
			fmt.Fprintf(stderr, "akpxc: cannot reach the akpxc daemon (%s); ask the user to run 'akpxc setup'\n", msg)
		}
		return daemon.Resp{}, 4
	}
	if resp.Exit != 0 {
		zero(resp.Secrets)
		fmt.Fprintf(stderr, "akpxc: %s\n", resp.Error)
		return daemon.Resp{}, resp.Exit
	}
	return resp, 0
}

func zero(secrets []redact.Secret) {
	for _, s := range secrets {
		clear(s.Value)
	}
}

func cmdSearch(args []string, stdout, stderr io.Writer) int {
	var words []string
	asJSON := false
	for _, a := range args {
		switch {
		case a == "--json":
			asJSON = true
		case strings.HasPrefix(a, "-"):
			return usage(stderr, "unknown flag "+a)
		default:
			words = append(words, a)
		}
	}
	if len(words) == 0 {
		return usage(stderr, "search needs a query")
	}
	resp, code := request(stderr, daemon.Req{Op: "search", Query: strings.Join(words, " ")})
	if code != 0 {
		return code
	}
	type entry struct {
		UUID  string `json:"uuid"`
		Title string `json:"title"`
		URL   string `json:"url"`
	}
	out := make([]entry, 0, len(resp.Entries))
	for _, e := range resp.Entries {
		// Only the host: a URL may carry a username or password.
		out = append(out, entry{e.UUID, e.Title, approve.SafeURL(e.URL)})
	}
	if asJSON {
		b, _ := json.Marshal(out)
		fmt.Fprintf(stdout, "%s\n", b)
		return 0
	}
	for _, e := range out {
		fmt.Fprintf(stdout, "%s\t%s\t%s\n", e.UUID, oneLine(e.Title), e.URL)
	}
	return 0
}

// oneLine replaces control characters, so a title cannot fake extra lines
// or columns.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func cmdEnv(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		resp, code := request(stderr, daemon.Req{Op: "list"})
		if code != 0 {
			return code
		}
		for _, a := range resp.Active {
			fmt.Fprintln(stdout, activeLine(a))
		}
		return 0
	}

	req := daemon.Req{Op: "env"}
	for i := 0; i < len(args); i++ {
		a := args[i]
		flag, val, hasVal := strings.Cut(a, "=")
		switch {
		case flag == "--ttl" || flag == "--reason":
			if !hasVal {
				if i+1 == len(args) {
					return usage(stderr, flag+" needs a value")
				}
				i++
				val = args[i]
			}
			if flag == "--ttl" {
				req.TTL = val
			} else {
				req.Reason = val
			}
		case strings.HasPrefix(a, "-"):
			return usage(stderr, "unknown flag "+a)
		default:
			b, err := runner.ParseBinding(a)
			if err != nil {
				return usage(stderr, err.Error())
			}
			req.Bindings = append(req.Bindings, b)
		}
	}
	if len(req.Bindings) == 0 {
		return usage(stderr, "env needs at least one NAME=REF:FIELD")
	}
	if req.TTL != "" {
		if d, err := time.ParseDuration(req.TTL); err != nil || d <= 0 {
			return usage(stderr, fmt.Sprintf("invalid --ttl %q; use a positive duration such as 10m", req.TTL))
		}
	}

	resp, code := request(stderr, req)
	if code != 0 {
		return code
	}
	// Print the TTL the daemon applied (it may cap it), taken from the
	// latest expiry of the requested names; TOTP counts only if alone.
	fields := map[string]string{}
	names := make([]string, len(req.Bindings))
	totp := ""
	for i, b := range req.Bindings {
		names[i], fields[b.Name] = b.Name, b.Field
		if b.Field == "totp" {
			totp = " (TOTP: about 30s)"
		}
	}
	var last, lastTOTP time.Time
	for _, a := range resp.Active {
		switch f, ok := fields[a.Name]; {
		case !ok:
		case f == "totp" && a.ExpiresAt.After(lastTOTP):
			lastTOTP = a.ExpiresAt
		case f != "totp" && a.ExpiresAt.After(last):
			last = a.ExpiresAt
		}
	}
	if last.IsZero() {
		last = lastTOTP
	}
	fmt.Fprintf(stdout, "%s set for %s (values hidden)%s\n", strings.Join(names, ", "), short(time.Until(last).Round(time.Second)), totp)
	return 0
}

func activeLine(a daemon.Active) string {
	return fmt.Sprintf("%s\t%s\texpires in %s", a.Name, a.Field, short(time.Until(a.ExpiresAt)))
}

// short formats d rounded down to seconds, without zero units: 5m, 1h, 1m30s.
func short(d time.Duration) string {
	s := max(d.Truncate(time.Second), 0).String() // e.g. 1h0m0s
	if strings.HasSuffix(s, "m0s") {
		s = s[:len(s)-2]
	}
	if strings.HasSuffix(s, "h0m") {
		s = s[:len(s)-2]
	}
	return s
}

func cmdUnenv(args []string, stdout, stderr io.Writer) int {
	var names []string
	all := false
	for _, a := range args {
		switch {
		case a == "--all":
			all = true
		case strings.HasPrefix(a, "-"):
			return usage(stderr, "unknown flag "+a)
		default:
			names = append(names, a)
		}
	}
	if all == (len(names) > 0) {
		return usage(stderr, "name the secrets to remove, or use --all")
	}
	if all {
		// ponytail: the daemon's unenv reports no names, so list first; a
		// secret set in between is removed but not printed.
		resp, code := request(stderr, daemon.Req{Op: "list"})
		if code != 0 {
			return code
		}
		for _, a := range resp.Active {
			names = append(names, a.Name)
		}
	}
	if _, code := request(stderr, daemon.Req{Op: "unenv", Names: names, All: all}); code != 0 {
		return code
	}
	for _, n := range names {
		fmt.Fprintln(stdout, "removed", n)
	}
	return 0
}

func cmdStatus(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		return usage(stderr, "status takes no arguments")
	}
	resp, code := request(stderr, daemon.Req{Op: "status"})
	if code != 0 {
		return code
	}
	s := resp.Status
	if s == nil {
		fmt.Fprintln(stderr, "akpxc: the akpxc daemon sent no status; make sure akpxc and its daemon are the same version (run 'akpxc setup')")
		return 1
	}
	fmt.Fprintln(stdout, "daemon: running")
	fmt.Fprintln(stdout, "session:", oneLine(s.Origin))
	if left := time.Until(s.SearchGrantExpires); left > 0 {
		fmt.Fprintf(stdout, "search grant: until %s (%s left)\n", s.SearchGrantExpires.Format("15:04:05"), short(left))
	} else {
		fmt.Fprintln(stdout, "search grant: none")
	}
	if len(s.Active) == 0 {
		fmt.Fprintln(stdout, "secrets: none")
	} else {
		fmt.Fprintln(stdout, "secrets:")
		for _, a := range s.Active {
			fmt.Fprintln(stdout, "  "+activeLine(a))
		}
	}
	fmt.Fprintln(stdout, "KeePassXC:", oneLine(s.KeePassXC))
	for _, w := range s.AdminWarnings {
		fmt.Fprintln(stdout, "admin config:", oneLine(w))
	}
	if s.SkipApproval {
		fmt.Fprintln(stdout, "WARNING: approvals are disabled by SUPER_DANGEROUS_SKIP_APPROVAL in /etc/agent-keepassxc/config.toml")
	}
	return 0
}

func cmdDaemon(args []string, stderr io.Writer) int {
	fallback := len(args) == 1 && args[0] == "--fallback"
	if len(args) > 0 && !fallback {
		return usage(stderr, "daemon takes only --fallback")
	}
	if err := daemon.RunDaemon(fallback); err != nil {
		fmt.Fprintf(stderr, "akpxc: %v\n", err)
		return 1
	}
	return 0
}

// runProgram runs argv with the session's secrets (design §6.4). Anything
// that fails before the program starts exits 125.
func runProgram(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		return usage(stderr, "-- needs a program to run")
	}
	runner.CloseInheritedFDs()
	resp, code := request(stderr, daemon.Req{Op: "secrets"})
	defer zero(resp.Secrets)
	if code != 0 {
		return 125
	}
	exit, err := runner.Run(context.Background(), argv, resp.Secrets, os.Stdin, stdout, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "akpxc: %v\n", err)
		return 125
	}
	return exit
}
