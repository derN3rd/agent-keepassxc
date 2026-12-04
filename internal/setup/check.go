package setup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/kpxc"
)

// versionOK reports whether v is at least 2.8.0.
func versionOK(v string) bool {
	v, _, _ = strings.Cut(v, "-")
	v, _, _ = strings.Cut(v, "+")
	var n [3]int
	for i, p := range strings.SplitN(v, ".", 3) {
		x, err := strconv.Atoi(p)
		if err != nil {
			return false
		}
		n[i] = x
	}
	for i, min := range [3]int{2, 8, 0} {
		if n[i] != min {
			return n[i] > min
		}
	}
	return true
}

// checkItem is one line of "akpxc setup check"; next is the fix if !ok.
type checkItem struct {
	ok        bool
	msg, next string
}

// check prints one line per item and changes nothing.
func check(stdout io.Writer, d Deps) int {
	bad := 0
	line := func(ok bool, msg, next string) {
		if ok {
			fmt.Fprintf(stdout, "✓ %s\n", msg)
			return
		}
		bad++
		fmt.Fprintf(stdout, "✗ %s — %s\n", msg, next)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	assocs, err := d.Store.Load()
	loadErr := err
	if err != nil {
		line(false, "stored connections unreadable", "check that your keychain or keyring is unlocked: "+err.Error())
	} else {
		line(len(assocs) > 0, fmt.Sprintf("%d stored connection(s)", len(assocs)), "run 'akpxc setup db add'")
	}
	c, err := connect(ctx, d)
	if err != nil {
		line(false, "KeePassXC not reachable", "start KeePassXC and enable Settings → Browser Integration → Enable browser integration")
	} else {
		defer c.Close()
		line(true, "KeePassXC reachable", "")
		line(versionOK(c.Version()), "KeePassXC version "+c.Version(), "update KeePassXC to 2.8.0 or newer")
		a, err := active(ctx, c, assocs)
		switch {
		case err == nil:
			line(true, fmt.Sprintf("active database connected as %q", a.Name), "")
			_, err = c.DatabaseEntries(ctx, assocs)
			switch {
			case err == nil:
				line(true, "entry listing enabled (entry titles and URLs are listable by connected clients)", "")
			case errors.Is(err, kpxc.ErrEntriesDisabled):
				// Needed by env too: akpxc checks entries for a URL first (D39).
				line(false, "entry listing off (akpxc needs it to search and to read entries)",
					`enable "Allow limited access to all entries in connected databases" in KeePassXC → Settings → Browser Integration → Advanced`)
			default:
				line(false, "entry listing check failed: "+err.Error(), "run 'akpxc setup check' again")
			}
		case errors.Is(err, kpxc.ErrLocked):
			line(false, "database locked", "unlock KeePassXC")
		case loadErr != nil: // already reported
		case errors.Is(err, kpxc.ErrNotAssociated):
			line(false, "active database not connected", "run 'akpxc setup db add'")
		default:
			line(false, "connection test failed: "+err.Error(), "run 'akpxc setup db add'")
		}
	}
	if st, ok := serviceState(d); ok {
		line(strings.HasPrefix(st, "installed"), "service: "+st, "run 'akpxc setup service install'")
	}
	for _, c := range osChecks(d) {
		line(c.ok, c.msg, c.next)
	}
	_, warns := d.LoadAdmin()
	for _, w := range warns {
		fmt.Fprintf(stdout, "! %s\n", w)
	}
	fmt.Fprintln(stdout, `! keep "Always allow access to entries" off in KeePassXC → Settings → Browser Integration → Advanced (akpxc cannot check it)`)
	if bad > 0 {
		return 1
	}
	return 0
}
