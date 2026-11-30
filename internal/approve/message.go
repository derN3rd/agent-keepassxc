package approve

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// MaxMessageRunes is the longest prompt text Validate accepts. macOS cuts
// the prompt after about 22 lines (~470 characters), hiding items, the TTL,
// and the reason (design §7.2).
const MaxMessageRunes = 400

// Per-part caps, applied before the length check. Longer text is cut with "…".
const (
	maxOrigin = 100
	maxLabel  = 60
	maxField  = 40
	maxName   = 64
	maxReason = 100
)

// ErrTooLong means the prompt text would exceed MaxMessageRunes. The caller
// should ask the agent to split the request or shorten its reason.
var ErrTooLong = errors.New("approve: prompt text too long")

// Validate reports whether r can be shown in full. It returns an error
// wrapping ErrTooLong if the prompt text exceeds MaxMessageRunes, and a
// plain error for a malformed request.
func Validate(r Request) error {
	switch {
	case r.Kind != KindSearch && r.Kind != KindRead:
		return fmt.Errorf("approve: unknown request kind %d", r.Kind)
	case strings.TrimSpace(clean(r.Origin)) == "":
		return errors.New("approve: empty origin")
	case r.TTL <= 0:
		return errors.New("approve: TTL must be positive")
	case r.Kind == KindRead && len(r.Items) == 0:
		return errors.New("approve: read request without entries")
	}
	for i, it := range r.Items {
		if r.Kind == KindRead && len(it.Fields) == 0 {
			return fmt.Errorf("approve: entry %d has no fields", i+1)
		}
	}
	if n := utf8.RuneCountInString(render(r)); n > MaxMessageRunes {
		return fmt.Errorf("%w: %d characters, limit %d", ErrTooLong, n, MaxMessageRunes)
	}
	return nil
}

// Message returns the prompt text for r, written to follow macOS's
// "akpxc is trying to " (design §6.3, §7.2). It returns "" when Validate
// fails; approvers deny those requests.
func Message(r Request) string {
	if Validate(r) != nil {
		return ""
	}
	return render(r)
}

func render(r Request) string {
	origin := capped(r.Origin, maxOrigin)
	if r.Kind == KindSearch {
		return "allow " + origin + " to search entry titles and URLs in KeePassXC for " + duration(r.TTL) + "."
	}

	var b strings.Builder
	b.WriteString("allow " + origin + " to read these KeePassXC fields for " + duration(r.TTL) + ":\n")
	for _, it := range r.Items {
		b.WriteString("\n" + capped(it.Label, maxLabel))
		for _, f := range it.Fields {
			b.WriteString("\n   " + capped(f.Field, maxField) + " as " + capped(f.Name, maxName))
		}
	}
	if r.TOTP {
		b.WriteString("\nTOTP codes expire after about 30 seconds.")
	}
	// macOS ends the prompt with a period; drop one to avoid "..".
	reason := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(clean(r.Reason)), "."))
	if reason = capped(reason, maxReason); reason != "" {
		b.WriteString("\n\nReason given by the agent (unverified): " + reason)
	}
	return b.String()
}

// EntryLabel builds Item.Label for an entry referenced by UUID:
// "{title} — {host}". It shows the URL's host only, the whole URL if it has
// no host, and just the title if there is no URL. Userinfo (which may hold a
// password) is never shown.
func EntryLabel(title, rawURL string) string {
	title, rawURL = strings.TrimSpace(title), strings.TrimSpace(rawURL)
	if rawURL == "" {
		return title
	}
	where := rawURL
	if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
		where = u.Host
	} else if i := strings.LastIndex(where, "@"); i >= 0 {
		where = where[i+1:]
	}
	if title == "" {
		return where
	}
	return title + " — " + where
}

// duration renders whole minutes as "N minutes" and anything else as a Go
// duration string.
func duration(d time.Duration) string {
	if d <= 0 || d%time.Minute != 0 {
		return d.String()
	}
	if d == time.Minute {
		return "1 minute"
	}
	return strconv.FormatInt(int64(d/time.Minute), 10) + " minutes"
}

// capped cleans s and cuts it to n runes, marking the cut with "…".
func capped(s string, n int) string {
	s = clean(s)
	if rs := []rune(s); len(rs) > n {
		return string(rs[:n]) + "…"
	}
	return s
}

// clean makes agent- or database-supplied text safe to embed in the prompt:
// invalid UTF-8 is dropped, and control, format (e.g. bidi overrides), and
// line/paragraph separator characters become spaces, so the text cannot add
// lines or reorder what the user reads.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
}
