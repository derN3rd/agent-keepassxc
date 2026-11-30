package approve

import (
	"errors"
	"fmt"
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
	b.WriteString("allow " + origin + " to read from KeePassXC:")
	for _, it := range r.Items {
		b.WriteString("\n  " + capped(it.Label, maxLabel) + " → ")
		for i, f := range it.Fields {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(capped(f.Field, maxField) + " → " + capped(f.Name, maxName))
		}
	}
	b.WriteString("\nValid for " + duration(r.TTL) + ".")
	if r.TOTP {
		b.WriteString("\nTOTP codes expire after about 30 seconds.")
	}
	if reason := capped(strings.TrimSpace(clean(r.Reason)), maxReason); reason != "" {
		b.WriteString("\nAgent's stated reason (unverified): \"" + reason + "\"")
	}
	return b.String()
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
