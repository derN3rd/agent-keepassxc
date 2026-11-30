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

// macOS cuts the prompt after about 22 wrapped lines (~470 characters),
// hiding items, the TTL, and the reason (design §7.2). Validate rejects text
// longer than MaxMessageRunes or estimated to wrap to more than
// MaxPromptLines lines.
const (
	MaxMessageRunes = 400
	MaxPromptLines  = 20

	macPrefix   = "akpxc is trying to " // macOS prepends this to the first line
	colsPerLine = 26                    // conservative; measured ~28–30
)

// Per-part caps, applied before the length check. Longer text is cut with "…".
// MaxLabel is exported so the daemon can reject entry paths that would be
// cut: a path label must show its end, the title.
const (
	maxOrigin = 100
	MaxLabel  = 60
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
	text := render(r)
	if n := utf8.RuneCountInString(text); n > MaxMessageRunes {
		return fmt.Errorf("%w: %d characters, limit %d", ErrTooLong, n, MaxMessageRunes)
	}
	if n := wrappedLines(macPrefix + text); n > MaxPromptLines {
		return fmt.Errorf("%w: about %d lines, limit %d", ErrTooLong, n, MaxPromptLines)
	}
	return nil
}

// wrappedLines estimates how many lines macOS needs to show text. Every
// non-ASCII rune counts as two columns: CJK, fullwidth and emoji take about
// two, and overcounting the rest only rejects early.
func wrappedLines(text string) int {
	n := 0
	for _, line := range strings.Split(text, "\n") {
		cols := 0
		for _, r := range line {
			cols++
			if r >= utf8.RuneSelf {
				cols++
			}
		}
		n += max(1, (cols+colsPerLine-1)/colsPerLine)
	}
	return n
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
		return "allow " + origin + " to search entry titles and URLs in KeePassXC for " + duration(r.TTL)
	}

	var b strings.Builder
	b.WriteString("allow " + origin + " to read these KeePassXC fields for " + duration(r.TTL) + ":\n")
	for _, it := range r.Items {
		b.WriteString("\n" + capped(it.Label, MaxLabel))
		for _, f := range it.Fields {
			b.WriteString("\n   " + capped(f.Field, maxField) + " as " + capped(f.Name, maxName))
		}
	}
	if r.TOTP {
		b.WriteString("\nTOTP codes expire after about 30 seconds") // macOS adds a period when it is last
	}
	// macOS ends the prompt with a period; drop ours to avoid "..".
	reason := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(clean(r.Reason)), "."))
	if reason = capped(reason, maxReason); reason != "" {
		b.WriteString("\n\nReason given by the agent (unverified): " + reason)
	}
	return b.String()
}

// EntryLabel builds Item.Label for an entry referenced by UUID:
// "{title} — {SafeURL(url)}", or just the title if there is no URL.
func EntryLabel(title, rawURL string) string {
	title, where := strings.TrimSpace(title), SafeURL(rawURL)
	switch {
	case where == "":
		return title
	case title == "":
		return where
	}
	return title + " — " + where
}

// SafeURL returns only a URL's host (with port), or "" if it has none or the
// URL contains "@". An "@" may be userinfo (a username or password), and Go's
// parser ends the authority at the first "/", "?" or "#", so we never guess:
// ponytail: URLs like https://medium.com/@me lose their host; accepted.
func SafeURL(rawURL string) string {
	s := strings.TrimSpace(rawURL)
	if strings.Contains(s, "@") {
		return ""
	}
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		return u.Host
	}
	if s != "" && !strings.Contains(s, "://") {
		if u, err := url.Parse("https://" + s); err == nil {
			return u.Host
		}
	}
	return ""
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
