package approve

import (
	"errors"
	"fmt"
	"net/url"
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

	colsPerLine = 26 // conservative; measured ~28–30 (English)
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
	if n := wrappedLines(sentence(textsFor(r.Lang), text)); n > MaxPromptLines {
		return fmt.Errorf("%w: about %d lines, limit %d", ErrTooLong, n, MaxPromptLines)
	}
	return nil
}

// wrappedLines estimates how many lines macOS needs to show text.
func wrappedLines(text string) int {
	n := 0
	for _, line := range strings.Split(text, "\n") {
		cols := 0
		for _, r := range line {
			cols += width(r)
		}
		n += max(1, (cols+colsPerLine-1)/colsPerLine)
	}
	return n
}

// width estimates a rune's columns. Latin, Cyrillic, Greek, and Devanagari
// letters take about one; everything else (CJK, Hangul, fullwidth forms,
// emoji, symbols) counts as two, because undercounting would let macOS cut
// the TTL and reason off the prompt, while overcounting only rejects early.
func width(r rune) int {
	switch {
	case r < utf8.RuneSelf:
		return 1
	case r >= 0xFF00 && r <= 0xFFEF: // fullwidth Latin is in unicode.Latin
		return 2
	case unicode.In(r, unicode.Latin, unicode.Cyrillic, unicode.Greek, unicode.Devanagari):
		return 1
	}
	return 2
}

// Message returns the prompt text for r in r.Lang, written to continue
// macOS's own sentence ("akpxc is trying to …", design §6.3, §7.2). It
// returns "" when Validate fails; approvers deny those requests.
func Message(r Request) string {
	if Validate(r) != nil {
		return ""
	}
	return render(r)
}

// render builds the prompt text. Agent- and database-supplied text goes in
// only as arguments, never as a format string.
func render(r Request) string {
	t := textsFor(r.Lang)
	origin, ttl := capped(r.Origin, maxOrigin), duration(t, r.TTL)
	if r.Kind == KindSearch {
		return fmt.Sprintf(t.Search, origin, ttl)
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf(t.Read, origin, ttl) + "\n")
	for _, it := range r.Items {
		b.WriteString("\n" + capped(it.Label, MaxLabel))
		for _, f := range it.Fields {
			b.WriteString("\n   " + fmt.Sprintf(t.Field, capped(f.Field, maxField), capped(f.Name, maxName)))
		}
	}
	if r.TOTP {
		b.WriteString("\n" + t.TOTP) // macOS adds a period when it is last
	}
	// macOS ends the prompt with a period; drop ours to avoid "..".
	reason := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(clean(r.Reason)), "."))
	if reason = capped(reason, maxReason); reason != "" {
		b.WriteString("\n\n" + fmt.Sprintf(t.Reason, reason))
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

// duration renders whole minutes in t's words ("5 minutes") and anything
// else as a Go duration string ("1m30s").
func duration(t texts, d time.Duration) string {
	if d <= 0 || d%time.Minute != 0 {
		return d.String()
	}
	if d == time.Minute {
		return t.Minute
	}
	return fmt.Sprintf(t.Minutes, int64(d/time.Minute))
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
