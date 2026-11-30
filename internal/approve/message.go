package approve

import (
	"strconv"
	"strings"
	"time"
	"unicode"
)

const maxReasonRunes = 200

// Message returns the prompt text for r, written to follow macOS's
// "akpxc is trying to " (design §6.3, §7.2). It returns "" for a request
// that cannot be shown truthfully (unknown kind, read without items);
// approvers deny those.
func Message(r Request) string {
	origin := clean(r.Origin)
	switch r.Kind {
	case KindSearch:
		return "allow " + origin + " to search entry titles and URLs in KeePassXC for " + duration(r.TTL) + "."
	case KindRead:
		if len(r.Items) == 0 {
			return ""
		}
	default:
		return ""
	}

	var b strings.Builder
	b.WriteString("allow " + origin + " to read from KeePassXC:")
	for _, it := range r.Items {
		b.WriteString("\n  " + clean(it.Label) + " → ")
		for i, f := range it.Fields {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(clean(f.Field) + " → " + clean(f.Name))
		}
	}
	b.WriteString("\nValid for " + duration(r.TTL) + ".")
	if r.TOTP {
		b.WriteString("\nTOTP codes expire after about 30 seconds.")
	}
	if reason := strings.TrimSpace(clean(r.Reason)); reason != "" {
		if rs := []rune(reason); len(rs) > maxReasonRunes {
			reason = string(rs[:maxReasonRunes]) + "…"
		}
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
