package approve

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

const origin = "Claude Code (T3 Code, ~/git/shop)"

var (
	github = Item{
		Label: "GitHub — github.com",
		Fields: []FieldBinding{
			{Field: "username", Name: "GH_USER"},
			{Field: "password", Name: "GH_PASS"},
		},
	}
	aws = Item{
		Label:  "AWS prod — console.aws.amazon.com",
		Fields: []FieldBinding{{Field: "Recovery Code", Name: "AWS_RC"}},
	}
)

func TestMessageSearch(t *testing.T) {
	for _, tc := range []struct {
		ttl  time.Duration
		want string
	}{
		{5 * time.Minute, "allow " + origin + " to search entry titles and URLs in KeePassXC for 5 minutes"},
		{time.Minute, "allow " + origin + " to search entry titles and URLs in KeePassXC for 1 minute"},
		{90 * time.Second, "allow " + origin + " to search entry titles and URLs in KeePassXC for 1m30s"},
	} {
		got := Message(Request{Kind: KindSearch, Origin: origin, TTL: tc.ttl})
		if got != tc.want {
			t.Errorf("ttl %v:\n got %q\nwant %q", tc.ttl, got, tc.want)
		}
	}
}

func TestMessageRead(t *testing.T) {
	items := "GitHub — github.com\n" +
		"   username as GH_USER\n" +
		"   password as GH_PASS\n" +
		"AWS prod — console.aws.amazon.com\n" +
		"   Recovery Code as AWS_RC"
	for _, tc := range []struct {
		name string
		r    Request
		want string
	}{
		{
			name: "design example",
			r:    Request{Kind: KindRead, Origin: origin, Items: []Item{github, aws}, TTL: 5 * time.Minute, TOTP: true, Reason: "push release tag"},
			want: "allow " + origin + " to read these KeePassXC fields for 5 minutes:\n\n" + items + "\n" +
				"TOTP codes expire after about 30 seconds\n\n" +
				"Reason given by the agent (unverified): push release tag",
		},
		{
			// macOS appends the final period itself.
			name: "totp line last",
			r:    Request{Kind: KindRead, Origin: origin, Items: []Item{aws}, TTL: 5 * time.Minute, TOTP: true},
			want: "allow " + origin + " to read these KeePassXC fields for 5 minutes:\n\n" +
				"AWS prod — console.aws.amazon.com\n   Recovery Code as AWS_RC\n" +
				"TOTP codes expire after about 30 seconds",
		},
		{
			name: "no reason, no totp, one minute",
			r:    Request{Kind: KindRead, Origin: origin, Items: []Item{github, aws}, TTL: time.Minute},
			want: "allow " + origin + " to read these KeePassXC fields for 1 minute:\n\n" + items,
		},
		{
			name: "odd ttl, one trailing period stripped",
			r:    Request{Kind: KindRead, Origin: origin, Items: []Item{github, aws}, TTL: 90 * time.Second, Reason: "log in.."},
			want: "allow " + origin + " to read these KeePassXC fields for 1m30s:\n\n" + items + "\n\n" +
				"Reason given by the agent (unverified): log in.",
		},
		{
			name: "newlines and control chars become spaces",
			r:    Request{Kind: KindRead, Origin: origin, Items: []Item{aws}, TTL: 5 * time.Minute, Reason: "a\nb\r\nc\td\u2028e\u202ef"},
			want: "allow " + origin + " to read these KeePassXC fields for 5 minutes:\n\n" +
				"AWS prod — console.aws.amazon.com\n   Recovery Code as AWS_RC\n\n" +
				"Reason given by the agent (unverified): a b  c d e f",
		},
		{
			name: "reason of only a period is omitted",
			r:    Request{Kind: KindRead, Origin: origin, Items: []Item{aws}, TTL: 5 * time.Minute, Reason: " . "},
			want: "allow " + origin + " to read these KeePassXC fields for 5 minutes:\n\n" +
				"AWS prod — console.aws.amazon.com\n   Recovery Code as AWS_RC",
		},
	} {
		if got := Message(tc.r); got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

func TestMessageReasonTruncated(t *testing.T) {
	const prefix = "\n\nReason given by the agent (unverified): "
	for _, ch := range []string{"a", "ä", "🔑"} {
		r := Request{Kind: KindRead, Origin: origin, Items: []Item{github}, TTL: 5 * time.Minute, Reason: strings.Repeat(ch, 150)}
		if got, want := Message(r), prefix+strings.Repeat(ch, 100)+"…"; !strings.HasSuffix(got, want) {
			t.Errorf("%q: got %q", ch, got)
		}
		r.Reason = strings.Repeat(ch, 100)
		if got, want := Message(r), prefix+strings.Repeat(ch, 100); !strings.HasSuffix(got, want) {
			t.Errorf("%q exact 100: got %q", ch, got)
		}
	}
}

func TestMessagePartCaps(t *testing.T) {
	r := Request{
		Kind:   KindRead,
		Origin: strings.Repeat("o", 101),
		Items:  []Item{{Label: strings.Repeat("l", 61), Fields: []FieldBinding{{Field: strings.Repeat("f", 41), Name: strings.Repeat("N", 65)}}}},
		TTL:    time.Minute,
	}
	want := "allow " + strings.Repeat("o", 100) + "… to read these KeePassXC fields for 1 minute:\n\n" +
		strings.Repeat("l", 60) + "…\n   " + strings.Repeat("f", 40) + "… as " + strings.Repeat("N", 64) + "…"
	if got := Message(r); got != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

func TestValidate(t *testing.T) {
	example := Request{Kind: KindRead, Origin: origin, Items: []Item{github, aws}, TTL: 5 * time.Minute, TOTP: true, Reason: "push release tag"}
	if err := Validate(example); err != nil {
		t.Fatalf("design example: %v", err)
	}
	if err := Validate(Request{Kind: KindSearch, Origin: origin, TTL: 5 * time.Minute}); err != nil {
		t.Fatalf("search: %v", err)
	}

	long := example
	long.Items = nil
	for i := range 5 {
		long.Items = append(long.Items, Item{
			Label:  "Entry " + strings.Repeat("x", i+20) + " — example.com",
			Fields: []FieldBinding{{Field: "username", Name: "USER_" + strings.Repeat("A", i)}, {Field: "password", Name: "PASS_" + strings.Repeat("A", i)}},
		})
	}
	if err := Validate(long); !errors.Is(err, ErrTooLong) {
		t.Errorf("5 entries: %v, want ErrTooLong", err)
	}
	if got := Message(long); got != "" {
		t.Errorf("5 entries: Message = %q, want empty", got)
	}

	for name, r := range map[string]Request{
		"unknown kind":   {Origin: origin, Items: []Item{github}, TTL: time.Minute},
		"read no items":  {Kind: KindRead, Origin: origin, TTL: time.Minute},
		"item no fields": {Kind: KindRead, Origin: origin, Items: []Item{github, {Label: "/X"}}, TTL: time.Minute},
		"empty origin":   {Kind: KindSearch, Origin: " \n", TTL: time.Minute},
		"zero ttl":       {Kind: KindSearch, Origin: origin},
		"negative ttl":   {Kind: KindRead, Origin: origin, Items: []Item{github}, TTL: -time.Minute},
	} {
		err := Validate(r)
		if err == nil || errors.Is(err, ErrTooLong) {
			t.Errorf("%s: Validate = %v, want malformed error", name, err)
		}
		if got := Message(r); got != "" {
			t.Errorf("%s: Message = %q, want empty", name, got)
		}
	}
}

func TestMessageSanitizesAgentText(t *testing.T) {
	r := Request{
		Kind:   KindRead,
		Origin: "evil\nagent\x00",
		Items:  []Item{{Label: "X\n   y as Y", Fields: []FieldBinding{{Field: "a\nb", Name: "A"}}}},
		TTL:    5 * time.Minute,
		Reason: " \n ",
	}
	want := "allow evil agent  to read these KeePassXC fields for 5 minutes:\n\n" +
		"X    y as Y\n   a b as A"
	if got := Message(r); got != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

func TestEntryLabel(t *testing.T) {
	for _, tc := range []struct{ title, url, want string }{
		{"GitHub", "https://github.com/login?next=/", "GitHub — github.com"},
		{"Router", "http://user:pw@192.168.1.1:8443/admin", "Router"},
		{"Bank", "bank.example", "Bank — bank.example"},
		{"SSH", "ssh:host-without-slashes", "SSH"},
		// Any "@" or non-host URL: title only.
		{"Old", "user:pw@legacy.example", "Old"},
		{"Mail", "mailto:me:pw@mail.example?subject=x#y", "Mail"},
		{"Opaque", "x-app:thing?token=abc#frag", "Opaque"},
		// Go's parser ends the authority at the first / ? #, which would
		// leave password fragments in the host.
		// An ambiguous authority shows no host.
		{"Router", "http://admin:1234#5@router", "Router"},
		{"Host", "http://user:12/34@host.example", "Host"},
		{"Medium", "https://medium.com/@me", "Medium"},
		{"Note", "", "Note"},
		{"Note", "  ", "Note"},
	} {
		if got := EntryLabel(tc.title, tc.url); got != tc.want {
			t.Errorf("EntryLabel(%q, %q) = %q, want %q", tc.title, tc.url, got, tc.want)
		}
	}
}

func TestSafeURL(t *testing.T) {
	for _, tc := range []struct{ url, want string }{
		{"https://github.com", "github.com"},
		{"https://github.com:8443/x", "github.com:8443"},
		{"github.com", "github.com"},
		{"github.com/login", "github.com"},
		{"", ""},
		{"https://medium.com/@me", ""},
		{"mailto:a@b.c", ""},
		{"http://admin:1234#5@router", ""},
		{"http://user:12/34@host.example", ""},
		{"user:pw@legacy.example/login?next=https://x", ""},
		{"mailto:me:pw@mail.example?u=http://x", ""},
		{"ssh:admin:hunter2@box/x://y", ""},
		{"ftp://u:p@h/x", ""},
		{"bank.example/login?token=SECRET", "bank.example"},
		{"opaque:stuff", ""},
	} {
		got := SafeURL(tc.url)
		if got != tc.want {
			t.Errorf("SafeURL(%q) = %q, want %q", tc.url, got, tc.want)
		}
		for _, s := range []string{"admin", "1234", "pw", "hunter2", "SECRET", "user"} {
			if strings.Contains(got, s) {
				t.Errorf("SafeURL(%q) = %q, contains %q", tc.url, got, s)
			}
		}
	}
}

func TestValidateWrappedLines(t *testing.T) {
	j := Item{Label: "J"}
	for i := range 17 {
		j.Fields = append(j.Fields, FieldBinding{Field: "a", Name: "A" + strconv.Itoa(i)})
	}
	r := Request{
		Kind:   KindRead,
		Origin: "Codex (~/x)",
		Items:  []Item{j, {Label: "Bank — bank.example", Fields: []FieldBinding{{Field: "password", Name: "P"}}}},
		TTL:    5 * time.Minute,
		TOTP:   true,
		Reason: "deploy",
	}
	if n := utf8.RuneCountInString(render(r)); n > MaxMessageRunes {
		t.Fatalf("test request has %d runes; it must fit the rune cap to test lines", n)
	}
	if err := Validate(r); !errors.Is(err, ErrTooLong) {
		t.Errorf("17 short fields: %v, want ErrTooLong", err)
	}
	if got := Message(r); got != "" {
		t.Errorf("Message = %q, want empty", got)
	}
}

// Wide characters (CJK, fullwidth, emoji) take about two columns, so a cwd
// of them wraps to twice the lines of an ASCII one (I1).
func TestValidateWideRunes(t *testing.T) {
	bank := Item{Label: "Bank"}
	for i := range 4 {
		bank.Fields = append(bank.Fields, FieldBinding{Field: "password", Name: "P" + strconv.Itoa(i)})
	}
	req := func(cwd string) Request {
		return Request{Kind: KindRead, Origin: "Claude Code (" + cwd + ")", Items: []Item{github, aws, bank}, TTL: 5 * time.Minute}
	}
	if err := Validate(req(strings.Repeat("a", 90))); err != nil {
		t.Fatalf("90 ASCII runes: %v", err)
	}
	wide := req(strings.Repeat("ａ", 90)) // fullwidth "a"
	if n := utf8.RuneCountInString(render(wide)); n > MaxMessageRunes {
		t.Fatalf("test request has %d runes; it must fit the rune cap to test lines", n)
	}
	if err := Validate(wide); !errors.Is(err, ErrTooLong) {
		t.Errorf("90 fullwidth runes: %v, want ErrTooLong", err)
	}
}
