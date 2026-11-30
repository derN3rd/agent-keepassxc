package approve

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const origin = "Claude Code in T3 Code · ~/git/shop"

var github = Item{
	Label: `"GitHub" (https://github.com)`,
	Fields: []FieldBinding{
		{Field: "username", Name: "GH_USER"},
		{Field: "password", Name: "GH_PASS"},
	},
}

func TestMessageSearch(t *testing.T) {
	for _, tc := range []struct {
		ttl  time.Duration
		want string
	}{
		{5 * time.Minute, "allow " + origin + " to search entry titles and URLs in KeePassXC for 5 minutes."},
		{time.Minute, "allow " + origin + " to search entry titles and URLs in KeePassXC for 1 minute."},
		{90 * time.Second, "allow " + origin + " to search entry titles and URLs in KeePassXC for 1m30s."},
	} {
		got := Message(Request{Kind: KindSearch, Origin: origin, TTL: tc.ttl})
		if got != tc.want {
			t.Errorf("ttl %v:\n got %q\nwant %q", tc.ttl, got, tc.want)
		}
	}
}

func TestMessageRead(t *testing.T) {
	head := "allow " + origin + " to read from KeePassXC:\n" +
		`  "GitHub" (https://github.com) → username → GH_USER, password → GH_PASS` + "\n"
	for _, tc := range []struct {
		name string
		r    Request
		want string
	}{
		{
			name: "design example",
			r:    Request{Kind: KindRead, Origin: origin, Items: []Item{github}, TTL: 5 * time.Minute, Reason: "push release tag"},
			want: head + "Valid for 5 minutes.\n" + `Agent's stated reason (unverified): "push release tag"`,
		},
		{
			name: "no reason",
			r:    Request{Kind: KindRead, Origin: origin, Items: []Item{github}, TTL: 5 * time.Minute},
			want: head + "Valid for 5 minutes.",
		},
		{
			name: "totp and odd ttl",
			r: Request{Kind: KindRead, Origin: origin, TTL: 90 * time.Second, TOTP: true, Reason: "log in",
				Items: []Item{github, {Label: "/Work/AWS", Fields: []FieldBinding{{Field: "totp", Name: "AWS_OTP"}, {Field: "Recovery Code", Name: "AWS_RC"}}}}},
			want: head + "  /Work/AWS → totp → AWS_OTP, Recovery Code → AWS_RC\n" +
				"Valid for 1m30s.\n" +
				"TOTP codes expire after about 30 seconds.\n" +
				`Agent's stated reason (unverified): "log in"`,
		},
		{
			name: "one minute",
			r:    Request{Kind: KindRead, Origin: origin, Items: []Item{github}, TTL: time.Minute},
			want: head + "Valid for 1 minute.",
		},
		{
			name: "newlines and control chars become spaces",
			r:    Request{Kind: KindRead, Origin: origin, Items: []Item{github}, TTL: 5 * time.Minute, Reason: "a\nb\r\nc\td\u2028e\u202ef"},
			want: head + "Valid for 5 minutes.\n" + `Agent's stated reason (unverified): "a b  c d e f"`,
		},
	} {
		if got := Message(tc.r); got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

func TestMessageReasonTruncated(t *testing.T) {
	for _, ch := range []string{"a", "ä", "🔑"} {
		r := Request{Kind: KindRead, Origin: origin, Items: []Item{github}, TTL: 5 * time.Minute, Reason: strings.Repeat(ch, 150)}
		want := `Agent's stated reason (unverified): "` + strings.Repeat(ch, 100) + `…"`
		if got := Message(r); !strings.HasSuffix(got, "\n"+want) {
			t.Errorf("%q: got %q", ch, got)
		}
		r.Reason = strings.Repeat(ch, 100)
		want = `Agent's stated reason (unverified): "` + strings.Repeat(ch, 100) + `"`
		if got := Message(r); !strings.HasSuffix(got, "\n"+want) {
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
	want := "allow " + strings.Repeat("o", 100) + "… to read from KeePassXC:\n  " +
		strings.Repeat("l", 60) + "… → " + strings.Repeat("f", 40) + "… → " + strings.Repeat("N", 64) + "…\n" +
		"Valid for 1 minute."
	if got := Message(r); got != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

func TestValidate(t *testing.T) {
	example := Request{Kind: KindRead, Origin: origin, Items: []Item{github}, TTL: 5 * time.Minute, Reason: "push release tag"}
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
			Label:  `"Entry ` + strings.Repeat("x", i+20) + `" (https://example.com/login)`,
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
		Items:  []Item{{Label: "\"X\"\n  \"Y\"", Fields: []FieldBinding{{Field: "a\nb", Name: "A"}}}},
		TTL:    5 * time.Minute,
		Reason: " \n ",
	}
	want := "allow evil agent  to read from KeePassXC:\n" +
		`  "X"   "Y" → a b → A` + "\n" +
		"Valid for 5 minutes."
	if got := Message(r); got != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
	if got := Message(Request{Kind: KindRead, Origin: "o", TTL: time.Minute, Reason: "\xff"}); got != "" {
		t.Errorf("read without items: got %q, want empty", got)
	}
}

func TestMessageUnknownKind(t *testing.T) {
	if got := Message(Request{Origin: origin, Items: []Item{github}, TTL: time.Minute}); got != "" {
		t.Errorf("zero Kind: got %q, want empty", got)
	}
}
