package kpxc

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/derN3rd/agent-keepassxc/internal/kpxc/kpxctest"
)

const (
	githubUUID = "0123456789abcdef0123456789abcdef"
	noURLUUID  = "00000000000000000000000000000002"
)

var testEntries = []kpxctest.Entry{
	{UUID: githubUUID, Title: "GitHub", URL: "https://github.com", Group: "Internet",
		Username: "octo", Password: "pw-github-secret", TOTP: "123456",
		KPH: map[string]string{"Recovery Code": "rc-secret", "password": "shadow-secret"}},
	{UUID: "fedcba9876543210fedcba9876543210", Title: "Nested: Entry", URL: "https://nested.example",
		Group: "Internet/Sub Group", Username: "nest", Password: "pw-nested-secret"},
	{UUID: "00000000000000000000000000000001", Title: "Root Entry", URL: "https://root.example",
		Username: "root", Password: "pw-root-secret"},
	{UUID: noURLUUID, Title: "No URL", Group: "Internet", Username: "nourl", Password: "pw-nourl-secret"},
}

var ctx = context.Background()

// setup associates once on its own connection and returns the association.
func setup(t *testing.T, s *kpxctest.Server) Association {
	t.Helper()
	a, err := dial(t, s).Associate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func badAssoc() Association {
	k := make([]byte, 32)
	rand.Read(k)
	return Association{Name: "akpxc-test-99", ID: "akpxc-test-99", IDKey: k}
}

func TestAssociateAndTest(t *testing.T) {
	s := kpxctest.New(t, testEntries)
	a := setup(t, s)
	if a.ID == "" || a.Name != a.ID || len(a.IDKey) != 32 || a.DBHash != kpxctest.DBHash || a.Created.IsZero() {
		t.Fatalf("association = {Name:%q ID:%q len(IDKey):%d DBHash:%q Created:%v}", a.Name, a.ID, len(a.IDKey), a.DBHash, a.Created)
	}
	if err := dial(t, s).TestAssociate(ctx, a); err != nil {
		t.Fatalf("TestAssociate on a new connection: %v", err)
	}
	err := dial(t, s).TestAssociate(ctx, badAssoc())
	var pe *ProtocolError
	if !errors.Is(err, ErrNotAssociated) || !errors.As(err, &pe) || pe.Code != 8 {
		t.Fatalf("TestAssociate(wrong key) = %v, want ErrNotAssociated wrapping code 8", err)
	}
}

func TestDatabaseEntries(t *testing.T) {
	s := kpxctest.New(t, testEntries)
	a := setup(t, s)
	c := dial(t, s)
	before := len(s.Requests())
	metas, err := c.DatabaseEntries(ctx, []Association{badAssoc(), a})
	if err != nil {
		t.Fatal(err)
	}
	if len(metas) != len(testEntries) {
		t.Fatalf("got %d entries, want %d", len(metas), len(testEntries))
	}
	for i, e := range testEntries {
		if want := (EntryMeta{UUID: e.UUID, Title: e.Title, URL: e.URL}); metas[i] != want {
			t.Errorf("meta %d = %+v, want %+v", i, metas[i], want)
		}
	}
	dump := fmt.Sprintf("%#v", metas)
	for _, e := range testEntries {
		if strings.Contains(dump, e.Password) {
			t.Errorf("entry metadata of %q contains its password", e.Title)
		}
	}
	// Second call on the same Conn must not repeat test-associate.
	if _, err := c.DatabaseEntries(ctx, []Association{a}); err != nil {
		t.Fatal(err)
	}
	got := s.Requests()[before:]
	want := []string{"test-associate", "test-associate", "get-database-entries", "get-database-entries"}
	if !slices.Equal(got, want) {
		t.Fatalf("requests = %v, want %v", got, want)
	}
}

func TestNotAssociated(t *testing.T) {
	s := kpxctest.New(t, testEntries)
	setup(t, s)
	for _, assocs := range [][]Association{nil, {badAssoc()}} {
		if _, err := dial(t, s).DatabaseEntries(ctx, assocs); !errors.Is(err, ErrNotAssociated) {
			t.Errorf("DatabaseEntries(%d bad associations) = %v, want ErrNotAssociated", len(assocs), err)
		}
		if _, err := dial(t, s).Logins(ctx, githubUUID, assocs); !errors.Is(err, ErrNotAssociated) {
			t.Errorf("Logins(%d bad associations) = %v, want ErrNotAssociated", len(assocs), err)
		}
	}
}

func TestEntriesDisabled(t *testing.T) {
	s := kpxctest.New(t, testEntries)
	a := setup(t, s)
	s.EntriesDisabled = true
	if _, err := dial(t, s).DatabaseEntries(ctx, []Association{a}); !errors.Is(err, ErrEntriesDisabled) {
		t.Fatalf("err = %v, want ErrEntriesDisabled", err)
	}
}

// checkFields compares field names and values without printing values.
func checkFields(t *testing.T, got map[string][]byte, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("got %d fields %v, want %d", len(got), slices.Sorted(maps.Keys(got)), len(want))
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || !bytes.Equal(g, []byte(v)) {
			t.Errorf("field %q missing or wrong (len %d, want len %d)", k, len(g), len(v))
		}
	}
}

func TestLoginsByUUID(t *testing.T) {
	s := kpxctest.New(t, testEntries)
	a := setup(t, s)
	e, err := dial(t, s).Logins(ctx, strings.ToUpper(githubUUID), []Association{badAssoc(), a})
	if err != nil {
		t.Fatal(err)
	}
	if e.UUID != githubUUID || e.Title != "GitHub" || e.Group != "Internet" {
		t.Errorf("entry = {UUID:%q Title:%q Group:%q}", e.UUID, e.Title, e.Group)
	}
	// "KPH: password" must not shadow the real password.
	checkFields(t, e.Fields, map[string]string{"username": "octo", "password": "pw-github-secret",
		"totp": "123456", "Recovery Code": "rc-secret"})
}

func TestLoginsByPath(t *testing.T) {
	s := kpxctest.New(t, testEntries)
	a := setup(t, s)
	c := dial(t, s)
	for _, tc := range []struct {
		ref  string
		want kpxctest.Entry
	}{
		{"Internet/GitHub", testEntries[0]},
		{"/Internet/Sub Group/Nested: Entry", testEntries[1]},
		{"Root Entry", testEntries[2]},
	} {
		e, err := c.Logins(ctx, tc.ref, []Association{a})
		if err != nil {
			t.Fatalf("Logins(%q): %v", tc.ref, err)
		}
		if e.UUID != tc.want.UUID || e.Title != tc.want.Title {
			t.Errorf("Logins(%q) = {UUID:%q Title:%q}", tc.ref, e.UUID, e.Title)
		}
		if tc.want.TOTP == "" {
			checkFields(t, e.Fields, map[string]string{"username": tc.want.Username, "password": tc.want.Password})
		}
	}
}

// The fake matches like KeePassXC 2.8 (url.endsWith("by-path/" + path)), so
// a padded path fetches another entry than it names. The daemon rejects such
// refs and checks the reply (D28); this test pins the fake's behaviour.
func TestLoginsPathSuffixMatch(t *testing.T) {
	s := kpxctest.New(t, testEntries)
	a := setup(t, s)
	e, err := dial(t, s).Logins(ctx, "Harmless/pad/by-path/Internet/GitHub", []Association{a})
	if err != nil {
		t.Fatal(err)
	}
	if e.Title != "GitHub" || e.Group != "Internet" {
		t.Fatalf("entry = {Title:%q Group:%q}, want the GitHub entry", e.Title, e.Group)
	}
}

func TestLoginsLocked(t *testing.T) {
	s := kpxctest.New(t, testEntries)
	a := setup(t, s)
	s.Locked = true
	c := dial(t, s)
	before := len(s.Requests())
	if _, err := c.Logins(ctx, githubUUID, []Association{a}); !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v, want ErrLocked", err)
	}
	if got := s.Requests()[before:]; !slices.Equal(got, []string{"test-associate", "test-associate"}) {
		t.Errorf("requests = %v, want two test-associate", got)
	}
	if n := s.UnlockTriggers(); n != 1 {
		t.Errorf("unlock triggers = %d, want 1", n)
	}
	// At most one unlock window per 10 seconds per connection.
	if _, err := c.DatabaseEntries(ctx, []Association{a}); !errors.Is(err, ErrLocked) {
		t.Fatalf("DatabaseEntries err = %v, want ErrLocked", err)
	}
	if n := s.UnlockTriggers(); n != 1 {
		t.Errorf("unlock triggers = %d, want 1 (rate-limited)", n)
	}
	if _, err := dial(t, s).DatabaseEntries(ctx, []Association{a}); !errors.Is(err, ErrLocked) {
		t.Fatalf("DatabaseEntries err = %v, want ErrLocked", err)
	}
	if n := s.UnlockTriggers(); n != 2 {
		t.Errorf("unlock triggers = %d, want 2 (new connection)", n)
	}
}

// Ready sends a real test-associate even on an associated connection, so it
// sees a database locked since (D29).
func TestReady(t *testing.T) {
	s := kpxctest.New(t, testEntries)
	a := setup(t, s)
	c := dial(t, s)
	if _, err := c.DatabaseEntries(ctx, []Association{a}); err != nil {
		t.Fatal(err)
	}
	before := len(s.Requests())
	if err := c.Ready(ctx, []Association{a}, true); err != nil {
		t.Fatal(err)
	}
	if got := s.Requests()[before:]; !slices.Equal(got, []string{"test-associate"}) {
		t.Fatalf("requests = %v, want one test-associate", got)
	}
	s.Locked = true
	if err := c.Ready(ctx, []Association{a}, false); !errors.Is(err, ErrLocked) || s.UnlockTriggers() != 0 {
		t.Fatalf("Ready(no unlock) = %v, triggers %d", err, s.UnlockTriggers())
	}
	for range 2 {
		if err := c.Ready(ctx, []Association{a}, true); !errors.Is(err, ErrLocked) {
			t.Fatalf("Ready locked = %v", err)
		}
	}
	if n := s.UnlockTriggers(); n != 1 {
		t.Fatalf("unlock triggers = %d, want 1", n)
	}
	s.Locked = false
	if err := c.Ready(ctx, []Association{badAssoc()}, true); !errors.Is(err, ErrNotAssociated) {
		t.Fatalf("Ready(bad association) = %v", err)
	}
}

// A database locked after the connection was associated: get-logins gets
// error 1, which still shows the unlock window.
func TestLockedAfterAssociation(t *testing.T) {
	s := kpxctest.New(t, testEntries)
	a := setup(t, s)
	c := dial(t, s)
	if _, err := c.DatabaseEntries(ctx, []Association{a}); err != nil {
		t.Fatal(err)
	}
	s.Locked = true
	if _, err := c.Logins(ctx, githubUUID, []Association{a}); !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v, want ErrLocked", err)
	}
	if n := s.UnlockTriggers(); n != 1 {
		t.Errorf("unlock triggers = %d, want 1", n)
	}
}

func TestLoginsDenied(t *testing.T) {
	s := kpxctest.New(t, testEntries)
	a := setup(t, s)
	c := dial(t, s)
	for _, ref := range []string{"Internet/Nope", "ffffffffffffffffffffffffffffffff"} {
		if _, err := c.Logins(ctx, ref, []Association{a}); !errors.Is(err, ErrNotInActiveDB) || !errors.Is(err, ErrDeniedOrNotFound) {
			t.Fatalf("unknown %q: err = %v, want ErrNotInActiveDB wrapping ErrDeniedOrNotFound", ref, err)
		}
	}
	if slices.Contains(s.Requests(), "get-logins") {
		t.Fatal("get-logins sent for an entry not in the entry list")
	}
	s.DenyLogins = true
	if _, err := c.Logins(ctx, githubUUID, []Association{a}); !errors.Is(err, ErrDeniedOrNotFound) {
		t.Fatalf("denied: err = %v, want ErrDeniedOrNotFound", err)
	}
}

// KeePassXC 2.8 crashes (null dereference in BrowserService::sortPriority)
// when get-logins returns an entry without a URL, so Logins never asks for
// one (D39).
func TestLoginsRefusesEntryWithoutURL(t *testing.T) {
	s := kpxctest.New(t, testEntries)
	a := setup(t, s)
	c := dial(t, s)
	for _, ref := range []string{noURLUUID, "Internet/No URL", "/Internet/No URL"} {
		_, err := c.Logins(ctx, ref, []Association{a})
		var nu *NoURLError
		if !errors.As(err, &nu) || nu.Title != "No URL" {
			t.Errorf("Logins(%q) = %v, want NoURLError for \"No URL\"", ref, err)
		}
	}
	if slices.Contains(s.Requests(), "get-logins") {
		t.Fatal("get-logins sent for an entry without URL")
	}
}

// Without the entry list akpxc cannot tell whether the entry has a URL, so
// it does not ask KeePassXC for it (D39).
func TestLoginsNeedsEntryList(t *testing.T) {
	s := kpxctest.New(t, testEntries)
	a := setup(t, s)
	s.EntriesDisabled = true
	if _, err := dial(t, s).Logins(ctx, "Internet/GitHub", []Association{a}); !errors.Is(err, ErrEntriesDisabled) {
		t.Fatalf("err = %v, want ErrEntriesDisabled", err)
	}
	if slices.Contains(s.Requests(), "get-logins") {
		t.Fatal("get-logins sent without the entry list")
	}
}

func TestParseEntryRejectsSeveral(t *testing.T) {
	one := map[string]any{"uuid": githubUUID, "name": "a", "login": "u", "password": "p"}
	if _, err := parseEntry(map[string]any{"count": 2.0, "entries": []any{one, one}}); err == nil ||
		errors.Is(err, ErrDeniedOrNotFound) {
		t.Fatalf("two entries: err = %v, want a distinct error", err)
	}
	if _, err := parseEntry(map[string]any{"count": 0.0}); !errors.Is(err, ErrDeniedOrNotFound) {
		t.Fatalf("no entries: err = %v, want ErrDeniedOrNotFound", err)
	}
}

func TestRefURL(t *testing.T) {
	for ref, want := range map[string]string{
		"0123456789ABCDEF0123456789abcdef":  "keepassxc://by-uuid/0123456789abcdef0123456789abcdef",
		"/Internet/Sub Group/Nested: Entry": "keepassxc://by-path/Internet/Sub Group/Nested: Entry",
		"0123456789abcdef0123456789abcdeg":  "keepassxc://by-path/0123456789abcdef0123456789abcdeg",
	} {
		if got, err := refURL(ref); err != nil || got != want {
			t.Errorf("refURL(%q) = %q, %v; want %q", ref, got, err, want)
		}
	}
	for _, ref := range []string{"", "/", "//"} {
		if _, err := refURL(ref); err == nil {
			t.Errorf("refURL(%q) succeeded, want error", ref)
		}
	}
}

// KeePassXC forgot this connection's association after it was cached:
// the action gets error 8, akpxc tests again once and retries.
func TestRetryAfterForgottenAssociation(t *testing.T) {
	s := kpxctest.New(t, testEntries)
	a := setup(t, s)
	c := dial(t, s)
	if _, err := c.DatabaseEntries(ctx, []Association{a}); err != nil {
		t.Fatal(err)
	}
	s.ForgetAssociations()
	before := len(s.Requests())
	if _, err := c.Logins(ctx, githubUUID, []Association{a}); err != nil {
		t.Fatalf("Logins after forgotten association: %v", err)
	}
	want := []string{"get-database-entries", "test-associate", "get-database-entries", "get-logins"}
	if got := s.Requests()[before:]; !slices.Equal(got, want) {
		t.Fatalf("requests = %v, want %v", got, want)
	}
}

func TestParseMetasSkipsJunk(t *testing.T) {
	got := parseMetas(map[string]any{"entries": []any{
		"not an object", nil, map[string]any{"title": "no uuid"},
		map[string]any{"uuid": githubUUID, "title": "GitHub", "url": "https://github.com"},
	}})
	if want := []EntryMeta{{UUID: githubUUID, Title: "GitHub", URL: "https://github.com"}}; !slices.Equal(got, want) {
		t.Fatalf("parseMetas = %+v, want %+v", got, want)
	}
}
