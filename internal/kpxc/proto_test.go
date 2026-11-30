package kpxc

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/kpxc/kpxctest"
	"golang.org/x/crypto/nacl/box"
)

func TestNonceIncrement(t *testing.T) {
	var a, b, c [24]byte
	a[0], a[1] = 0xff, 0x00
	b[0], b[1] = 0x41, 0x07
	for i := range c {
		c[i] = 0xff
	}
	for _, tc := range []struct {
		in   [24]byte
		want [2]byte
	}{{a, [2]byte{0x00, 0x01}}, {b, [2]byte{0x42, 0x07}}, {c, [2]byte{0, 0}}} {
		got := tc.in
		increment(&got)
		if got[0] != tc.want[0] || got[1] != tc.want[1] {
			t.Errorf("increment(% x) = % x, want % x", tc.in[:2], got[:2], tc.want)
		}
		if tc.in == c && got != [24]byte{} {
			t.Errorf("increment(all ff) did not wrap to zero: % x", got)
		}
	}
}

// dial connects to the fake and exchanges keys.
func dial(t *testing.T, s *kpxctest.Server) *Conn {
	t.Helper()
	nc, err := net.Dial("unix", s.Path())
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewConn(nc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.ChangePublicKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	return c
}

// associate registers a fresh identification key and returns id and key.
func associate(t *testing.T, c *Conn) (id, key string) {
	t.Helper()
	idPub, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key = base64.StdEncoding.EncodeToString(idPub[:])
	r, err := c.Request(context.Background(), "associate",
		map[string]any{"key": base64.StdEncoding.EncodeToString(c.pub[:]), "idKey": key})
	if err != nil {
		t.Fatal(err)
	}
	id, _ = r["id"].(string)
	return id, key
}

func TestRoundTrip(t *testing.T) {
	s := kpxctest.New(t, nil)
	c := dial(t, s)
	id, key := associate(t, c)
	if id == "" {
		t.Fatal("associate returned no id")
	}
	r, err := c.Request(context.Background(), "test-associate", map[string]any{"id": id, "key": key})
	if err != nil {
		t.Fatal(err)
	}
	if r["id"] != id || r["success"] != "true" || r["hash"] != kpxctest.DBHash {
		t.Fatalf("test-associate reply = %v", r)
	}
	want := []string{"change-public-keys", "associate", "test-associate"}
	if got := s.Requests(); len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("requests = %v, want %v", got, want)
	}
}

func TestBadNonceRejected(t *testing.T) {
	s := kpxctest.New(t, nil)
	c := dial(t, s)
	s.CorruptNonce = true
	if r, err := c.Request(context.Background(), "test-associate", map[string]any{"id": "x", "key": "y"}); err == nil {
		t.Fatalf("Request with corrupt nonce: want error, got reply with %d keys", len(r))
	}

	nc, err := net.Dial("unix", s.Path())
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := NewConn(nc)
	defer c2.Close()
	if err := c2.ChangePublicKeys(context.Background()); err == nil {
		t.Fatal("ChangePublicKeys with corrupt nonce: want error")
	}
}

func TestProtocolError(t *testing.T) {
	s := kpxctest.New(t, nil)
	c := dial(t, s)
	s.Locked = true
	_, err := c.Request(context.Background(), "test-associate", map[string]any{"id": "x", "key": "y"})
	var pe *ProtocolError
	if !errors.As(err, &pe) || pe.Code != 1 || pe.Message != "Database not opened" {
		t.Fatalf("err = %v, want *ProtocolError{Code: 1}", err)
	}
}

func TestOuterFieldsAndNotifications(t *testing.T) {
	s := kpxctest.New(t, nil)
	c := dial(t, s)
	s.Notify = true // a database-locked broadcast precedes every reply
	id, key := associate(t, c)
	_, err := c.RequestOuter(context.Background(), "test-associate",
		map[string]any{"id": id, "key": key}, map[string]any{"triggerUnlock": "true", "action": "evil"})
	if err != nil {
		t.Fatal(err)
	}
	if n := s.UnlockTriggers(); n != 1 {
		t.Fatalf("unlock triggers = %d, want 1", n)
	}
	if got := s.Requests(); got[len(got)-1] != "test-associate" {
		t.Fatalf("outer fields overrode action: %v", got)
	}
}

func TestRequestBeforeKeyExchange(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c, _ := NewConn(a)
	defer c.Close()
	if _, err := c.Request(context.Background(), "test-associate", nil); err == nil {
		t.Fatal("want error before change-public-keys")
	}
}

// silentConn returns a Conn whose peer reads requests and never answers.
func silentConn(t *testing.T) *Conn {
	a, b := net.Pipe()
	t.Cleanup(func() { b.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := b.Read(buf); err != nil {
				return
			}
		}
	}()
	c, _ := NewConn(a)
	t.Cleanup(func() { c.Close() })
	return c
}

func TestContextDeadline(t *testing.T) {
	c := silentConn(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := c.ChangePublicKeys(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("ChangePublicKeys did not honour the deadline")
	}

	if err := c.ChangePublicKeys(context.Background()); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("reuse after timeout: err = %v, want connection unusable", err)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel2)
	if err := silentConn(t).ChangePublicKeys(ctx2); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want canceled", err)
	}
}

// TestFakeServerContract pins the fake's behaviour that later tasks rely on.
func TestFakeServerContract(t *testing.T) {
	const uuid = "0123456789abcdef0123456789abcdef"
	s := kpxctest.New(t, []kpxctest.Entry{{UUID: uuid, Title: "GitHub", URL: "https://github.com",
		Group: "Internet", Username: "u", Password: "pw", TOTP: "123456", KPH: map[string]string{"Recovery Code": "rc"}}})
	ctx := context.Background()
	code := func(err error) int {
		var pe *ProtocolError
		if errors.As(err, &pe) {
			return pe.Code
		}
		t.Helper()
		t.Fatalf("want *ProtocolError, got %v", err)
		return 0
	}

	c := dial(t, s)
	if _, err := c.Request(ctx, "get-database-entries", nil); code(err) != 8 {
		t.Fatal("get-database-entries before association: want error 8")
	}
	id, key := associate(t, c)

	c = dial(t, s) // association is per connection
	if _, err := c.Request(ctx, "get-logins", map[string]any{"url": "keepassxc://by-uuid/" + uuid}); code(err) != 8 {
		t.Fatal("get-logins on new connection: want error 8")
	}
	if _, err := c.Request(ctx, "test-associate", map[string]any{"id": id, "key": key}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Request(ctx, "test-associate", map[string]any{"id": id, "key": "wrong"}); code(err) != 8 {
		t.Fatal("test-associate with wrong key: want error 8")
	}

	r, err := c.Request(ctx, "get-database-entries", nil)
	if err != nil {
		t.Fatal(err)
	}
	if es, _ := r["entries"].([]any); len(es) != 1 || es[0].(map[string]any)["uuid"] != uuid || es[0].(map[string]any)["password"] != nil {
		t.Fatalf("entries reply has %d entries or leaks fields", len(es))
	}

	keys := []any{map[string]any{"id": id, "key": key}}
	for _, url := range []string{"keepassxc://by-uuid/" + uuid, "keepassxc://by-path/Internet/GitHub"} {
		r, err := c.Request(ctx, "get-logins", map[string]any{"url": url, "keys": keys})
		if err != nil {
			t.Fatal(err)
		}
		es, _ := r["entries"].([]any)
		if r["count"] != float64(1) || len(es) != 1 {
			t.Fatalf("%s: count=%v", url, r["count"])
		}
		e := es[0].(map[string]any)
		sf, _ := e["stringFields"].([]any)
		if e["login"] != "u" || e["password"] != "pw" || e["totp"] != "123456" || e["group"] != "Internet" ||
			len(sf) != 1 || sf[0].(map[string]any)["KPH: Recovery Code"] != "rc" {
			t.Fatalf("%s: entry fields differ (keys: %d)", url, len(e))
		}
	}
	if _, err := c.Request(ctx, "get-logins", map[string]any{"url": "keepassxc://by-uuid/" + uuid}); code(err) != 15 {
		t.Fatal("get-logins without keys: want error 15")
	}
	if _, err := c.Request(ctx, "get-logins", map[string]any{"url": "keepassxc://by-path/Nope", "keys": keys}); code(err) != 15 {
		t.Fatal("unknown path: want error 15")
	}

	s.DenyLogins = true
	r, err = c.Request(ctx, "get-logins", map[string]any{"url": "keepassxc://by-uuid/" + uuid, "keys": keys})
	if es, _ := r["entries"].([]any); err != nil || r["count"] != float64(0) || len(es) != 0 {
		t.Fatalf("DenyLogins: err=%v count=%v", err, r["count"])
	}
	s.EntriesDisabled = true
	if _, err := c.Request(ctx, "get-database-entries", nil); code(err) != 19 {
		t.Fatal("EntriesDisabled: want error 19")
	}
	s.Locked = true
	for _, a := range []string{"test-associate", "get-database-entries", "get-logins"} {
		if _, err := c.Request(ctx, a, nil); code(err) != 1 {
			t.Fatalf("Locked %s: want error 1", a)
		}
	}
}

// scriptedConn returns a Conn whose peer answers change-public-keys with
// `broadcasts` unrelated messages, then a valid reply padded by `pad` bytes.
func scriptedConn(t *testing.T, broadcasts, pad int) *Conn {
	a, b := net.Pipe()
	t.Cleanup(func() { b.Close() })
	go func() {
		var req struct{ Nonce string }
		if json.NewDecoder(b).Decode(&req) != nil {
			return
		}
		var n [24]byte
		raw, _ := base64.StdEncoding.DecodeString(req.Nonce)
		copy(n[:], raw)
		increment(&n)
		for range broadcasts {
			if _, err := b.Write([]byte(`{"action":"database-locked"}`)); err != nil {
				return
			}
		}
		reply, _ := json.Marshal(map[string]any{"action": "change-public-keys", "version": "2.9.1",
			"publicKey": b64(make([]byte, 32)), "nonce": b64(n[:]), "success": "true", "pad": strings.Repeat("a", pad)})
		b.Write(reply)
	}()
	c, _ := NewConn(a)
	t.Cleanup(func() { c.Close() })
	return c
}

func TestVersion(t *testing.T) {
	if v := dial(t, kpxctest.New(t, nil)).Version(); v != "2.8.0" {
		t.Fatalf("Version() = %q, want 2.8.0", v)
	}
	c := scriptedConn(t, 0, 0)
	if err := c.ChangePublicKeys(context.Background()); err != nil || c.Version() != "2.9.1" {
		t.Fatalf("err = %v, Version() = %q, want 2.9.1", err, c.Version())
	}
}

func TestSkippedRepliesCapped(t *testing.T) {
	if err := scriptedConn(t, 16, 0).ChangePublicKeys(context.Background()); err != nil {
		t.Fatalf("16 broadcasts: %v", err)
	}
	c := scriptedConn(t, 17, 0)
	if err := c.ChangePublicKeys(context.Background()); err == nil {
		t.Fatal("17 broadcasts: want error")
	}
	if err := c.ChangePublicKeys(context.Background()); err == nil || !strings.Contains(err.Error(), "unusable") {
		t.Fatalf("reuse after too many broadcasts: err = %v, want connection unusable", err)
	}
}

func TestReplySizeLimit(t *testing.T) {
	// get-database-entries of a large database (tens of thousands of entries) must fit.
	for _, pad := range []int{8 << 20, maxReply - 1024} {
		if err := scriptedConn(t, 0, pad).ChangePublicKeys(context.Background()); err != nil {
			t.Fatalf("reply of %d bytes: %v", pad, err)
		}
	}
	c := scriptedConn(t, 0, maxReply)
	if err := c.ChangePublicKeys(context.Background()); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized reply: err = %v, want too large", err)
	}
	if err := c.ChangePublicKeys(context.Background()); err == nil || !strings.Contains(err.Error(), "unusable") {
		t.Fatalf("reuse after oversized reply: err = %v, want connection unusable", err)
	}
}
