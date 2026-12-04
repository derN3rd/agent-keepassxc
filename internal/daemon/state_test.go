package daemon

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/approve"
	"github.com/derN3rd/agent-keepassxc/internal/config"
	"github.com/derN3rd/agent-keepassxc/internal/kpxc"
	"github.com/derN3rd/agent-keepassxc/internal/run"
	"github.com/derN3rd/agent-keepassxc/internal/session"
)

const (
	ghUUID  = "0123456789abcdef0123456789abcdef"
	awsUUID = "fedcba9876543210fedcba9876543210"
)

// fakeKP serves fixed entries. Every value it hands out is a fresh copy that
// it remembers, so tests can check the State zeroed it.
type fakeKP struct {
	mu         sync.Mutex
	entries    map[string]map[string]string // ref -> field -> value
	metas      []kpxc.EntryMeta
	metasErr   error
	readyErr   error
	readyCalls int
	denyLogins bool
	failRef    string      // Logins for this ref fails
	impostor   *kpxc.Entry // if set, Logins answers with this entry's UUID, title and group
	metaCalls  int
	loginCalls []string
	handedOut  [][]byte
}

func newKP() *fakeKP {
	gh := map[string]string{"username": "octocat", "password": "gh-secret-pw", "totp": "123456", "Recovery Code": "rc-1111"}
	aws := map[string]string{"username": "admin", "password": "aws-secret-pw", "Recovery Code": "rc-2222"}
	return &fakeKP{
		entries: map[string]map[string]string{ghUUID: gh, awsUUID: aws, "Internet/GitHub": gh},
		metas: []kpxc.EntryMeta{
			{UUID: strings.ToUpper(ghUUID), Title: "GitHub", URL: "https://github.com/login"},
			{UUID: awsUUID, Title: "AWS prod", URL: "https://console.aws.amazon.com"},
			{UUID: "11111111111111111111111111111111", Title: "Bank", URL: "bank.example"},
		},
	}
}

func (k *fakeKP) DatabaseEntries(context.Context) ([]kpxc.EntryMeta, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.metaCalls++
	if k.metasErr != nil {
		return nil, k.metasErr
	}
	return append([]kpxc.EntryMeta(nil), k.metas...), nil
}

func (k *fakeKP) Ready(context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.readyCalls++
	return k.readyErr
}

func (k *fakeKP) Logins(_ context.Context, ref string) (kpxc.Entry, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.loginCalls = append(k.loginCalls, ref)
	if k.denyLogins || ref == k.failRef {
		return kpxc.Entry{}, kpxc.ErrDeniedOrNotFound
	}
	src, ok := k.entries[ref]
	if !ok {
		src, ok = k.entries[strings.ToLower(ref)]
	}
	if !ok {
		return kpxc.Entry{}, kpxc.ErrDeniedOrNotFound
	}
	// The entry KeePassXC would return: the one ref names, unless impostor.
	e := kpxc.Entry{UUID: ref, Title: ref, Fields: map[string][]byte{}}
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		g := ref[:i]
		e.Title, e.Group = ref[i+1:], g[strings.LastIndex(g, "/")+1:]
	}
	if k.impostor != nil {
		e.UUID, e.Title, e.Group = k.impostor.UUID, k.impostor.Title, k.impostor.Group
	}
	for f, v := range src {
		b := []byte(v)
		k.handedOut = append(k.handedOut, b)
		e.Fields[f] = b
	}
	return e, nil
}

// allZeroed reports how many handed-out values still hold non-zero bytes.
func (k *fakeKP) notZeroed() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	for _, b := range k.handedOut {
		for _, c := range b {
			if c != 0 {
				n++
				break
			}
		}
	}
	return n
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fixture struct {
	st  *State
	kp  *fakeKP
	ap  *approve.Fake
	clk *clock
}

func setup(t *testing.T, cfg config.Admin) fixture {
	t.Helper()
	f := fixture{kp: newKP(), ap: &approve.Fake{}, clk: &clock{t: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}}
	f.st = NewState(f.kp, f.ap, cfg, f.clk.now)
	return f
}

var (
	sessA = session.Session{Key: "100:1", PID: 100, Agent: "Claude Code"}
	sessB = session.Session{Key: "200:2", PID: 200, Agent: "Codex"}
)

func b(name, ref, field string) run.Binding { return run.Binding{Name: name, Ref: ref, Field: field} }

func (f fixture) approvals() int { return len(f.ap.Got) }

func names(as []Active) string {
	var out []string
	for _, a := range as {
		out = append(out, a.Name)
	}
	return strings.Join(out, ",")
}

func secretNames(f fixture, s session.Session) string {
	var out []string
	for _, sec := range f.st.Secrets(s) {
		out = append(out, fmt.Sprintf("%s(%d)", sec.Name, len(sec.Value)))
	}
	return strings.Join(out, ",")
}

func TestSearchGrant(t *testing.T) {
	f := setup(t, config.Defaults())
	ctx := context.Background()
	got, err := f.st.Search(ctx, sessA, "/tmp", "git")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Title != "GitHub" {
		t.Fatalf("search git = %+v", got)
	}
	if n := f.approvals(); n != 1 {
		t.Fatalf("approvals after first search = %d", n)
	}
	if r := f.ap.Got[0]; r.Kind != approve.KindSearch || r.TTL != 5*time.Minute || !strings.HasPrefix(r.Origin, "Claude Code") {
		t.Fatalf("search request = %+v", r)
	}
	f.clk.add(4 * time.Minute)
	if got, err = f.st.Search(ctx, sessA, "/tmp", "AMAZON"); err != nil || len(got) != 1 || got[0].Title != "AWS prod" {
		t.Fatalf("search AMAZON = %+v, %v", got, err)
	}
	if n := f.approvals(); n != 1 {
		t.Fatalf("approvals at 4m = %d", n)
	}
	f.clk.add(61 * time.Second)
	if got, err = f.st.Search(ctx, sessA, "/tmp", ""); err != nil || len(got) != 3 {
		t.Fatalf("empty query = %d results, %v", len(got), err)
	}
	if n := f.approvals(); n != 2 {
		t.Fatalf("approvals at 5m01s = %d", n)
	}
}

func TestSearchDenied(t *testing.T) {
	f := setup(t, config.Defaults())
	f.ap.Err = approve.ErrDenied
	if got, err := f.st.Search(context.Background(), sessA, "", "git"); !errors.Is(err, approve.ErrDenied) || got != nil {
		t.Fatalf("got %d entries, err = %v", len(got), err)
	}
	if !f.st.Empty() {
		t.Fatal("grant stored after denial")
	}
	f.ap.Err = nil
	if _, err := f.st.Search(context.Background(), sessA, "", "git"); err != nil {
		t.Fatal(err)
	}
	if n := f.approvals(); n != 2 {
		t.Fatalf("approvals = %d, want 2", n)
	}
}

func TestEnvOnlyRequestedFields(t *testing.T) {
	f := setup(t, config.Defaults())
	act, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("GH_PASS", ghUUID, "password")}})
	if err != nil {
		t.Fatal(err)
	}
	if names(act) != "GH_PASS" || act[0].Field != "password" {
		t.Fatalf("active = %+v", act)
	}
	secs := f.st.Secrets(sessA)
	if len(secs) != 1 || secs[0].Name != "GH_PASS" || string(secs[0].Value) != "gh-secret-pw" {
		t.Fatalf("secrets = %s", secretNames(f, sessA))
	}
	if l := f.st.List(sessA); len(l) != 1 || l[0].Name != "GH_PASS" {
		t.Fatalf("list = %+v", l)
	}
}

func TestUnrequestedFieldsZeroed(t *testing.T) {
	f := setup(t, config.Defaults())
	if _, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("GH_PASS", ghUUID, "password")}}); err != nil {
		t.Fatal(err)
	}
	if n := f.kp.notZeroed(); n != 0 {
		t.Fatalf("%d values from KeePassXC not zeroed", n)
	}
	// The stored copy is still intact.
	if secretNames(f, sessA) != "GH_PASS(12)" {
		t.Fatalf("secrets = %s", secretNames(f, sessA))
	}
}

func TestEnvOnePromptManyFields(t *testing.T) {
	f := setup(t, config.Defaults())
	req := EnvRequest{
		Bindings: []run.Binding{b("GH_USER", ghUUID, "username"), b("AWS_RC", awsUUID, "Recovery Code"), b("GH_PASS", ghUUID, "password")},
		TTL:      10 * time.Minute, Reason: "push tag", Cwd: "/tmp",
	}
	if _, err := f.st.Env(context.Background(), sessA, req); err != nil {
		t.Fatal(err)
	}
	if n := f.approvals(); n != 1 {
		t.Fatalf("approvals = %d", n)
	}
	r := f.ap.Got[0]
	want := []approve.Item{
		{Label: "GitHub — github.com", Fields: []approve.FieldBinding{{Field: "username", Name: "GH_USER"}, {Field: "password", Name: "GH_PASS"}}},
		{Label: "AWS prod — console.aws.amazon.com", Fields: []approve.FieldBinding{{Field: "Recovery Code", Name: "AWS_RC"}}},
	}
	if fmt.Sprint(r.Items) != fmt.Sprint(want) {
		t.Fatalf("items = %+v\nwant %+v", r.Items, want)
	}
	if r.Kind != approve.KindRead || r.TTL != 10*time.Minute || r.Reason != "push tag" || r.TOTP || r.Origin != sessA.Origin("/tmp") {
		t.Fatalf("request = %+v", r)
	}
	if got := strings.Join(f.kp.loginCalls, ","); got != ghUUID+","+awsUUID {
		t.Fatalf("Logins calls = %s", got)
	}
	if secretNames(f, sessA) != "AWS_RC(7),GH_PASS(12),GH_USER(7)" {
		t.Fatalf("secrets = %s", secretNames(f, sessA))
	}
}

func TestLabels(t *testing.T) {
	f := setup(t, config.Defaults())
	unknown := "99999999999999999999999999999999"
	f.kp.entries[unknown] = map[string]string{"password": "x"}
	req := EnvRequest{Bindings: []run.Binding{b("A", strings.ToUpper(ghUUID), "password"), b("B", unknown, "password"), b("C", "Internet/GitHub", "password")}}
	if _, err := f.st.Env(context.Background(), sessA, req); err != nil {
		t.Fatal(err)
	}
	var labels []string
	for _, it := range f.ap.Got[0].Items {
		labels = append(labels, it.Label)
	}
	if got := strings.Join(labels, "|"); got != "GitHub — github.com|"+unknown+"|Internet/GitHub" {
		t.Fatalf("labels = %s", got)
	}

	// Without the entry list, Logins cannot check the entry (D39): no
	// prompt, for paths too (D29).
	for _, ref := range []string{ghUUID, "Internet/GitHub"} {
		f = setup(t, config.Defaults())
		f.kp.metasErr = kpxc.ErrEntriesDisabled
		if _, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("A", ref, "password")}}); !errors.Is(err, kpxc.ErrEntriesDisabled) || f.approvals() != 0 || len(f.kp.loginCalls) != 0 {
			t.Fatalf("%s: err = %v, approvals = %d, Logins calls = %d", ref, err, f.approvals(), len(f.kp.loginCalls))
		}
	}
}

func TestEnvMissingField(t *testing.T) {
	f := setup(t, config.Defaults())
	_, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("U", awsUUID, "username"), b("X", awsUUID, "Pin")}})
	var mf *MissingFieldError
	if !errors.As(err, &mf) {
		t.Fatalf("err = %v", err)
	}
	if mf.Ref != awsUUID || strings.Join(mf.Available, ", ") != "username, password, Recovery Code" {
		t.Fatalf("missing = %+v", mf)
	}
	if want := `entry ` + awsUUID + ` has no field "Pin"; available: username, password, Recovery Code`; err.Error() != want {
		t.Fatalf("error text = %q", err.Error())
	}
	if !f.st.Empty() || f.kp.notZeroed() != 0 {
		t.Fatalf("stored or not zeroed: empty=%v notZeroed=%d", f.st.Empty(), f.kp.notZeroed())
	}
	// TOTP is listed after password when present.
	_, err = f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("X", ghUUID, "Pin")}})
	if !errors.As(err, &mf) || strings.Join(mf.Available, ", ") != "username, password, totp, Recovery Code" {
		t.Fatalf("err = %v", err)
	}
}

func TestEnvKeePassDenied(t *testing.T) {
	f := setup(t, config.Defaults())
	f.kp.denyLogins = true
	_, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("P", ghUUID, "password")}})
	if !errors.Is(err, kpxc.ErrDeniedOrNotFound) {
		t.Fatalf("err = %v", err)
	}
	if !f.st.Empty() {
		t.Fatal("stored after KeePassXC denial")
	}
}

func TestEnvAllOrNothing(t *testing.T) {
	f := setup(t, config.Defaults())
	f.kp.failRef = awsUUID
	_, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("GH", ghUUID, "password"), b("AWS", awsUUID, "password")}})
	if !errors.Is(err, kpxc.ErrDeniedOrNotFound) {
		t.Fatalf("err = %v", err)
	}
	if !f.st.Empty() || len(f.st.Secrets(sessA)) != 0 {
		t.Fatal("partial result stored")
	}
	if n := f.kp.notZeroed(); n != 0 {
		t.Fatalf("%d values not zeroed", n)
	}

	// A cancelled context after the first entry stores nothing either.
	f = setup(t, config.Defaults())
	ctx, cancel := context.WithCancel(context.Background())
	f.st.kp = cancelAfterFirst{f.kp, cancel}
	if _, err := f.st.Env(ctx, sessA, EnvRequest{Bindings: []run.Binding{b("GH", ghUUID, "password"), b("AWS", awsUUID, "password")}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if !f.st.Empty() || f.kp.notZeroed() != 0 {
		t.Fatal("partial result stored or not zeroed after cancel")
	}
}

type cancelAfterFirst struct {
	*fakeKP
	cancel context.CancelFunc
}

func (c cancelAfterFirst) Logins(ctx context.Context, ref string) (kpxc.Entry, error) {
	e, err := c.fakeKP.Logins(ctx, ref)
	c.cancel()
	return e, err
}

func TestEnvUsageBeforeApproval(t *testing.T) {
	long := strings.Repeat("Z", 60)
	many := []run.Binding{}
	for i := range 8 {
		many = append(many, b(fmt.Sprintf("N%d_%s", i, long), ghUUID, "password"))
	}
	cases := map[string]EnvRequest{
		"ttl 61m":      {Bindings: []run.Binding{b("A", ghUUID, "password")}, TTL: 61 * time.Minute},
		"negative ttl": {Bindings: []run.Binding{b("A", ghUUID, "password")}, TTL: -time.Second},
		"dup name":     {Bindings: []run.Binding{b("A", ghUUID, "password"), b("A", awsUUID, "username")}},
		"empty":        {},
		"bad name":     {Bindings: []run.Binding{b("lower", ghUUID, "password")}},
		"empty field":  {Bindings: []run.Binding{b("A", ghUUID, "")}},
		"too long":     {Bindings: many},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			f := setup(t, config.Defaults())
			_, err := f.st.Env(context.Background(), sessA, req)
			if !errors.Is(err, ErrUsage) {
				t.Fatalf("err = %v, want ErrUsage", err)
			}
			if f.approvals() != 0 || len(f.kp.loginCalls) != 0 {
				t.Fatalf("approvals=%d logins=%d", f.approvals(), len(f.kp.loginCalls))
			}
			if name == "too long" && (!strings.Contains(err.Error(), "400") || !strings.Contains(err.Error(), "--reason")) {
				t.Fatalf("too-long message = %v", err)
			}
		})
	}
}

func TestRejectedNames(t *testing.T) {
	for _, n := range []string{"PATH", "DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "HOME", "1X", "A-B"} {
		f := setup(t, config.Defaults())
		_, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b(n, ghUUID, "password")}})
		if !errors.Is(err, ErrUsage) || f.approvals() != 0 || f.kp.metaCalls != 0 {
			t.Fatalf("%s: err=%v approvals=%d", n, err, f.approvals())
		}
	}
}

func TestTTL(t *testing.T) {
	f := setup(t, config.Defaults())
	ctx := context.Background()
	if _, err := f.st.Env(ctx, sessA, EnvRequest{Bindings: []run.Binding{b("P", ghUUID, "password")}}); err != nil {
		t.Fatal(err)
	}
	if f.ap.Got[0].TTL != 5*time.Minute {
		t.Fatalf("default TTL = %v", f.ap.Got[0].TTL)
	}
	if _, err := f.st.Env(ctx, sessA, EnvRequest{Bindings: []run.Binding{b("CODE", ghUUID, "totp"), b("U", ghUUID, "username")}, TTL: 30 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	f.clk.add(31 * time.Second)
	if got := names(f.st.List(sessA)); got != "P,U" {
		t.Fatalf("at 31s list = %s", got)
	}
	f.clk.add(4*time.Minute + 30*time.Second) // 5m01s
	if got := names(f.st.List(sessA)); got != "U" {
		t.Fatalf("at 5m01s list = %s", got)
	}
	if secretNames(f, sessA) != "U(7)" {
		t.Fatalf("secrets = %s", secretNames(f, sessA))
	}
	if _, err := f.st.Env(ctx, sessA, EnvRequest{Bindings: []run.Binding{b("P", ghUUID, "password")}, TTL: 61 * time.Minute}); !errors.Is(err, ErrUsage) {
		t.Fatalf("61m err = %v", err)
	}
}

func TestSweep(t *testing.T) {
	f := setup(t, config.Defaults())
	ctx := context.Background()
	if _, err := f.st.Search(ctx, sessB, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Env(ctx, sessA, EnvRequest{Bindings: []run.Binding{b("P", ghUUID, "password")}}); err != nil {
		t.Fatal(err)
	}
	stored := f.st.sessions[sessA.Key].secrets["P"].value
	f.clk.add(5*time.Minute + time.Second)
	f.st.Sweep()
	if len(f.st.sessions) != 0 {
		t.Fatalf("%d sessions left after sweep", len(f.st.sessions))
	}
	if strings.Trim(string(stored), "\x00") != "" {
		t.Fatal("expired value not zeroed")
	}
	if !f.st.Empty() {
		t.Fatal("not empty")
	}
}

func TestReplaceZeroesOld(t *testing.T) {
	f := setup(t, config.Defaults())
	ctx := context.Background()
	if _, err := f.st.Env(ctx, sessA, EnvRequest{Bindings: []run.Binding{b("P", ghUUID, "password")}}); err != nil {
		t.Fatal(err)
	}
	old := f.st.sessions[sessA.Key].secrets["P"].value
	if _, err := f.st.Env(ctx, sessA, EnvRequest{Bindings: []run.Binding{b("P", awsUUID, "username")}}); err != nil {
		t.Fatal(err)
	}
	if strings.Trim(string(old), "\x00") != "" {
		t.Fatal("replaced value not zeroed")
	}
	if l := f.st.List(sessA); len(l) != 1 || l[0].Field != "username" {
		t.Fatalf("list = %+v", l)
	}
}

func TestUnenv(t *testing.T) {
	f := setup(t, config.Defaults())
	if _, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("P", ghUUID, "password"), b("U", ghUUID, "username"), b("R", ghUUID, "Recovery Code")}}); err != nil {
		t.Fatal(err)
	}
	p := f.st.sessions[sessA.Key].secrets["P"].value
	if err := f.st.Unenv(sessA, []string{"P", "NOPE"}, false); !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "NOPE") {
		t.Fatalf("unknown name err = %v", err)
	}
	if got := names(f.st.List(sessA)); got != "P,R,U" {
		t.Fatalf("after failed unenv = %s", got)
	}
	if err := f.st.Unenv(sessA, nil, false); !errors.Is(err, ErrUsage) {
		t.Fatalf("no names err = %v", err)
	}
	if err := f.st.Unenv(sessA, []string{"P"}, false); err != nil {
		t.Fatal(err)
	}
	if strings.Trim(string(p), "\x00") != "" {
		t.Fatal("unenv did not zero")
	}
	if got := names(f.st.List(sessA)); got != "R,U" {
		t.Fatalf("after unenv P = %s", got)
	}
	if err := f.st.Unenv(sessA, nil, true); err != nil {
		t.Fatal(err)
	}
	if len(f.st.List(sessA)) != 0 || !f.st.Empty() {
		t.Fatal("unenv --all left secrets")
	}
	if f.kp.notZeroed() != 0 {
		t.Fatal("values not zeroed")
	}
}

func TestSessionIsolation(t *testing.T) {
	f := setup(t, config.Defaults())
	ctx := context.Background()
	if _, err := f.st.Env(ctx, sessA, EnvRequest{Bindings: []run.Binding{b("P", ghUUID, "password")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Search(ctx, sessA, "", ""); err != nil {
		t.Fatal(err)
	}
	if len(f.st.Secrets(sessB)) != 0 || len(f.st.List(sessB)) != 0 {
		t.Fatal("session B sees A's secrets")
	}
	if err := f.st.Unenv(sessB, []string{"P"}, false); !errors.Is(err, ErrUsage) {
		t.Fatalf("B unenv of A's name: %v", err)
	}
	n := f.approvals()
	if _, err := f.st.Search(ctx, sessB, "", ""); err != nil {
		t.Fatal(err)
	}
	if f.approvals() != n+1 {
		t.Fatal("session B used A's search grant")
	}
	if len(f.st.Secrets(sessA)) != 1 {
		t.Fatal("A lost its secret")
	}
}

func TestDropDeadSessions(t *testing.T) {
	f := setup(t, config.Defaults())
	ctx := context.Background()
	for _, s := range []session.Session{sessA, sessB} {
		if _, err := f.st.Env(ctx, s, EnvRequest{Bindings: []run.Binding{b("P", ghUUID, "password")}}); err != nil {
			t.Fatal(err)
		}
	}
	a := f.st.sessions[sessA.Key].secrets["P"].value
	var seen []string
	f.st.DropDead(func(s session.Session) bool { seen = append(seen, s.Key); return s.Key != sessA.Key })
	if len(seen) != 2 {
		t.Fatalf("alive called for %v", seen)
	}
	if len(f.st.Secrets(sessA)) != 0 || len(f.st.Secrets(sessB)) != 1 {
		t.Fatal("wrong session dropped")
	}
	if strings.Trim(string(a), "\x00") != "" {
		t.Fatal("dropped value not zeroed")
	}
	f.st.DropDead(func(session.Session) bool { return false })
	if !f.st.Empty() {
		t.Fatal("not empty after dropping all")
	}
}

func TestSkipApproval(t *testing.T) {
	cfg := config.Defaults()
	cfg.SkipApproval = true
	f := setup(t, cfg)
	f.ap.Err = approve.ErrDenied
	ctx := context.Background()
	if _, err := f.st.Search(ctx, sessA, "", "git"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Env(ctx, sessA, EnvRequest{Bindings: []run.Binding{b("P", ghUUID, "password")}}); err != nil {
		t.Fatal(err)
	}
	if f.approvals() != 0 {
		t.Fatal("approver called despite SkipApproval")
	}
}

type deadlineApprover struct{ left time.Duration }

func (d *deadlineApprover) Approve(ctx context.Context, _ approve.Request) error {
	dl, ok := ctx.Deadline()
	if !ok {
		return errors.New("no deadline")
	}
	d.left = time.Until(dl)
	return nil
}

func TestApprovalTimeout(t *testing.T) {
	ap := &deadlineApprover{}
	st := NewState(newKP(), ap, config.Defaults(), time.Now)
	if _, err := st.Search(context.Background(), sessA, "", ""); err != nil {
		t.Fatal(err)
	}
	if ap.left <= 59*time.Second || ap.left > 60*time.Second {
		t.Fatalf("approval deadline in %v", ap.left)
	}
}

func TestConcurrent(t *testing.T) {
	f := setup(t, config.Defaults())
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := []session.Session{sessA, sessB}[i%2]
			for j := range 50 {
				name := fmt.Sprintf("N%d", j%5)
				if _, err := f.st.Env(ctx, s, EnvRequest{Bindings: []run.Binding{b(name, ghUUID, "password")}}); err != nil {
					t.Error(err)
					return
				}
				for _, sec := range f.st.Secrets(s) {
					if string(sec.Value) != "gh-secret-pw" {
						t.Errorf("corrupted value for %s (len %d)", sec.Name, len(sec.Value))
					}
				}
				f.st.List(s)
				f.st.Sweep()
				f.clk.add(time.Second)
				_, _ = f.st.Search(ctx, s, "", "git")
				f.st.DropDead(func(session.Session) bool { return true })
				f.st.Empty()
			}
		}()
	}
	wg.Wait()
}

func TestTooLongMessage(t *testing.T) {
	f := setup(t, config.Defaults())
	var many []run.Binding
	for i := range 8 {
		many = append(many, b(fmt.Sprintf("N%d_%s", i, strings.Repeat("Z", 60)), ghUUID, "password"))
	}
	_, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: many})
	want := fmt.Sprintf("would exceed %d characters or %d lines", approve.MaxMessageRunes, approve.MaxPromptLines)
	if !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "--reason") {
		t.Fatalf("err = %v, want it to contain %q", err, want)
	}
}

// gateApprover blocks every Approve until release is closed.
type gateApprover struct {
	entered chan struct{}
	release chan struct{}
	mu      sync.Mutex
	n       int
}

func (g *gateApprover) Approve(ctx context.Context, _ approve.Request) error {
	g.mu.Lock()
	g.n++
	g.mu.Unlock()
	g.entered <- struct{}{}
	<-g.release
	return nil
}

func TestSearchRechecksGrantAfterWaiting(t *testing.T) {
	g := &gateApprover{entered: make(chan struct{}, 2), release: make(chan struct{})}
	st := NewState(newKP(), g, config.Defaults(), nil)
	ctx := context.Background()
	errs := make(chan error, 2)
	go func() { _, err := st.Search(ctx, sessA, "", ""); errs <- err }()
	<-g.entered // first search holds the prompt slot
	go func() { _, err := st.Search(ctx, sessA, "", ""); errs <- err }()
	time.Sleep(50 * time.Millisecond) // second search passes its first grant check and waits for the slot
	close(g.release)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if g.n != 1 {
		t.Fatalf("prompts = %d, want 1", g.n)
	}
}

func TestRefsNormalised(t *testing.T) {
	f := setup(t, config.Defaults())
	req := EnvRequest{Bindings: []run.Binding{
		b("A", strings.ToUpper(ghUUID), "password"), b("B", ghUUID, "username"),
		b("C", "/Internet/GitHub", "password"), b("D", "Internet/GitHub", "username"),
	}}
	if _, err := f.st.Env(context.Background(), sessA, req); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.kp.loginCalls, ","); got != ghUUID+",Internet/GitHub" {
		t.Fatalf("Logins calls = %s", got)
	}
	if items := f.ap.Got[0].Items; len(items) != 2 || len(items[0].Fields) != 2 || len(items[1].Fields) != 2 || items[1].Label != "Internet/GitHub" {
		t.Fatalf("items = %+v", items)
	}
	// A path of only slashes is empty.
	if _, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("E", "//", "password")}}); !errors.Is(err, ErrUsage) {
		t.Fatalf("err = %v, want ErrUsage", err)
	}
}

func TestGrantExpiry(t *testing.T) {
	f := setup(t, config.Defaults())
	if !f.st.GrantExpiry(sessA).IsZero() {
		t.Fatal("grant before search")
	}
	if _, err := f.st.Search(context.Background(), sessA, "", ""); err != nil {
		t.Fatal(err)
	}
	if got, want := f.st.GrantExpiry(sessA), f.clk.now().Add(5*time.Minute); !got.Equal(want) {
		t.Fatalf("GrantExpiry = %v, want %v", got, want)
	}
	f.clk.add(5 * time.Minute)
	if !f.st.GrantExpiry(sessA).IsZero() {
		t.Fatal("grant after expiry")
	}
}

// TestApproveCovered: when another request already covered this one, no
// prompt is shown and the caller is told so (it must not store a grant).
func TestApproveCovered(t *testing.T) {
	f := setup(t, config.Defaults())
	r := approve.Request{Kind: approve.KindSearch, Origin: "x", TTL: time.Minute}
	covered, err := f.st.approve(context.Background(), r, func() bool { return true })
	if err != nil || !covered || f.approvals() != 0 {
		t.Fatalf("covered = %v, err = %v, approvals = %d", covered, err, f.approvals())
	}
	covered, err = f.st.approve(context.Background(), r, func() bool { return false })
	if err != nil || covered || f.approvals() != 1 {
		t.Fatalf("covered = %v, err = %v, approvals = %d", covered, err, f.approvals())
	}
}

// TestPathRefInjection: KeePassXC matches by-path refs with endsWith, so
// "X/by-path/Banking/Admin" would fetch Banking/Admin while the prompt shows
// the padded string. Such refs are usage errors before any prompt (C1).
func TestPathRefInjection(t *testing.T) {
	for _, ref := range []string{
		"Harmless/" + strings.Repeat("x", 30) + "/by-path/Internet/GitHub",
		"X/by-uuid/" + ghUUID,
		"keepassxc://by-path/Internet/GitHub",
		"X/BY-PATH/Internet/GitHub",
		"KeePassXC:Internet/GitHub",
	} {
		f := setup(t, config.Defaults())
		_, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("P", ref, "password")}})
		if !errors.Is(err, ErrUsage) || f.approvals() != 0 || len(f.kp.loginCalls) != 0 || f.kp.metaCalls != 0 {
			t.Fatalf("%q: err=%v approvals=%d logins=%d", ref, err, f.approvals(), len(f.kp.loginCalls))
		}
	}
}

// TestLongPathRejected: a path label is never cut, so the prompt cannot hide
// its end (the title).
func TestLongPathRejected(t *testing.T) {
	f := setup(t, config.Defaults())
	long := strings.Repeat("g", approve.MaxLabel-len("/GitHub")+1) + "/GitHub" // one rune over
	_, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("P", long, "password")}})
	if !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "entry path too long for the approval prompt; use the entry's UUID from 'akpxc search'") || f.approvals() != 0 {
		t.Fatalf("err=%v approvals=%d", err, f.approvals())
	}
	f.kp.entries[long[1:]] = map[string]string{"password": "x"}
	if _, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("P", long[1:], "password")}}); err != nil {
		t.Fatalf("path of exactly %d runes: %v", approve.MaxLabel, err)
	}
	if l := f.ap.Got[0].Items[0].Label; l != long[1:] {
		t.Fatalf("label = %q", l)
	}
}

// TestWrongEntryReturned: the reply must be the entry the user approved.
func TestWrongEntryReturned(t *testing.T) {
	for name, c := range map[string]struct {
		ref      string
		impostor kpxc.Entry
	}{
		"path title":  {"Internet/GitHub", kpxc.Entry{UUID: awsUUID, Title: "Admin", Group: "Internet"}},
		"path group":  {"Internet/GitHub", kpxc.Entry{UUID: awsUUID, Title: "GitHub", Group: "Banking"}},
		"uuid":        {ghUUID, kpxc.Entry{UUID: awsUUID, Title: "GitHub", Group: "Internet"}},
		"root title":  {"GitHub", kpxc.Entry{UUID: awsUUID, Title: "Admin"}},
		"empty title": {"Internet/GitHub", kpxc.Entry{UUID: awsUUID, Group: "Internet"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, config.Defaults())
			f.kp.entries["GitHub"] = f.kp.entries[ghUUID]
			f.kp.impostor = &c.impostor
			_, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("U", ghUUID, "username"), b("P", c.ref, "password")}})
			if err == nil || !strings.Contains(err.Error(), "KeePassXC returned a different entry than requested; nothing was stored") {
				t.Fatalf("err = %v", err)
			}
			if r := errResp(err); r.Exit != 1 {
				t.Fatalf("exit = %d", r.Exit)
			}
			if !f.st.Empty() || f.kp.notZeroed() != 0 {
				t.Fatalf("stored or not zeroed: empty=%v notZeroed=%d", f.st.Empty(), f.kp.notZeroed())
			}
		})
	}
	// Titles and groups may contain "/": the reply only has to fit the ref.
	f := setup(t, config.Defaults())
	f.kp.entries["Work/CI/a/b"] = map[string]string{"password": "x"}
	f.kp.impostor = &kpxc.Entry{Title: "a/b", Group: "CI"}
	if _, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("P", "Work/CI/a/b", "password")}}); err != nil {
		t.Fatalf("slash in title: %v", err)
	}
}

// TestNotReadyNoPrompt: a locked, closed or unconnected KeePassXC fails
// before the approval prompt, so the user never approves a request that
// cannot be served (D29).
// An entry without URL crashes KeePassXC 2.8.0 (keepassxc#13865). Env denies
// it before the prompt when the agent could know that anyway: a UUID ref
// (from search, which shows the URL host) or a session with a search grant.
// A path without a grant is denied after approval, in kpxc.Logins (D39).
func TestEnvDeniesEntryWithoutURL(t *testing.T) {
	const tokenUUID = "22222222222222222222222222222222"
	f := setup(t, config.Defaults())
	f.kp.metas = append(f.kp.metas, kpxc.EntryMeta{UUID: tokenUUID, Title: "Token"})
	f.kp.entries["Infra/Token"] = map[string]string{"password": "tok"}
	env := func(ref string) error {
		_, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("T", ref, "password")}})
		return err
	}
	var nu *kpxc.NoURLError
	if err := env(tokenUUID); !errors.As(err, &nu) || nu.Title != "Token" || f.approvals() != 0 || len(f.kp.loginCalls) != 0 {
		t.Fatalf("UUID: err = %v, approvals = %d, Logins calls = %d", err, f.approvals(), len(f.kp.loginCalls))
	}
	if r := errResp(nu); r.Exit != 1 || !strings.Contains(r.Error, "https://github.com/keepassxreboot/keepassxc/issues/13865") {
		t.Fatalf("errResp = %d %q", r.Exit, r.Error)
	}
	// A path without a search grant still gets the prompt.
	if err := env("Infra/Token"); err != nil || f.approvals() != 1 {
		t.Fatalf("path without grant: err = %v, approvals = %d", err, f.approvals())
	}
	// With a grant the agent can list titles anyway: no prompt.
	if _, err := f.st.Search(context.Background(), sessA, "", ""); err != nil {
		t.Fatal(err)
	}
	n := f.approvals()
	if err := env("Infra/Token"); !errors.As(err, &nu) || f.approvals() != n {
		t.Fatalf("path with grant: err = %v, approvals %d -> %d", err, n, f.approvals())
	}
}

func TestNotReadyNoPrompt(t *testing.T) {
	for _, kerr := range []error{kpxc.ErrLocked, kpxc.ErrNotRunning, kpxc.ErrNotAssociated} {
		f := setup(t, config.Defaults())
		f.kp.readyErr = kerr
		_, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("P", ghUUID, "password")}})
		if !errors.Is(err, kerr) || errResp(err).Exit != 4 {
			t.Fatalf("env with %v: err = %v", kerr, err)
		}
		if f.approvals() != 0 || len(f.kp.loginCalls) != 0 || !f.st.Empty() {
			t.Fatalf("env with %v: approvals=%d logins=%d", kerr, f.approvals(), len(f.kp.loginCalls))
		}

		f = setup(t, config.Defaults())
		f.kp.metasErr = kerr
		if _, err := f.st.Search(context.Background(), sessA, "", "git"); !errors.Is(err, kerr) || f.approvals() != 0 || !f.st.Empty() {
			t.Fatalf("search with %v: err = %v, approvals = %d", kerr, err, f.approvals())
		}
	}
	// Searching disabled in KeePassXC: no prompt for a search that cannot work.
	f := setup(t, config.Defaults())
	f.kp.metasErr = kpxc.ErrEntriesDisabled
	if _, err := f.st.Search(context.Background(), sessA, "", "git"); !errors.Is(err, kpxc.ErrEntriesDisabled) || f.approvals() != 0 {
		t.Fatalf("search disabled: err = %v, approvals = %d", err, f.approvals())
	}
	// Env needs the entry list too (D39), so it fails before the prompt.
	if _, err := f.st.Env(context.Background(), sessA, EnvRequest{Bindings: []run.Binding{b("P", "Internet/GitHub", "password")}}); !errors.Is(err, kpxc.ErrEntriesDisabled) || errResp(err).Exit != 4 || f.approvals() != 0 {
		t.Fatalf("env with search disabled: err = %v, approvals = %d", err, f.approvals())
	}
}

// Search results carry only the URL's host, and the query matches only the
// host: a URL with userinfo must not answer substring probes (minor 1).
func TestSearchSafeURL(t *testing.T) {
	f := setup(t, config.Defaults())
	f.kp.metas = append(f.kp.metas, kpxc.EntryMeta{UUID: "22222222222222222222222222222222", Title: "Router", URL: "https://admin:hunter2@router.example/x"})
	got, err := f.st.Search(context.Background(), sessA, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var urls []string
	for _, m := range got {
		urls = append(urls, m.URL)
	}
	if strings.Join(urls, "|") != "github.com|console.aws.amazon.com|bank.example|" {
		t.Fatalf("urls = %q", urls)
	}
	for _, q := range []string{"hunter2", "admin:", "/login"} {
		if got, err := f.st.Search(context.Background(), sessA, "", q); err != nil || len(got) != 0 {
			t.Fatalf("query %q matched %d entries, %v", q, len(got), err)
		}
	}
}
