// Package daemon holds the per-user daemon: in memory only, each agent
// session's search grant and approved secrets with their expiry (design §5,
// §6.2, §6.3). It is the gate that asks for approval.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/derN3rd/agent-keepassxc/internal/approve"
	"github.com/derN3rd/agent-keepassxc/internal/config"
	"github.com/derN3rd/agent-keepassxc/internal/kpxc"
	"github.com/derN3rd/agent-keepassxc/internal/redact"
	"github.com/derN3rd/agent-keepassxc/internal/run"
	"github.com/derN3rd/agent-keepassxc/internal/session"
)

const (
	defaultTTL      = 5 * time.Minute
	totpTTL         = 30 * time.Second
	approvalTimeout = 60 * time.Second
)

// ErrUsage marks a request the agent got wrong (exit code 2). It is checked
// before any approval prompt or KeePassXC call.
var ErrUsage = errors.New("usage error")

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// KeePass is what the State needs from KeePassXC.
type KeePass interface {
	// Ready checks with a fresh test-associate that KeePassXC is running,
	// unlocked and connected; nil if it cannot tell quickly (busy).
	Ready(ctx context.Context) error
	DatabaseEntries(ctx context.Context) ([]kpxc.EntryMeta, error)
	Logins(ctx context.Context, ref string) (kpxc.Entry, error)
}

// EnvRequest asks to bind entry fields to env names.
type EnvRequest struct {
	Bindings    []run.Binding
	TTL         time.Duration // 0 means 5m
	Reason, Cwd string
}

// Active describes one stored secret. It never holds the value.
type Active struct {
	Name, Field string
	ExpiresAt   time.Time
}

// MissingFieldError says an entry lacks a requested field. Available lists
// field names only, never values.
type MissingFieldError struct {
	Ref, Field string
	Available  []string
}

func (e *MissingFieldError) Error() string {
	return fmt.Sprintf("entry %s has no field %q; available: %s", e.Ref, e.Field, strings.Join(e.Available, ", "))
}

type secret struct {
	field string
	value []byte
	exp   time.Time
}

type sessState struct {
	sess    session.Session
	grant   time.Time // search allowed before this
	secrets map[string]*secret
}

// State is safe for concurrent use.
type State struct {
	kp  KeePass
	ap  approve.Approver
	cfg config.Admin
	now func() time.Time

	warnings []string // admin config warnings, for status
	lang     string   // prompt language (approve.UserLang); "" in tests means English

	prompt chan struct{} // one OS prompt at a time, across sessions

	mu       sync.Mutex // guards sessions; never held during approval or KeePassXC calls
	sessions map[string]*sessState
}

// NewState returns an empty State. now defaults to time.Now.
func NewState(kp KeePass, ap approve.Approver, cfg config.Admin, now func() time.Time) *State {
	if now == nil {
		now = time.Now
	}
	return &State{kp: kp, ap: ap, cfg: cfg, now: now, prompt: make(chan struct{}, 1), sessions: map[string]*sessState{}}
}

// approve asks the user unless the admin config skips approval. Prompts are
// serialized; each gets 60 seconds. If done is not nil and reports true once
// the prompt slot is free, another request already covered this one: no
// prompt is shown and covered is true, so the caller must not store a new
// grant.
func (st *State) approve(ctx context.Context, r approve.Request, done func() bool) (covered bool, err error) {
	if st.cfg.SkipApproval {
		return false, nil
	}
	select {
	case st.prompt <- struct{}{}:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	defer func() { <-st.prompt }()
	if done != nil && done() {
		return true, nil
	}
	ctx, cancel := context.WithTimeout(ctx, approvalTimeout)
	defer cancel()
	return false, st.ap.Approve(ctx, r)
}

// Search returns entries whose title or URL host contains query
// (case-insensitive; "" matches all), with the URL cut to its host. Without a live search grant it asks for approval first.
// It lists the entries before the prompt, so a locked KeePassXC or one with
// searching disabled fails without a prompt (D29); the list is returned
// only after approval.
func (st *State) Search(ctx context.Context, s session.Session, cwd, query string) ([]kpxc.EntryMeta, error) {
	metas, err := st.kp.DatabaseEntries(ctx)
	if err != nil {
		return nil, err
	}
	if !st.hasGrant(s) {
		r := approve.Request{Kind: approve.KindSearch, Origin: s.Origin(cwd), TTL: st.cfg.SearchGrant, Lang: st.lang}
		covered, err := st.approve(ctx, r, func() bool { return st.hasGrant(s) })
		if err != nil {
			return nil, err
		}
		// Only an approval in this call starts a grant; one granted while
		// this request waited for the prompt slot is neither extended nor
		// renewed, even if it has expired since.
		if !covered {
			st.mu.Lock()
			st.get(s).grant = st.now().Add(st.cfg.SearchGrant)
			st.mu.Unlock()
		}
	}
	// Only the host leaves the daemon or is matched: a URL may carry a
	// username or password, which a query could otherwise probe.
	q := strings.ToLower(query)
	out := metas[:0]
	for _, m := range metas {
		m.URL = approve.SafeURL(m.URL)
		if strings.Contains(strings.ToLower(m.Title), q) || strings.Contains(strings.ToLower(m.URL), q) {
			out = append(out, m)
		}
	}
	return out, nil
}

func (st *State) hasGrant(s session.Session) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	ss := st.sweepSession(s.Key)
	return ss != nil && st.now().Before(ss.grant)
}

// Env validates req, asks for one approval covering every binding, fetches
// each distinct entry once, and stores only the requested fields. It stores
// all bindings or none.
func (st *State) Env(ctx context.Context, s session.Session, req EnvRequest) ([]Active, error) {
	req.Bindings = slices.Clone(req.Bindings)
	for i := range req.Bindings {
		req.Bindings[i].Ref = normRef(req.Bindings[i].Ref)
	}
	ttl, err := st.validate(req)
	if err != nil {
		return nil, err
	}
	// No prompt for a request KeePassXC cannot serve (D29). A lock during
	// the prompt still fails in fetch. Logins needs the entry list (D39).
	if err := st.kp.Ready(ctx); err != nil {
		return nil, err
	}
	metas, err := st.kp.DatabaseEntries(ctx)
	if err != nil {
		return nil, err
	}
	labels := make(map[string]string, len(metas)) // lower-case UUID -> prompt label
	for _, m := range metas {
		labels[strings.ToLower(m.UUID)] = approve.EntryLabel(m.Title, m.URL)
	}

	// Group bindings by ref, in first-seen order.
	var refs []string
	byRef := map[string][]run.Binding{}
	totp := false
	for _, b := range req.Bindings {
		if _, seen := byRef[b.Ref]; !seen {
			refs = append(refs, b.Ref)
		}
		byRef[b.Ref] = append(byRef[b.Ref], b)
		totp = totp || b.Field == "totp"
	}

	// Deny an entry without URL before the prompt where the agent could
	// know it anyway: a UUID comes from search, which shows the URL host,
	// and a search grant lists every title. Other paths are checked after
	// approval, in kpxc.Logins (D39).
	grant := st.hasGrant(s)
	for _, ref := range refs {
		var nu *kpxc.NoURLError
		if err := kpxc.CheckURL(ref, metas); (uuidRe.MatchString(ref) || grant) && errors.As(err, &nu) {
			return nil, err
		}
	}

	r := approve.Request{Kind: approve.KindRead, Origin: s.Origin(req.Cwd), TTL: ttl, TOTP: totp, Reason: req.Reason, Lang: st.lang}
	for _, ref := range refs {
		it := approve.Item{Label: ref}
		if l, ok := labels[strings.ToLower(ref)]; ok && uuidRe.MatchString(ref) {
			it.Label = l
		}
		for _, b := range byRef[ref] {
			it.Fields = append(it.Fields, approve.FieldBinding{Field: b.Field, Name: b.Name})
		}
		r.Items = append(r.Items, it)
	}
	if err := approve.Validate(r); err != nil {
		if errors.Is(err, approve.ErrTooLong) {
			return nil, fmt.Errorf("%w: the approval prompt would exceed %d characters or %d lines; request fewer entries or fields per call, or shorten --reason", ErrUsage, approve.MaxMessageRunes, approve.MaxPromptLines)
		}
		return nil, err
	}

	if _, err := st.approve(ctx, r, nil); err != nil {
		return nil, err
	}
	approved := st.now() // the TTL is absolute from approval

	vals, err := st.fetch(ctx, refs, byRef)
	if err != nil {
		return nil, err
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	ss := st.get(s)
	out := make([]Active, 0, len(req.Bindings))
	for _, b := range req.Bindings {
		exp := approved.Add(ttl)
		if b.Field == "totp" {
			exp = approved.Add(min(ttl, totpTTL))
		}
		if old := ss.secrets[b.Name]; old != nil {
			clear(old.value)
		}
		ss.secrets[b.Name] = &secret{field: b.Field, value: vals[b.Name], exp: exp}
		out = append(out, Active{Name: b.Name, Field: b.Field, ExpiresAt: exp})
	}
	return out, nil
}

// normRef gives each entry one spelling, so that bindings to the same entry
// share one item and one KeePassXC call: a UUID in lower case, a path
// without leading slashes (KeePassXC paths have none).
func normRef(ref string) string {
	if uuidRe.MatchString(ref) {
		return strings.ToLower(ref)
	}
	return strings.TrimLeft(ref, "/")
}

// validate checks everything that needs no prompt or KeePassXC call and
// returns the effective TTL.
func (st *State) validate(req EnvRequest) (time.Duration, error) {
	if len(req.Bindings) == 0 {
		return 0, fmt.Errorf("%w: no NAME=REF:FIELD given", ErrUsage)
	}
	seen := map[string]bool{}
	for _, b := range req.Bindings {
		if err := run.ValidateName(b.Name); err != nil {
			return 0, fmt.Errorf("%w: %w", ErrUsage, err)
		}
		if b.Ref == "" || b.Field == "" {
			return 0, fmt.Errorf("%w: %s: REF and FIELD must not be empty", ErrUsage, b.Name)
		}
		if r := strings.ToLower(b.Ref); strings.Contains(r, "keepassxc:") || strings.Contains(r, "by-path/") || strings.Contains(r, "by-uuid/") {
			// KeePassXC matches "by-path/"+path as a suffix: a padded ref
			// would fetch another entry than the prompt names (D28).
			return 0, fmt.Errorf("%w: %s: REF must be an entry UUID or a Group/Title path without \"keepassxc:\", \"by-path/\" or \"by-uuid/\"; ask the user for the entry path", ErrUsage, b.Name)
		}
		if !uuidRe.MatchString(b.Ref) && utf8.RuneCountInString(b.Ref) > approve.MaxLabel {
			// A path label is never cut: the cut would hide the title.
			return 0, fmt.Errorf("%w: %s: entry path too long for the approval prompt; use the entry's UUID from 'akpxc search'", ErrUsage, b.Name)
		}
		if seen[b.Name] {
			return 0, fmt.Errorf("%w: name %s given twice; use each name once", ErrUsage, b.Name)
		}
		seen[b.Name] = true
	}
	switch ttl := req.TTL; {
	case ttl < 0:
		return 0, fmt.Errorf("%w: TTL must not be negative", ErrUsage)
	case ttl == 0:
		return min(defaultTTL, st.cfg.MaxTTL), nil
	case ttl > st.cfg.MaxTTL:
		return 0, fmt.Errorf("%w: TTL %v exceeds the maximum of %v; use a shorter --ttl", ErrUsage, ttl, st.cfg.MaxTTL)
	default:
		return ttl, nil
	}
}

// fetch calls Logins once per ref and returns a copy of each requested
// value by env name. Every value KeePassXC returned is zeroed before fetch
// returns; on error, so are the copies made so far.
func (st *State) fetch(ctx context.Context, refs []string, byRef map[string][]run.Binding) (vals map[string][]byte, err error) {
	vals = map[string][]byte{}
	defer func() {
		if err != nil {
			for _, v := range vals {
				clear(v)
			}
			vals = nil
		}
	}()
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return vals, err
		}
		e, err := st.kp.Logins(ctx, ref)
		if err == nil {
			err = ctx.Err()
		}
		if err == nil && !sameEntry(ref, e) {
			err = errWrongEntry
		}
		for _, b := range byRef[ref] {
			if err != nil {
				break
			}
			v, ok := e.Fields[b.Field]
			if !ok {
				err = &MissingFieldError{Ref: ref, Field: b.Field, Available: fieldNames(e.Fields)}
				break
			}
			vals[b.Name] = slices.Clone(v)
		}
		for _, v := range e.Fields { // invariant 7: drop everything else at once
			clear(v)
		}
		if err != nil {
			return vals, err
		}
	}
	return vals, nil
}

var errWrongEntry = errors.New("KeePassXC returned a different entry than requested; nothing was stored; tell the user")

// sameEntry reports whether e is the entry ref names (D28): the UUID, or for
// a path the title as its end and the group name just before it. Titles and
// group names may themselves contain "/".
func sameEntry(ref string, e kpxc.Entry) bool {
	if uuidRe.MatchString(ref) {
		return strings.EqualFold(e.UUID, ref)
	}
	parent, ok := strings.CutSuffix(ref, e.Title)
	if !ok || e.Title == "" {
		return false
	}
	if parent == "" {
		return true // root group; KeePassXC names it as it likes
	}
	parent, ok = strings.CutSuffix(parent, "/")
	return ok && e.Group != "" && (parent == e.Group || strings.HasSuffix(parent, "/"+e.Group))
}

// fieldNames lists names only: username, password, totp, then custom
// attributes sorted.
func fieldNames(fields map[string][]byte) []string {
	var std, custom []string
	for _, n := range []string{"username", "password", "totp"} {
		if _, ok := fields[n]; ok {
			std = append(std, n)
		}
	}
	for n := range fields {
		if n != "username" && n != "password" && n != "totp" {
			custom = append(custom, n)
		}
	}
	sort.Strings(custom)
	return append(std, custom...)
}

// get returns s's state, creating it. Callers hold st.mu.
func (st *State) get(s session.Session) *sessState {
	ss := st.sessions[s.Key]
	if ss == nil {
		ss = &sessState{sess: s, secrets: map[string]*secret{}}
		st.sessions[s.Key] = ss
	}
	return ss
}

// sweepSession zeroes and removes key's expired secrets and grant, drops the
// session if nothing is left, and returns what remains (or nil). Callers hold
// st.mu.
func (st *State) sweepSession(key string) *sessState {
	ss := st.sessions[key]
	if ss == nil {
		return nil
	}
	now := st.now()
	for name, sec := range ss.secrets {
		if !now.Before(sec.exp) {
			clear(sec.value)
			delete(ss.secrets, name)
		}
	}
	if !now.Before(ss.grant) {
		ss.grant = time.Time{}
	}
	if len(ss.secrets) == 0 && ss.grant.IsZero() {
		delete(st.sessions, key)
		return nil
	}
	return ss
}

// Sweep zeroes and removes every expired secret and grant.
func (st *State) Sweep() {
	st.mu.Lock()
	defer st.mu.Unlock()
	for key := range st.sessions {
		st.sweepSession(key)
	}
}

// Unenv removes names from s, or everything with all. If any name is not
// active, it removes nothing and returns a usage error naming them.
func (st *State) Unenv(s session.Session, names []string, all bool) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	ss := st.sweepSession(s.Key)
	if all {
		if ss != nil {
			for _, sec := range ss.secrets {
				clear(sec.value)
			}
			ss.secrets = map[string]*secret{}
			st.sweepSession(s.Key)
		}
		return nil
	}
	if len(names) == 0 {
		return fmt.Errorf("%w: name the secrets to remove, or use --all", ErrUsage)
	}
	var unknown []string
	for _, n := range names {
		if ss == nil || ss.secrets[n] == nil {
			unknown = append(unknown, n)
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("%w: not set: %s; run akpxc env to list active names", ErrUsage, strings.Join(unknown, ", "))
	}
	for _, n := range names {
		if sec := ss.secrets[n]; sec != nil {
			clear(sec.value)
			delete(ss.secrets, n)
		}
	}
	st.sweepSession(s.Key)
	return nil
}

// List returns s's unexpired secrets, without values, sorted by name.
func (st *State) List(s session.Session) []Active {
	st.mu.Lock()
	defer st.mu.Unlock()
	var out []Active
	if ss := st.sweepSession(s.Key); ss != nil {
		for name, sec := range ss.secrets {
			out = append(out, Active{Name: name, Field: sec.field, ExpiresAt: sec.exp})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Secrets returns copies of s's unexpired values, sorted by name. The caller
// owns the copies and should zero them when done.
func (st *State) Secrets(s session.Session) []redact.Secret {
	st.mu.Lock()
	defer st.mu.Unlock()
	var out []redact.Secret
	if ss := st.sweepSession(s.Key); ss != nil {
		for name, sec := range ss.secrets {
			out = append(out, redact.Secret{Name: name, Value: slices.Clone(sec.value)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// DropDead removes, zeroing every value, each session for which alive is
// false. alive runs without the lock held.
func (st *State) DropDead(alive func(session.Session) bool) {
	st.mu.Lock()
	var all []session.Session
	for _, ss := range st.sessions {
		all = append(all, ss.sess)
	}
	st.mu.Unlock()
	for _, s := range all {
		if alive(s) {
			continue
		}
		// A session key never comes back to life (it includes the start
		// time), so dropping secrets stored since the snapshot is right.
		st.mu.Lock()
		if ss := st.sessions[s.Key]; ss != nil {
			for _, sec := range ss.secrets {
				clear(sec.value)
			}
			delete(st.sessions, s.Key)
		}
		st.mu.Unlock()
	}
}

// Empty reports whether no session holds a live grant or secret.
func (st *State) Empty() bool {
	st.Sweep()
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.sessions) == 0
}

// GrantExpiry returns when s's search grant ends, or the zero time if s has
// none.
func (st *State) GrantExpiry(s session.Session) time.Time {
	st.mu.Lock()
	defer st.mu.Unlock()
	if ss := st.sweepSession(s.Key); ss != nil {
		return ss.grant
	}
	return time.Time{}
}
