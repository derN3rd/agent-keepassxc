package kpxc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"
)

// Errors returned by the actions below. KeePassXC error replies are wrapped,
// so errors.As still finds the *ProtocolError.
var (
	ErrLocked           = errors.New("kpxc: KeePassXC database is locked")              // code 1
	ErrNotAssociated    = errors.New("kpxc: not connected to the KeePassXC database")   // code 8
	ErrDeniedOrNotFound = errors.New("kpxc: entry denied or not found")                 // code 15, or count 0 after Deny
	ErrEntriesDisabled  = errors.New("kpxc: KeePassXC does not allow listing entries")  // code 19
	ErrNotRunning       = errors.New("kpxc: KeePassXC is not running or not reachable") // dial failure
	ErrNotInActiveDB    = fmt.Errorf("%w: not in the active database's entry list", ErrDeniedOrNotFound)
)

// NoURLError says ref may select an entry without a URL. KeePassXC 2.8
// crashes when get-logins returns such an entry (null dereference in
// BrowserService::sortPriority, keepassxreboot/keepassxc#13865), so Logins
// does not ask for it (D39). For a
// path, Title may belong to an entry in another group: the entry list has
// no groups.
type NoURLError struct{ Title string }

func (e *NoURLError) Error() string { return fmt.Sprintf("kpxc: entry %q has no URL", e.Title) }

// Association is a connection to one KeePassXC database. IDKey is the public
// identification key; KeePassXC checks only that (docs/design.md §4.3).
type Association struct {
	Name, ID string // both the name the user typed in KeePassXC
	IDKey    []byte
	DBHash   string
	Created  time.Time
}

// EntryMeta is what get-database-entries returns per entry. It holds no secrets.
type EntryMeta struct{ UUID, Title, URL string }

// Entry is one entry from get-logins. Fields has "username", "password",
// "totp" (only if configured) and every "KPH: X" attribute as "X".
// The caller owns the values and should zero them when done.
type Entry struct {
	UUID, Title, Group string
	Fields             map[string][]byte
}

func mapErr(err error) error {
	var pe *ProtocolError
	if !errors.As(err, &pe) {
		return err
	}
	if s, ok := map[int]error{1: ErrLocked, 8: ErrNotAssociated, 15: ErrDeniedOrNotFound, 19: ErrEntriesDisabled}[pe.Code]; ok {
		return fmt.Errorf("%w (%w)", s, pe)
	}
	return pe
}

// Associate asks KeePassXC to connect this client; KeePassXC shows its dialog.
func (c *Conn) Associate(ctx context.Context) (Association, error) {
	idPub, idPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return Association{}, fmt.Errorf("kpxc: generate identification key: %w", err)
	}
	clear(idPriv[:]) // KeePassXC never checks it
	r, err := c.Request(ctx, "associate", map[string]any{"key": b64(c.pub[:]), "idKey": b64(idPub[:])})
	if err != nil {
		return Association{}, mapErr(err)
	}
	id, _ := r["id"].(string)
	hash, _ := r["hash"].(string)
	if id == "" {
		return Association{}, errors.New("kpxc: associate reply has no id")
	}
	c.associated = true
	return Association{Name: id, ID: id, IDKey: idPub[:], DBHash: hash, Created: time.Now()}, nil
}

// TestAssociate checks a and, on success, associates this connection.
func (c *Conn) TestAssociate(ctx context.Context, a Association) error {
	if _, err := c.Request(ctx, "test-associate", assocKey(a)); err != nil {
		return mapErr(err)
	}
	c.associated = true
	return nil
}

func assocKey(a Association) map[string]any { return map[string]any{"id": a.ID, "key": b64(a.IDKey)} }

// ensureAssociated runs test-associate with each association until one
// succeeds, once per connection (KeePassXC answers error 8 otherwise).
func (c *Conn) ensureAssociated(ctx context.Context, assocs []Association) error {
	if c.associated {
		return nil
	}
	err := ErrNotAssociated
	for _, a := range assocs {
		if err = c.TestAssociate(ctx, a); !errors.Is(err, ErrNotAssociated) {
			return err
		}
	}
	return err
}

// Ready runs test-associate with each association until one succeeds,
// ignoring the cached state, so it sees a database locked since the last
// request. With unlock, a locked database also gets the unlock window.
// It never sends get-logins.
func (c *Conn) Ready(ctx context.Context, assocs []Association, unlock bool) error {
	c.associated = false
	err := c.ensureAssociated(ctx, assocs)
	if unlock && errors.Is(err, ErrLocked) {
		c.triggerUnlock(ctx, assocs)
	}
	return err
}

// unlockEvery limits the unlock window to one per connection in this
// time, so a polling agent cannot keep raising it.
const unlockEvery = 10 * time.Second

// triggerUnlock sends one test-associate with the outer "triggerUnlock", so
// KeePassXC shows its unlock window (the reply is error 1 anyway).
func (c *Conn) triggerUnlock(ctx context.Context, assocs []Association) {
	if len(assocs) == 0 || !c.unlockAt.IsZero() && time.Since(c.unlockAt) < unlockEvery {
		return
	}
	c.unlockAt = time.Now()
	_, _ = c.RequestOuter(ctx, "test-associate", assocKey(assocs[0]), map[string]any{"triggerUnlock": "true"})
}

// request runs action after ensureAssociated. If KeePassXC answers error 8
// although the association was cached, it tests again and retries once.
// On a locked database it asks for the unlock window (triggerUnlock), then
// returns ErrLocked.
func (c *Conn) request(ctx context.Context, assocs []Association, action string, payload map[string]any) (map[string]any, error) {
	var r map[string]any
	var err error
	for {
		cached := c.associated
		if err = c.ensureAssociated(ctx, assocs); err == nil {
			r, err = c.Request(ctx, action, payload)
			err = mapErr(err)
		}
		if !cached || !errors.Is(err, ErrNotAssociated) {
			break
		}
		c.associated = false // KeePassXC forgot this connection; the retry is not cached
	}
	if errors.Is(err, ErrLocked) || errors.Is(err, ErrNotAssociated) {
		c.associated = false // test again next time
	}
	if errors.Is(err, ErrLocked) {
		c.triggerUnlock(ctx, assocs)
	}
	return r, err
}

// DatabaseEntries lists title, UUID and URL of every entry in the active
// database. It returns no secrets and shows no KeePassXC dialog.
func (c *Conn) DatabaseEntries(ctx context.Context, assocs []Association) ([]EntryMeta, error) {
	r, err := c.request(ctx, assocs, "get-database-entries", nil)
	if err != nil {
		return nil, err
	}
	return parseMetas(r), nil
}

// parseMetas skips list items that are not objects or have no uuid.
func parseMetas(r map[string]any) []EntryMeta {
	list, _ := r["entries"].([]any)
	metas := make([]EntryMeta, 0, len(list))
	for _, v := range list {
		if m, _ := v.(map[string]any); str(m["uuid"]) != "" {
			metas = append(metas, EntryMeta{UUID: str(m["uuid"]), Title: str(m["title"]), URL: str(m["url"])})
		}
	}
	return metas
}

// Logins returns the one entry that ref (a 32-hex UUID or a group path plus
// title) selects. KeePassXC may show its access dialog. It first checks the
// entry list and fails without get-logins unless every entry ref may select
// has a URL (D39), so it needs get-database-entries enabled.
func (c *Conn) Logins(ctx context.Context, ref string, assocs []Association) (Entry, error) {
	url, err := refURL(ref)
	if err != nil {
		return Entry{}, err
	}
	metas, err := c.DatabaseEntries(ctx, assocs)
	if err != nil {
		return Entry{}, err
	}
	if err := CheckURL(ref, metas); err != nil {
		return Entry{}, err
	}
	keys := make([]any, len(assocs))
	for i, a := range assocs {
		keys[i] = assocKey(a)
	}
	r, err := c.request(ctx, assocs, "get-logins", map[string]any{"url": url, "keys": keys})
	if err != nil {
		return Entry{}, err
	}
	return parseEntry(r)
}

// CheckURL fails unless ref selects an entry in metas and every entry it
// may select has a URL. A UUID selects one entry. The list has no groups, so
// a path counts every entry whose title ends it.
// ponytail: only the active database is listed; with "Search in all opened
// databases" an entry with the same UUID or path in another open database
// is not checked.
func CheckURL(ref string, metas []EntryMeta) error {
	uuid := isUUID(ref)
	p := strings.TrimLeft(ref, "/")
	found := false
	for _, m := range metas {
		if uuid && !strings.EqualFold(m.UUID, ref) || !uuid && p != m.Title && !strings.HasSuffix(p, "/"+m.Title) {
			continue
		}
		if m.URL == "" {
			return &NoURLError{Title: m.Title}
		}
		found = true
	}
	if !found {
		return ErrNotInActiveDB
	}
	return nil
}

func isUUID(ref string) bool {
	_, err := hex.DecodeString(ref)
	return err == nil && len(ref) == 32
}

// refURL turns an entry reference into KeePassXC's selector URL.
func refURL(ref string) (string, error) {
	if isUUID(ref) {
		return "keepassxc://by-uuid/" + strings.ToLower(ref), nil
	}
	// ponytail: not URL-escaped, KeePassXC compares the raw path (spike verified).
	p := strings.TrimLeft(ref, "/")
	if p == "" {
		return "", errors.New("kpxc: empty entry reference")
	}
	return "keepassxc://by-path/" + p, nil
}

// parseEntry copies the single entry of a get-logins reply into fresh byte
// slices. Everything else in the reply is dropped.
func parseEntry(r map[string]any) (Entry, error) {
	list, _ := r["entries"].([]any)
	if len(list) == 0 || r["count"] == 0.0 {
		return Entry{}, ErrDeniedOrNotFound
	}
	if len(list) > 1 {
		return Entry{}, errors.New("kpxc: reference matched more than one entry")
	}
	m, _ := list[0].(map[string]any)
	e := Entry{UUID: str(m["uuid"]), Title: str(m["name"]), Group: str(m["group"]), Fields: map[string][]byte{}}
	sf, _ := m["stringFields"].([]any)
	for _, f := range sf {
		kv, _ := f.(map[string]any)
		for k, v := range kv {
			// "KPH: password" must not shadow the real password.
			name, ok := strings.CutPrefix(k, "KPH: ")
			if ok && name != "" && name != "username" && name != "password" && name != "totp" {
				e.Fields[name] = []byte(str(v))
			}
		}
	}
	e.Fields["username"] = []byte(str(m["login"]))
	e.Fields["password"] = []byte(str(m["password"]))
	if t := str(m["totp"]); t != "" {
		e.Fields["totp"] = []byte(t)
	}
	return e, nil
}

func str(v any) string {
	s, _ := v.(string)
	return s
}
