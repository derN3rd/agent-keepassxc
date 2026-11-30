// Package kpxctest is a fake KeePassXC browser-integration server for tests.
// It mirrors the KeePassXC 2.8.0 behaviour described in docs/design.md §4.3.
package kpxctest

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

// DBHash is the database hash the fake reports in every encrypted reply.
const DBHash = "5f1c0a3e9b7d2c4f6a8e0b1d3c5f7a9e2b4d6f8a0c1e3b5d7f9a2c4e6b8d0f1a"

// Entry is one entry of the fake database. Group is the group path below the
// root ("Internet/Sub"), empty for the root group. KPH keys are attribute names
// without the "KPH: " prefix.
type Entry struct {
	UUID, Title, URL, Group, Username, Password, TOTP string
	KPH                                               map[string]string
}

// Server is a fake KeePassXC listening on a temporary Unix socket.
// Set the knobs before sending the request they should affect.
type Server struct {
	Locked          bool // every encrypted request gets error 1
	DenyLogins      bool // get-logins succeeds with count 0, as after Deny
	EntriesDisabled bool // get-database-entries gets error 19
	CorruptNonce    bool // success replies use a wrong nonce
	Notify          bool // send a {"action":"database-locked"} broadcast before each reply

	path      string
	ln        net.Listener
	entries   []Entry
	pub, priv *[32]byte
	wg        sync.WaitGroup

	mu      sync.Mutex
	closed  bool
	conns   map[net.Conn]bool
	reqs    []string
	unlocks int
	epoch   int               // bumped by ForgetAssociations
	assocs  map[string]string // association id -> identification key (base64)
}

// New starts a fake server. It stops when the test ends.
func New(t testing.TB, entries []Entry) *Server {
	t.Helper()
	// ponytail: not t.TempDir, macOS limits socket paths to 104 bytes.
	dir, err := os.MkdirTemp("", "kp")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{path: path, ln: ln, entries: entries, pub: pub, priv: priv,
		conns: map[net.Conn]bool{}, assocs: map[string]string{}}
	s.wg.Add(1)
	go s.accept()
	t.Cleanup(func() {
		ln.Close()
		s.mu.Lock()
		s.closed = true
		for c := range s.conns {
			c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
		os.RemoveAll(dir)
	})
	return s
}

// Path returns the socket path.
func (s *Server) Path() string { return s.path }

// Requests returns the outer action of every request received, in order.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.reqs...)
}

// ForgetAssociations makes every open connection unassociated, as if
// KeePassXC dropped its per-connection state. Stored associations stay valid.
func (s *Server) ForgetAssociations() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.epoch++
}

// UnlockTriggers counts requests with "triggerUnlock":"true" in the outer object.
func (s *Server) UnlockTriggers() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unlocks
}

func (s *Server) accept() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			c.Close()
			return
		}
		s.conns[c] = true
		s.wg.Add(1)
		s.mu.Unlock()
		go s.serve(c)
	}
}

type request struct {
	Action        string `json:"action"`
	Message       string `json:"message"`
	Nonce         string `json:"nonce"`
	PublicKey     string `json:"publicKey"`
	TriggerUnlock string `json:"triggerUnlock"`
}

// connState is what KeePassXC keeps per connection.
type connState struct {
	client     *[32]byte
	associated bool
	epoch      int // Server.epoch when associated was set
}

func (s *Server) serve(c net.Conn) {
	defer s.wg.Done()
	defer c.Close()
	dec := json.NewDecoder(c)
	var st connState
	for {
		var r request
		if dec.Decode(&r) != nil {
			return
		}
		s.mu.Lock()
		s.reqs = append(s.reqs, r.Action)
		if r.TriggerUnlock == "true" {
			s.unlocks++
		}
		s.mu.Unlock()
		reply := s.handle(&st, r)
		if s.Notify && write(c, map[string]any{"action": "database-locked"}) != nil {
			return
		}
		if write(c, reply) != nil {
			return
		}
	}
}

func write(c net.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = c.Write(b)
	return err
}

var errText = map[int]string{
	1:  "Database not opened",
	3:  "Client public key not received",
	4:  "Cannot decrypt message",
	8:  "KeePassXC association failed, try again",
	9:  "Key change was not successful",
	12: "Incorrect action",
	14: "No URL provided",
	15: "No logins found",
	19: "Access to all entries is denied",
}

// errReply is unencrypted and carries no nonce, like KeePassXC's.
func errReply(action string, code int) map[string]any {
	return map[string]any{"action": action, "errorCode": fmt.Sprint(code), "error": errText[code]}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// increment adds one to n as a little-endian integer (libsodium sodium_increment).
func increment(n [24]byte) [24]byte {
	for i := range n {
		n[i]++
		if n[i] != 0 {
			break
		}
	}
	return n
}

func (s *Server) handle(st *connState, r request) map[string]any {
	var nonce [24]byte
	if raw, err := base64.StdEncoding.DecodeString(r.Nonce); err != nil || len(raw) != 24 {
		return errReply(r.Action, 4)
	} else {
		copy(nonce[:], raw)
	}
	rn := increment(nonce)
	if s.CorruptNonce {
		rn = increment(rn)
	}

	if r.Action == "change-public-keys" {
		k, err := base64.StdEncoding.DecodeString(r.PublicKey)
		if err != nil || len(k) != 32 {
			return errReply(r.Action, 9)
		}
		st.client = new([32]byte)
		copy(st.client[:], k)
		return map[string]any{"action": r.Action, "version": "2.8.0", "publicKey": b64(s.pub[:]),
			"nonce": b64(rn[:]), "success": "true"}
	}
	if st.client == nil {
		return errReply(r.Action, 3)
	}
	if s.Locked {
		return errReply(r.Action, 1)
	}
	s.mu.Lock()
	if st.epoch != s.epoch {
		st.associated = false
	}
	s.mu.Unlock()
	if (r.Action == "get-database-entries" || r.Action == "get-logins") && !st.associated {
		return errReply(r.Action, 8)
	}
	ct, err := base64.StdEncoding.DecodeString(r.Message)
	if err != nil {
		return errReply(r.Action, 4)
	}
	plain, ok := box.Open(nil, ct, &nonce, st.client, s.priv)
	var in map[string]any
	if !ok || json.Unmarshal(plain, &in) != nil {
		return errReply(r.Action, 4)
	}
	if in["action"] != r.Action {
		return errReply(r.Action, 12)
	}

	var out map[string]any
	code := 0
	switch r.Action {
	case "associate":
		out, code = s.associate(st, in)
	case "test-associate":
		out, code = s.testAssociate(in)
	case "get-database-entries":
		out, code = s.databaseEntries()
	case "get-logins":
		out, code = s.logins(in)
	default:
		code = 12
	}
	if code != 0 {
		return errReply(r.Action, code)
	}
	if r.Action == "associate" || r.Action == "test-associate" {
		st.associated = true
		s.mu.Lock()
		st.epoch = s.epoch
		s.mu.Unlock()
	}
	out["nonce"], out["success"], out["version"], out["hash"] = b64(rn[:]), "true", "2.8.0", DBHash
	b, _ := json.Marshal(out)
	return map[string]any{"action": r.Action, "message": b64(box.Seal(nil, b, &rn, st.client, s.priv)), "nonce": b64(rn[:])}
}

func (s *Server) associate(st *connState, in map[string]any) (map[string]any, int) {
	idKey, _ := in["idKey"].(string)
	if in["key"] != b64(st.client[:]) || idKey == "" {
		return nil, 8
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := fmt.Sprintf("akpxc-test-%d", len(s.assocs)+1)
	s.assocs[id] = idKey
	return map[string]any{"id": id}, 0
}

func (s *Server) known(id, key any) bool {
	i, _ := id.(string)
	k, _ := key.(string)
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.assocs[i]
	return ok && k != "" && v == k
}

func (s *Server) testAssociate(in map[string]any) (map[string]any, int) {
	if !s.known(in["id"], in["key"]) {
		return nil, 8
	}
	return map[string]any{"id": in["id"]}, 0
}

func (s *Server) databaseEntries() (map[string]any, int) {
	if s.EntriesDisabled {
		return nil, 19
	}
	list := []any{}
	for _, e := range s.entries {
		list = append(list, map[string]any{"title": e.Title, "url": e.URL, "uuid": e.UUID})
	}
	return map[string]any{"entries": list}, 0
}

func (s *Server) logins(in map[string]any) (map[string]any, int) {
	url, _ := in["url"].(string)
	if url == "" {
		return nil, 14
	}
	// KeePassXC searches only databases whose association is in keys.
	keys, _ := in["keys"].([]any)
	var id any
	for _, k := range keys {
		if m, ok := k.(map[string]any); ok && s.known(m["id"], m["key"]) {
			id = m["id"]
			break
		}
	}
	if id == nil {
		return nil, 15
	}
	var found *Entry
	for i, e := range s.entries {
		p := e.Title
		if e.Group != "" {
			p = e.Group + "/" + e.Title
		}
		// Like BrowserService::shouldIncludeEntry: a suffix match, so a
		// padded "X/by-path/Group/Title" selects Group/Title.
		if strings.HasPrefix(url, "keepassxc://by-uuid/") && strings.HasSuffix(url, "by-uuid/"+e.UUID) ||
			strings.HasPrefix(url, "keepassxc://by-path/") && strings.HasSuffix(url, "by-path/"+p) {
			found = &s.entries[i]
			break
		}
	}
	if found == nil {
		return nil, 15
	}
	if s.DenyLogins {
		return map[string]any{"count": 0, "entries": []any{}, "id": id}, 0
	}
	return map[string]any{"count": 1, "entries": []any{entryJSON(found)}, "id": id}, 0
}

func entryJSON(e *Entry) map[string]any {
	group := e.Group[strings.LastIndex(e.Group, "/")+1:]
	if group == "" {
		group = "Root"
	}
	names := make([]string, 0, len(e.KPH))
	for k := range e.KPH {
		names = append(names, k)
	}
	sort.Strings(names)
	fields := []any{}
	for _, k := range names {
		fields = append(fields, map[string]any{"KPH: " + k: e.KPH[k]})
	}
	m := map[string]any{"group": group, "login": e.Username, "name": e.Title, "password": e.Password,
		"stringFields": fields, "uuid": e.UUID}
	if e.TOTP != "" {
		m["totp"] = e.TOTP
	}
	return m
}
