// Package kpxc speaks KeePassXC's browser-integration protocol (docs/design.md §4.3).
package kpxc

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"strconv"
	"time"

	"golang.org/x/crypto/nacl/box"
)

// ProtocolError is an error reply from KeePassXC. It holds only KeePassXC's
// code and message, never reply data.
type ProtocolError struct {
	Code    int
	Message string
}

func (e *ProtocolError) Error() string {
	return fmt.Sprintf("keepassxc error %d: %s", e.Code, e.Message)
}

const (
	maxReply   = 16 << 20 // bytes in one reply; a DoS cap, not a size estimate
	maxSkipped = 16       // replies for other actions skipped per request
)

// Conn is an encrypted browser-protocol connection to KeePassXC.
// It is not safe for concurrent use; the daemon serializes requests.
// After an error other than *ProtocolError the Conn is unusable: close it and
// dial again.
type Conn struct {
	c          net.Conn
	dec        *json.Decoder
	lr         *io.LimitedReader // dec's source; reset to maxReply before each reply
	pub, priv  *[32]byte
	server     *[32]byte // KeePassXC's session key, set by ChangePublicKeys
	clientID   string
	version    string    // KeePassXC version from change-public-keys
	associated bool      // test-associate or associate succeeded on this connection
	broken     bool      // an earlier exchange failed; the stream may be out of sync
	unlockAt   time.Time // when this connection last asked for the unlock window
}

// NewConn wraps c with a fresh session key pair and a random 24-byte client ID.
func NewConn(c net.Conn) (*Conn, error) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("kpxc: generate session key: %w", err)
	}
	var id [24]byte
	rand.Read(id[:])
	lr := &io.LimitedReader{R: c}
	return &Conn{c: c, dec: json.NewDecoder(lr), lr: lr, pub: pub, priv: priv, clientID: b64(id[:])}, nil
}

// Close zeroes the session private key and closes the connection.
func (c *Conn) Close() error {
	clear(c.priv[:])
	return c.c.Close()
}

// ChangePublicKeys exchanges session public keys. Call it once before Request.
func (c *Conn) ChangePublicKeys(ctx context.Context) error {
	n := newNonce()
	r, err := c.exchange(ctx, "change-public-keys", map[string]any{
		"action": "change-public-keys", "publicKey": b64(c.pub[:]), "nonce": b64(n[:]), "clientID": c.clientID,
	}, n)
	if err != nil {
		return err
	}
	k, err := base64.StdEncoding.DecodeString(r.PublicKey)
	if err != nil || len(k) != 32 || r.Success != "true" {
		return errors.New("kpxc: invalid change-public-keys reply")
	}
	c.server = new([32]byte)
	copy(c.server[:], k)
	c.version = r.Version
	return nil
}

// Version is KeePassXC's version from the change-public-keys reply.
func (c *Conn) Version() string { return c.version }

// Request sends an encrypted request and returns the decrypted inner reply.
func (c *Conn) Request(ctx context.Context, action string, payload map[string]any) (map[string]any, error) {
	return c.RequestOuter(ctx, action, payload, nil)
}

// RequestOuter is Request with extra unencrypted fields in the outer object,
// such as "triggerUnlock". They cannot replace action, message, nonce or clientID.
func (c *Conn) RequestOuter(ctx context.Context, action string, payload, outer map[string]any) (map[string]any, error) {
	if c.server == nil {
		return nil, errors.New("kpxc: request before change-public-keys")
	}
	inner := maps.Clone(payload)
	if inner == nil {
		inner = map[string]any{}
	}
	inner["action"] = action
	plain, err := json.Marshal(inner)
	if err != nil {
		return nil, errors.New("kpxc: cannot encode request")
	}
	n := newNonce()
	msg := maps.Clone(outer)
	if msg == nil {
		msg = map[string]any{}
	}
	msg["action"], msg["message"], msg["nonce"], msg["clientID"] =
		action, b64(box.Seal(nil, plain, &n, c.server, c.priv)), b64(n[:]), c.clientID
	clear(plain)

	r, err := c.exchange(ctx, action, msg, n)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(r.Message)
	if err != nil || len(ct) == 0 {
		return nil, errors.New("kpxc: reply has no message")
	}
	increment(&n) // exchange verified the reply nonce equals this
	out, ok := box.Open(nil, ct, &n, c.server, c.priv)
	if !ok {
		return nil, errors.New("kpxc: cannot decrypt reply")
	}
	defer clear(out)
	var res map[string]any
	if err := json.Unmarshal(out, &res); err != nil {
		return nil, errors.New("kpxc: invalid reply") // never wrap: the error could quote plaintext
	}
	return res, nil
}

type reply struct {
	Action    string `json:"action"`
	Message   string `json:"message"`
	Nonce     string `json:"nonce"`
	PublicKey string `json:"publicKey"`
	Success   string `json:"success"`
	Version   string `json:"version"`
	ErrorCode string `json:"errorCode"`
	Error     string `json:"error"`
}

// exchange writes req and reads the reply for action, honouring ctx.
// It returns *ProtocolError for error replies and rejects a reply whose nonce
// is not the request nonce n incremented.
func (c *Conn) exchange(ctx context.Context, action string, req map[string]any, n [24]byte) (*reply, error) {
	if c.broken {
		return nil, errors.New("kpxc: connection unusable after an earlier error; dial again")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d, _ := ctx.Deadline() // zero time: no deadline
	if err := c.c.SetDeadline(d); err != nil {
		return nil, fmt.Errorf("kpxc: %w", err)
	}
	fired := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		c.c.SetDeadline(time.Unix(1, 0)) // unblock pending I/O
		close(fired)
	})
	defer func() {
		if !stop() {
			<-fired // don't let a late cancel poison the next exchange
		}
	}()

	r, err := c.roundTrip(action, req, n)
	var pe *ProtocolError
	if err != nil && !errors.As(err, &pe) {
		c.broken = true
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, os.ErrDeadlineExceeded) { // the conn deadline fired just before ctx's timer
			return nil, context.DeadlineExceeded
		}
	}
	return r, err
}

func (c *Conn) roundTrip(action string, req map[string]any, n [24]byte) (*reply, error) {
	b, err := json.Marshal(req)
	if err != nil {
		return nil, errors.New("kpxc: cannot encode request")
	}
	if _, err := c.c.Write(b); err != nil { // one write: KeePassXC parses each read as one message
		return nil, fmt.Errorf("kpxc: write: %w", err)
	}
	increment(&n)
	for skipped := 0; ; skipped++ {
		var r reply
		c.lr.N = maxReply
		if err := c.dec.Decode(&r); err != nil {
			if c.lr.N <= 0 {
				return nil, errors.New("kpxc: reply too large")
			}
			return nil, fmt.Errorf("kpxc: read reply: %w", err)
		}
		if r.Action != action {
			if skipped == maxSkipped {
				return nil, errors.New("kpxc: too many unrelated replies")
			}
			continue // broadcast such as database-locked
		}
		if r.ErrorCode != "" {
			code, _ := strconv.Atoi(r.ErrorCode)
			return nil, &ProtocolError{Code: code, Message: r.Error}
		}
		got, err := base64.StdEncoding.DecodeString(r.Nonce)
		if err != nil || !bytes.Equal(got, n[:]) {
			return nil, errors.New("kpxc: reply nonce mismatch")
		}
		return &r, nil
	}
}

func newNonce() (n [24]byte) {
	rand.Read(n[:])
	return n
}

// increment adds one to n as a little-endian integer, like libsodium's sodium_increment.
func increment(n *[24]byte) {
	for i := range n {
		n[i]++
		if n[i] != 0 {
			return
		}
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
