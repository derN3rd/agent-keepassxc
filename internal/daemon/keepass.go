package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/config"
	"github.com/derN3rd/agent-keepassxc/internal/kpxc"
)

const (
	loginsTimeout = 120 * time.Second // the user may have to answer KeePassXC's access dialog
	kpTimeout     = 15 * time.Second
	probeTimeout  = 5 * time.Second // fits the client's 10 s for status
)

// keePass is the State's KeePassXC: one lazily dialled connection, used by
// one request at a time (KeePassXC shows one access dialog at a time, design
// §4.3).
type keePass struct {
	store config.AssocStore
	dial  func(context.Context) (net.Conn, error)

	mu   sync.Mutex // serializes all KeePassXC traffic; guards conn
	conn *kpxc.Conn
}

func newKeePass(store config.AssocStore, dial func(context.Context) (net.Conn, error)) *keePass {
	return &keePass{store: store, dial: dial}
}

func (k *keePass) DatabaseEntries(ctx context.Context) (metas []kpxc.EntryMeta, err error) {
	err = k.do(ctx, kpTimeout, func(ctx context.Context, c *kpxc.Conn, as []kpxc.Association) error {
		metas, err = c.DatabaseEntries(ctx, as)
		return err
	})
	return metas, err
}

func (k *keePass) Logins(ctx context.Context, ref string) (e kpxc.Entry, err error) {
	err = k.do(ctx, loginsTimeout, func(ctx context.Context, c *kpxc.Conn, as []kpxc.Association) error {
		e, err = c.Logins(ctx, ref, as)
		return err
	})
	return e, err
}

// Probe reports KeePassXC's state for status: "connected", "locked", "not
// running", "not set up", "busy", or an error text. It never makes
// KeePassXC show its unlock window.
func (k *keePass) Probe(ctx context.Context) string {
	if !k.mu.TryLock() {
		return "busy" // a request waits for KeePassXC, maybe on its dialog
	}
	k.mu.Unlock()
	err := k.do(ctx, probeTimeout, func(ctx context.Context, c *kpxc.Conn, as []kpxc.Association) error {
		err := kpxc.ErrNotAssociated
		for _, a := range as {
			if err = c.TestAssociate(ctx, a); !errors.Is(err, kpxc.ErrNotAssociated) {
				return err
			}
		}
		return err
	})
	switch {
	case err == nil:
		return "connected"
	case errors.Is(err, kpxc.ErrLocked):
		return "locked"
	case errors.Is(err, kpxc.ErrNotRunning):
		return "not running"
	case errors.Is(err, kpxc.ErrNotAssociated):
		return "not set up"
	default:
		return err.Error()
	}
}

// do runs f with the current associations on the shared connection,
// dialling it if needed. Associations are read on every call, so a database
// added by akpxc setup counts at once. A connection that broke is dropped;
// if it was already dead before this call (KeePassXC restarted), f runs once
// more on a fresh one.
func (k *keePass) do(ctx context.Context, timeout time.Duration, f func(context.Context, *kpxc.Conn, []kpxc.Association) error) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	as, err := k.store.Load()
	if err != nil {
		return fmt.Errorf("cannot read the KeePassXC connections: %w", err)
	}
	defer func() {
		for _, a := range as {
			clear(a.IDKey)
		}
	}()
	if len(as) == 0 {
		return kpxc.ErrNotAssociated
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		fresh := k.conn == nil
		if fresh {
			if err := k.connect(ctx); err != nil {
				return err
			}
		}
		err := f(ctx, k.conn, as)
		var pe *kpxc.ProtocolError
		if err == nil || errors.As(err, &pe) {
			return err
		}
		// Any other error may leave the stream out of sync (kpxc.Conn).
		k.drop()
		if fresh || ctx.Err() != nil || !peerGone(err) {
			return err
		}
	}
}

// peerGone reports whether err says the other end had closed the
// connection.
func peerGone(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)
}

func (k *keePass) connect(ctx context.Context) error {
	nc, err := k.dial(ctx)
	if err != nil {
		return err
	}
	c, err := kpxc.NewConn(nc)
	if err != nil {
		nc.Close()
		return err
	}
	if err := c.ChangePublicKeys(ctx); err != nil {
		c.Close()
		return fmt.Errorf("KeePassXC handshake failed: %w", err)
	}
	k.conn = c
	return nil
}

// drop closes the connection. Callers hold k.mu.
func (k *keePass) drop() {
	if k.conn != nil {
		k.conn.Close()
		k.conn = nil
	}
}
