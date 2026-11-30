package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/config"
	"github.com/derN3rd/agent-keepassxc/internal/kpxc"
)

const (
	loginsTimeout = 120 * time.Second // the user may have to answer KeePassXC's access dialog
	kpTimeout     = 15 * time.Second
	probeTimeout  = 5 * time.Second // fits the client's 10 s for status
	probeWait     = 500 * time.Millisecond
)

// keePass is the State's KeePassXC: one lazily dialled connection, used by
// one request at a time (KeePassXC shows one access dialog at a time, design
// §4.3).
type keePass struct {
	store config.AssocStore
	dial  func(context.Context) (net.Conn, error)

	slot chan struct{} // held by the one call talking to KeePassXC; guards conn
	conn *kpxc.Conn
}

func newKeePass(store config.AssocStore, dial func(context.Context) (net.Conn, error)) *keePass {
	return &keePass{store: store, dial: dial, slot: make(chan struct{}, 1)}
}

// acquire waits for the slot until ctx ends.
func (k *keePass) acquire(ctx context.Context) error {
	select {
	case k.slot <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (k *keePass) release() { <-k.slot }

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

// Ready checks before an approval prompt that KeePassXC runs, is unlocked
// and knows akpxc (D29), and shows the unlock window if it is locked. If
// another call holds KeePassXC for more than probeWait, it returns nil:
// that call reports any problem.
func (k *keePass) Ready(ctx context.Context) error {
	busy, err := k.check(ctx, true)
	if busy {
		return ctx.Err()
	}
	return err
}

// Probe reports KeePassXC's state for status: "connected", "locked", "not
// running", "not set up", "busy", or an error text. It never makes
// KeePassXC show its unlock window.
func (k *keePass) Probe(ctx context.Context) string {
	busy, err := k.check(ctx, false)
	switch {
	case busy:
		return "busy" // a request waits for KeePassXC, maybe on its dialog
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

// check runs a fresh test-associate unless the slot stays taken for
// probeWait (busy).
func (k *keePass) check(ctx context.Context, unlock bool) (busy bool, err error) {
	wctx, cancel := context.WithTimeout(ctx, probeWait)
	err = k.acquire(wctx)
	cancel()
	if err != nil {
		return true, nil
	}
	defer k.release()
	return false, k.run(ctx, probeTimeout, func(ctx context.Context, c *kpxc.Conn, as []kpxc.Association) error {
		return c.Ready(ctx, as, unlock)
	})
}

// do waits for the slot (as long as ctx allows), then runs f.
func (k *keePass) do(ctx context.Context, timeout time.Duration, f func(context.Context, *kpxc.Conn, []kpxc.Association) error) error {
	if err := k.acquire(ctx); err != nil {
		return err
	}
	defer k.release()
	return k.run(ctx, timeout, f)
}

// run runs f with the current associations on the shared connection,
// dialling it if needed; the caller holds the slot. Associations are read on
// every call, so a database added by akpxc setup counts at once. A
// connection that broke is dropped; if it was already dead before this call
// (KeePassXC restarted), f runs once more on a fresh one.
func (k *keePass) run(ctx context.Context, timeout time.Duration, f func(context.Context, *kpxc.Conn, []kpxc.Association) error) error {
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
		// A call whose client is gone must not touch, and so break, the
		// healthy shared connection.
		if err := ctx.Err(); err != nil {
			return err
		}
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
		// Any other error, including a ctx that ended mid-exchange, may leave
		// the stream out of sync (kpxc.Conn marks itself unusable).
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

// drop closes the connection. Callers hold the slot.
func (k *keePass) drop() {
	if k.conn != nil {
		k.conn.Close()
		k.conn = nil
	}
}
