// Package approve asks the user to approve a secret request through the OS's
// own user-verification prompt (design §7). It never falls back to a
// terminal prompt: if no OS prompt can be shown, the request is denied.
package approve

import (
	"context"
	"errors"
	"time"
)

// Kind says what a request asks for.
type Kind int

// Kinds start at 1 so a zero Request is never mistaken for a search.
const (
	KindSearch Kind = iota + 1 // search entry titles and URLs
	KindRead                   // read fields into env names
)

// FieldBinding binds one entry field to one env name.
type FieldBinding struct {
	Field string // e.g. "password", "Recovery Code"
	Name  string // e.g. "GH_PASS"
}

// Item is one entry in a read request.
type Item struct {
	// Label names the entry. For a UUID reference it is EntryLabel(title,
	// url): "GitHub — github.com" (URL host only; the whole URL if it has no
	// host; just the title if there is no URL). For a path reference it is
	// the path, e.g. "Internet/GitHub".
	Label  string
	Fields []FieldBinding
}

// Request describes what the user approves. It never holds secret values.
type Request struct {
	Kind   Kind
	Origin string // the agent, e.g. "Claude Code (T3 Code, ~/git/shop)"
	Items  []Item // KindRead only
	TTL    time.Duration
	TOTP   bool   // a TOTP code is requested
	Reason string // the agent's own, unverified words
	Lang   string // prompt language from UserLang; "" means English
}

// Approver shows an approval prompt and blocks until the user answers or ctx
// ends. It returns nil only if the user approved.
type Approver interface {
	Approve(ctx context.Context, r Request) error
}

var (
	ErrDenied      = errors.New("approve: request denied")
	ErrTimeout     = errors.New("approve: approval timed out")
	ErrUnavailable = errors.New("approve: no OS approval prompt available")
	ErrSetup       = errors.New("approve: the OS approval prompt is not set up") // e.g. polkit policy missing
)

func ctxErr(ctx context.Context) error {
	switch err := ctx.Err(); {
	case err == nil:
		return nil
	case errors.Is(err, context.DeadlineExceeded):
		return ErrTimeout
	default:
		return ErrDenied
	}
}
