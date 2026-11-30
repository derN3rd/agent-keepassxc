package daemon

import (
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/kpxc"
	"github.com/derN3rd/agent-keepassxc/internal/redact"
	"github.com/derN3rd/agent-keepassxc/internal/run"
)

// Wire format: the client sends one Req as one JSON line, the daemon answers
// with one Resp as one JSON line and closes the connection.

// Req is one request to the daemon. It never holds a secret value.
type Req struct {
	Op                 string // search|env|unenv|list|status|secrets
	Cwd, Query, Reason string
	Bindings           []run.Binding
	TTL                string // a Go duration such as "10m"; "" means the default
	Names              []string
	All                bool
}

// Resp is the daemon's answer. Exit is the CLI's exit code; Error is one
// line ending with one next step, without the "akpxc: " prefix.
//
// Secrets is set only by the secrets op. The caller owns the values and must
// zero each Value (clear) as soon as it is done with them.
type Resp struct {
	Exit    int
	Error   string
	Entries []kpxc.EntryMeta
	Active  []Active
	Secrets []redact.Secret
	Status  *Status
}

// Status is what akpxc status shows. It holds no secret values.
type Status struct {
	Origin             string
	SearchGrantExpires time.Time // zero without a grant
	Active             []Active
	KeePassXC          string // "connected", "locked", "not running", "not set up", "busy", or an error text
	AdminWarnings      []string
	SkipApproval       bool
}
