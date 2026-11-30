package approve

import (
	"context"
	"sync"
)

// Fake is an Approver for tests. It records every request and returns Err.
type Fake struct {
	mu  sync.Mutex
	Err error
	Got []Request
}

// Approve records r and returns f.Err.
func (f *Fake) Approve(_ context.Context, r Request) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Got = append(f.Got, r)
	return f.Err
}

// Requests returns a copy of Got, safe while Approve may run.
func (f *Fake) Requests() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Request(nil), f.Got...)
}
