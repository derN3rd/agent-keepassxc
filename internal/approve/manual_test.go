//go:build manual

package approve

import (
	"context"
	"testing"
	"time"
)

// TestManualTouchID shows one real prompt. Run on a Mac:
//
//	go test -tags manual -run TestManualTouchID -v ./internal/approve/
//
// Approve once (PASS, result nil), then run again and cancel (result ErrDenied).
func TestManualTouchID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := Request{
		Kind:   KindRead,
		Origin: "akpxc manual test",
		Items:  []Item{github},
		TTL:    5 * time.Minute,
		Reason: "manual approval test",
	}
	t.Logf("prompt text:\n%s", Message(r))
	t.Logf("result: %v", System().Approve(ctx, r))
}
