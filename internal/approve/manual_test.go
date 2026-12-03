//go:build manual

package approve

import (
	"context"
	"testing"
	"time"
)

// TestManualPrompt shows one real prompt. Run on a Mac:
//
//	go test -tags manual -run TestManualPrompt -v ./internal/approve/
//
// On Linux, install the polkit policy first and run it from the graphical
// session, e.g. as "systemd-run --user --pipe --wait <test binary> -test.run
// TestManualPrompt -test.v" (an SSH session gets no prompt).
//
// Approve once (PASS, result nil), then run again and cancel (result ErrDenied).
func TestManualPrompt(t *testing.T) {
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
