package approve

import (
	"context"
	"sync"
	"testing"
)

func TestFakeRaceSafe(t *testing.T) {
	f := &Fake{Err: ErrDenied}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f.Approve(context.Background(), Request{Kind: KindSearch}); err != ErrDenied {
				t.Errorf("got %v", err)
			}
		}()
	}
	wg.Wait()
	if len(f.Got) != 8 {
		t.Errorf("recorded %d requests, want 8", len(f.Got))
	}
}
