package approve

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCodeErr(t *testing.T) {
	for code, want := range map[int]error{
		0:     nil,
		-1:    ErrDenied,      // authenticationFailed
		-2:    ErrDenied,      // userCancel
		-3:    ErrDenied,      // userFallback
		-4:    ErrDenied,      // systemCancel
		-9:    ErrDenied,      // appCancel
		-5:    ErrUnavailable, // passcodeNotSet
		-6:    ErrUnavailable, // biometryNotAvailable
		-1004: ErrUnavailable, // notInteractive
		-12:   ErrDenied,      // unknown: fail closed
		42:    ErrDenied,
	} {
		if got := codeErr(code); !errors.Is(got, want) || (want == nil) != (got == nil) {
			t.Errorf("codeErr(%d) = %v, want %v", code, got, want)
		}
	}
}

// These return before any prompt is shown.
func TestSystemDeniesWithoutPrompt(t *testing.T) {
	read := Request{Kind: KindRead, Origin: "o", Items: []Item{github}, TTL: time.Minute}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := System().Approve(canceled, read); !errors.Is(err, ErrDenied) {
		t.Errorf("canceled ctx: %v, want ErrDenied", err)
	}

	expired, cancel2 := context.WithTimeout(context.Background(), -time.Second)
	defer cancel2()
	if err := System().Approve(expired, read); !errors.Is(err, ErrTimeout) {
		t.Errorf("expired ctx: %v, want ErrTimeout", err)
	}

	if err := System().Approve(context.Background(), Request{Origin: "o", TTL: time.Minute}); !errors.Is(err, ErrDenied) {
		t.Errorf("unknown kind: %v, want ErrDenied", err)
	}
}
