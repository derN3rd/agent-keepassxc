package approve

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework LocalAuthentication -framework Foundation
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>

extern void akpxcLAReply(uintptr_t handle, long code);

// akpxc_la_start shows the prompt and returns a retained LAContext that the
// caller must pass to akpxc_la_release. The reply block calls akpxcLAReply
// exactly once (0 = approved). If no prompt can be started it returns NULL,
// sets *code, and never calls akpxcLAReply.
static inline void *akpxc_la_start(const char *reason, uintptr_t handle, long *code) {
	NSString *r = [NSString stringWithUTF8String:reason];
	if (r == nil || r.length == 0) {
		*code = LAErrorInvalidContext;
		return NULL;
	}
	LAContext *ctx = [[LAContext alloc] init];
	NSError *err = nil;
	if (![ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&err]) {
		*code = err ? (long)err.code : LAErrorPasscodeNotSet;
		return NULL;
	}
	// The block keeps ctx alive until it has replied.
	[ctx evaluatePolicy:LAPolicyDeviceOwnerAuthentication localizedReason:r reply:^(BOOL ok, NSError *e) {
		(void)ctx;
		akpxcLAReply(handle, ok ? 0 : ((e && e.code != 0) ? (long)e.code : LAErrorAuthenticationFailed));
	}];
	return (void *)CFBridgingRetain(ctx);
}

// akpxc_preferred_language returns the user's first preferred language
// (e.g. "de-DE") as a malloc'ed string, or NULL.
static inline char *akpxc_preferred_language(void) {
	NSString *l = [[NSLocale preferredLanguages] firstObject];
	return l ? strdup(l.UTF8String) : NULL;
}

static inline void akpxc_la_invalidate(void *ref) {
	[(__bridge LAContext *)ref invalidate];
}

static inline void akpxc_la_release(void *ref) {
	CFBridgingRelease(ref);
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"runtime/cgo"
	"unsafe"
)

// System returns the macOS approver: LocalAuthentication's device-owner
// prompt (Touch ID, Apple Watch, or the login password).
func System() Approver { return localAuth{} }

type localAuth struct{}

func (localAuth) Approve(ctx context.Context, r Request) error {
	msg := Message(r)
	if msg == "" {
		return ErrDenied
	}
	if err := ctxErr(ctx); err != nil {
		return err
	}

	reply := make(chan int, 1) // buffered: a late reply after invalidate never blocks
	h := cgo.NewHandle(reply)  // deleted by akpxcLAReply
	cmsg := C.CString(msg)
	defer C.free(unsafe.Pointer(cmsg))

	var code C.long
	ref := C.akpxc_la_start(cmsg, C.uintptr_t(h), &code)
	if ref == nil {
		h.Delete()
		return fmt.Errorf("%w (LocalAuthentication error %d)", ErrUnavailable, int(code))
	}
	defer C.akpxc_la_release(ref)

	select {
	case c := <-reply:
		return codeErr(c)
	case <-ctx.Done():
		C.akpxc_la_invalidate(ref) // closes the prompt; the reply then arrives and is dropped
		return ctxErr(ctx)
	}
}

// preferredLanguage returns the user's first preferred language, the one
// macOS shows its own prompt text in.
func preferredLanguage() string {
	c := C.akpxc_preferred_language()
	if c == nil {
		return ""
	}
	defer C.free(unsafe.Pointer(c))
	return C.GoString(c)
}

//export akpxcLAReply
func akpxcLAReply(handle C.uintptr_t, code C.long) {
	h := cgo.Handle(handle)
	h.Value().(chan int) <- int(code)
	h.Delete()
}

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

// LAError codes that mean no prompt can be shown (LAError.h).
const (
	laPasscodeNotSet       = -5
	laBiometryNotAvailable = -6
	laNotInteractive       = -1004
)

// codeErr maps a reply code to an error. Cancel, failed authentication,
// fallback, and every unknown code deny (fail closed). Errors carry only the
// code, never the prompt text.
func codeErr(code int) error {
	switch code {
	case 0:
		return nil
	case laPasscodeNotSet, laNotInteractive, laBiometryNotAvailable:
		return fmt.Errorf("%w (LocalAuthentication error %d)", ErrUnavailable, code)
	default:
		return fmt.Errorf("%w (LocalAuthentication error %d)", ErrDenied, code)
	}
}
