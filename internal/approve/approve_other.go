//go:build !darwin && !linux

package approve

import "context"

// System returns the OS approver. The Windows approver is not built yet, so
// every request is denied as unavailable.
func System() Approver { return unavailable{} }

type unavailable struct{}

func (unavailable) Approve(context.Context, Request) error { return ErrUnavailable }

// preferredLanguage is empty until the Windows approver exists; its prompt is
// English.
func preferredLanguage() string { return "" }
