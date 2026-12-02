//go:build !darwin

package approve

import "context"

// System returns the OS approver. Linux and Windows approvers are not built
// yet, so every request is denied as unavailable.
func System() Approver { return unavailable{} }

type unavailable struct{}

func (unavailable) Approve(context.Context, Request) error { return ErrUnavailable }

// preferredLanguage is empty until the Linux and Windows approvers exist;
// their prompts are English.
func preferredLanguage() string { return "" }
