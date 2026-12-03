//go:build !linux

package setup

import "io"

// polkitCmd: the polkit policy exists only on Linux.
func polkitCmd(_, stderr io.Writer) int {
	return fail(stderr, 2, "the polkit policy is only used on Linux")
}

// osChecks has nothing to add outside Linux.
func osChecks(Deps) []checkItem { return nil }
