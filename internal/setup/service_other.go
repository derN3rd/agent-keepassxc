//go:build !darwin && !linux

package setup

import "io"

func userHome() (string, error) { return "", nil }

func exec(args []string) ([]byte, error) { return nil, nil }

func service(_ string, _, stderr io.Writer, _ Deps) int {
	return fail(stderr, 1, "the daemon service is not supported on this OS yet; start it with 'akpxc daemon' or let the first akpxc call start it")
}

// serviceState reports ok=false where there is no service to check.
func serviceState(Deps) (string, bool) { return "", false }
