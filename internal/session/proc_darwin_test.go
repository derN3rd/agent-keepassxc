package session

import "testing"

func TestParseProcargs(t *testing.T) {
	good := append([]byte{3, 0, 0, 0}, "/bin/zsh\x00\x00\x00\x00zsh\x00-c\x00echo hi\x00HOME=/x\x00"...)
	exe, args := parseProcargs(good)
	if exe != "/bin/zsh" || len(args) != 3 || args[0] != "zsh" || args[2] != "echo hi" {
		t.Errorf("good: %q %q", exe, args)
	}
	// Malformed inputs must not panic.
	for _, b := range [][]byte{
		nil,
		{1, 2},
		{255, 255, 255, 127},
		append([]byte{5, 0, 0, 0}, "/bin/x"...),
		append([]byte{5, 0, 0, 0}, "/bin/x\x00a\x00b"...),
		append([]byte{0, 0, 0, 128}, "/bin/x\x00"...),
	} {
		parseProcargs(b)
	}
}
