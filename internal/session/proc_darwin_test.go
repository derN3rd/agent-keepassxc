package session

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestParseProcargs(t *testing.T) {
	good := append([]byte{3, 0, 0, 0}, "/bin/zsh\x00\x00\x00\x00zsh\x00-c\x00echo hi\x00HOME=/x\x00"...)
	args := parseProcargs(good)
	if len(args) != 3 || args[0] != "zsh" || args[2] != "echo hi" {
		t.Errorf("good: %q", args)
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

// Exe must be the resolved executable, not the path passed to execve:
// the daemon compares it with its own path (Task 12).
func TestProcExeResolvesSymlink(t *testing.T) {
	link := filepath.Join(t.TempDir(), "linksleep")
	if err := os.Symlink("/bin/sleep", link); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(link, "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	exe, err := ProcExe(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if exe != "/bin/sleep" {
		t.Errorf("ProcExe = %q, want /bin/sleep", exe)
	}
}
