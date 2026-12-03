package session

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// A process started 50 ms after Now must count as started after it. With
// time.Now(), btime's whole seconds made it look up to a second older, so a
// reused PID could pass the daemon's check (regression).
func TestNowMatchesStartTimes(t *testing.T) {
	if own, err := ProcStart(os.Getpid()); err != nil || own.After(Now()) {
		t.Fatalf("own start %v (%v) after Now %v", own, err, Now())
	}
	for i := 0; i < 5; i++ {
		t0 := Now()
		time.Sleep(50 * time.Millisecond)
		cmd := exec.Command("sleep", "1")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		start, err := ProcStart(cmd.Process.Pid)
		cmd.Process.Kill()
		cmd.Wait()
		if err != nil || !start.After(t0) {
			t.Fatalf("child start %v (%v) not after %v", start, err, t0)
		}
	}
}

func TestParseStat(t *testing.T) {
	// comm may contain spaces and parentheses.
	line := "1234 (a) b (c) S 77 1234 1234 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 98765 1000 100 18446744073709551615"
	ppid, ticks, err := parseStat(line)
	if err != nil || ppid != 77 || ticks != 98765 {
		t.Errorf("parseStat = %d, %d, %v", ppid, ticks, err)
	}
	for _, bad := range []string{"", "1 (x", "1 (x) S", "1 (x) S y 1 1 0 -1 4 1 0 0 0 1 2 0 0 20 0 1 0 z"} {
		if _, _, err := parseStat(bad); err == nil {
			t.Errorf("parseStat(%q): want error", bad)
		}
	}
}
