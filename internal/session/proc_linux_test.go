package session

import "testing"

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
