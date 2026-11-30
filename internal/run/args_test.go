package run

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestParseBinding(t *testing.T) {
	ok := map[string]Binding{
		"GH=4f9c1234:password":              {"GH", "4f9c1234", "password"},
		"RC=/Internet/GitHub:Recovery Code": {"RC", "Internet/GitHub", "Recovery Code"},
	}
	for in, want := range ok {
		got, err := ParseBinding(in)
		if err != nil || got != want {
			t.Errorf("ParseBinding(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"GH", "GH=abc", "=a:b", "GH=:p", "GH=a:", "gh=a:b", "PATH=a:b", ""} {
		if _, err := ParseBinding(in); err == nil {
			t.Errorf("ParseBinding(%q): want error", in)
		}
	}
}

func TestValidateName(t *testing.T) {
	for _, n := range []string{"GH_TOKEN", "_X1"} {
		if err := ValidateName(n); err != nil {
			t.Errorf("ValidateName(%q) = %v", n, err)
		}
	}
	for _, n := range []string{"gh", "1A", "", "PATH", "HOME", "USER", "SHELL", "TMPDIR", "IFS", "PWD", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES"} {
		if err := ValidateName(n); err == nil {
			t.Errorf("ValidateName(%q): want error", n)
		}
	}
}

func TestExpand(t *testing.T) {
	secrets := map[string][]byte{"U": []byte("alice"), "P": []byte("pw")}
	in := []string{"-u", "{{U}}:{{P}}", "{{lower}}", "plain"}
	got, err := Expand(in, secrets)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-u", "alice:pw", "{{lower}}", "plain"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if in[1] != "{{U}}:{{P}}" {
		t.Error("input mutated")
	}
	_, err = Expand([]string{"{{NOPE}}"}, secrets)
	if !errors.Is(err, ErrUnknownPlaceholder) || !strings.Contains(err.Error(), "NOPE") {
		t.Errorf("err = %v", err)
	}
}
