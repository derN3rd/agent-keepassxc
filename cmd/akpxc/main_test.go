package main

import (
	"bytes"
	"testing"

	"github.com/derN3rd/agent-keepassxc/docs"
)

func TestBarePrintsGuide(t *testing.T) { checkGuide(t, nil) }

func TestHelpPrintsGuide(t *testing.T) { checkGuide(t, []string{"help"}) }

func checkGuide(t *testing.T, args []string) {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := run(args, &out, &errOut); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	if out.String() != docs.AgentGuide {
		t.Fatal("stdout is not the agent guide")
	}
}

func TestVersion(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"version"}, &out, &errOut); code != 0 || out.String() != "akpxc dev\n" {
		t.Fatalf("exit %d, out %q", code, out.String())
	}
}

func TestUnknownCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"nope"}, &out, &errOut); code != 2 {
		t.Fatalf("exit %d", code)
	}
	if want := "akpxc: unknown command \"nope\"; run 'akpxc help'\n"; errOut.String() != want {
		t.Fatalf("stderr %q", errOut.String())
	}
}
