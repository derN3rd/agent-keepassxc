package main

import (
	"bytes"
	"strings"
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

func TestSetupWired(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"setup", "bogus"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "usage: akpxc setup") {
		t.Fatalf("code %d err %q", code, errOut.String())
	}
}
