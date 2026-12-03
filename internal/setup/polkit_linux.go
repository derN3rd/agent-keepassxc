package setup

import (
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/derN3rd/agent-keepassxc/internal/approve"
)

// Tests replace these.
var (
	uid         = os.Getuid()
	policyFile  = approve.PolkitPolicy(uid)
	pkcheckPath = "/usr/bin/pkcheck"
)

// installCmd installs the policy. Only tee runs as root, and the user sees
// what it writes.
func installCmd() string {
	return "akpxc setup polkit | sudo tee " + approve.PolkitPolicy(uid) + " >/dev/null"
}

// policy returns uid's polkit policy. Its owner (uid) may pass the dialog
// text to pkcheck as a detail; polkit refuses details from anyone else
// (design §7.2, D34). auth_self: the user's own password or fingerprint,
// asked every time.
func policy(uid int) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>agent-keepassxc</vendor>
  <vendor_url>https://github.com/derN3rd/agent-keepassxc</vendor_url>
  <action id="` + approve.PolkitAction(uid) + `">
    <description>Approve an AI agent's request for KeePassXC secrets</description>
    <message>An AI agent asks akpxc for KeePassXC secrets.</message>
    <defaults>
      <allow_any>no</allow_any>
      <allow_inactive>no</allow_inactive>
      <allow_active>auth_self</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.owner">unix-user:` + strconv.Itoa(uid) + `</annotate>
  </action>
</policyconfig>
`
}

// polkitCmd is "akpxc setup polkit": it prints the policy to install.
func polkitCmd(stdout, _ io.Writer) int {
	fmt.Fprint(stdout, policy(uid))
	return 0
}

// osChecks reports whether polkit can show akpxc's prompt.
func osChecks(Deps) []checkItem {
	if _, err := os.Stat(pkcheckPath); err != nil {
		return []checkItem{{false, "polkit not installed (" + pkcheckPath + " missing)", "install your distribution's polkit package, then run: " + installCmd()}}
	}
	b, err := os.ReadFile(policyFile)
	switch {
	case err != nil:
		return []checkItem{{false, "polkit policy not installed", "run: " + installCmd()}}
	case string(b) != policy(uid):
		return []checkItem{{false, "polkit policy outdated", "run: " + installCmd()}}
	}
	return []checkItem{{true, "polkit policy installed (" + policyFile + ")", ""}}
}
