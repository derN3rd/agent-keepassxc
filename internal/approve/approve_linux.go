package approve

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// PolkitAction returns the polkit action behind uid's prompt. Each user has
// their own action, whose policy lists only them as owner (design §7.2, D34).
func PolkitAction(uid int) string { return "io.github.agentkeepassxc.approve.u" + strconv.Itoa(uid) }

// PolkitPolicy returns the path of uid's policy file, which "akpxc setup
// polkit" prints.
func PolkitPolicy(uid int) string {
	return "/usr/share/polkit-1/actions/" + PolkitAction(uid) + ".policy"
}

// Tests replace these.
var (
	pkcheck    = "/usr/bin/pkcheck"
	policyPath = PolkitPolicy(os.Getuid())
)

// System returns the Linux approver: polkit's authentication dialog for our
// action (auth_self: the user's own password or fingerprint).
func System() Approver { return polkit{} }

type polkit struct{}

func (polkit) Approve(ctx context.Context, r Request) error {
	msg := Message(r)
	if msg == "" {
		return ErrDenied
	}
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if _, err := os.Stat(policyPath); err != nil {
		return fmt.Errorf("%w (%s missing)", ErrSetup, policyPath)
	}
	// The daemon is the subject: polkit finds its session, or the user's
	// display session for a systemd user service. polkit.message is shown as
	// the dialog text; only action owners may pass details (the policy's
	// org.freedesktop.policykit.owner).
	cmd := exec.CommandContext(ctx, pkcheck,
		"--action-id", PolkitAction(os.Getuid()),
		"--process", strconv.Itoa(os.Getpid()),
		"--allow-user-interaction",
		"--detail", "polkit.message", polkitText(r.Lang, msg))
	cmd.Env = []string{"PATH=/usr/bin:/bin"} // nothing from the daemon's environment (LD_PRELOAD could fake the answer)
	cmd.WaitDelay = time.Second              // a child left holding stderr cannot block the answer
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return ctxErr(ctx) // killing pkcheck makes polkit close the dialog
	}
	var ee *exec.ExitError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ee):
		return pkcheckErr(ee.ExitCode(), stderr.String())
	default:
		return fmt.Errorf("%w (%v)", ErrSetup, err) // pkcheck missing: polkit is not installed
	}
}

// pkcheckErr maps a pkcheck exit code (pkcheck(1)) to an error. Errors carry
// only the code, never the prompt text. Unknown codes deny (fail closed).
func pkcheckErr(code int, stderr string) error {
	switch code {
	case 0:
		return nil
	case 2: // no authentication agent for the session
		return fmt.Errorf("%w (pkcheck exit 2)", ErrUnavailable)
	case 127:
		// "Action … is not registered" or "Only trusted callers (e.g. uid 0
		// or an action owner) can … pass details": the policy is missing or
		// does not list this user.
		if strings.Contains(stderr, "not registered") || strings.Contains(stderr, "trusted callers") {
			return fmt.Errorf("%w (pkcheck: policy missing or this user is not an action owner)", ErrSetup)
		}
		return fmt.Errorf("%w (pkcheck exit 127)", ErrUnavailable)
	default: // 1 not authorized, 3 dialog dismissed, -1 killed
		return fmt.Errorf("%w (pkcheck exit %d)", ErrDenied, code)
	}
}

// polkitText is the dialog text: the same sentence macOS shows. Polkit
// agents may render "<…>" as markup (Qt's auto-detected rich text) and
// polkit expands "$(key)" from details, so neither reaches the dialog.
func polkitText(lang, msg string) string {
	return strings.NewReplacer("<", "‹", ">", "›", "$(", "$ (").Replace(sentence(textsFor(lang), msg))
}

// preferredLanguage returns the language of the daemon's locale environment,
// read like gettext does. The service sets LANG to the user's at install
// (design §5.1.1). Not a security setting (UserLang).
func preferredLanguage() string {
	for _, k := range []string{"LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"} {
		v, _, _ := strings.Cut(os.Getenv(k), ":")
		v, _, _ = strings.Cut(v, ".")
		v, _, _ = strings.Cut(v, "@")
		if v != "" {
			return v
		}
	}
	return ""
}
