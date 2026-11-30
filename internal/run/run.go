package run

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/redact"
)

// Run starts argv with the secrets injected as env vars and {{NAME}}
// placeholders, redacts its stdout and stderr, and returns its exit code.
// err is non-nil only if the child could not be started.
func Run(ctx context.Context, argv []string, secrets []redact.Secret, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	values := make(map[string][]byte, len(secrets))
	for _, s := range secrets {
		values[s.Name] = s.Value
	}
	// Expand copies secret values into Go strings in argv; unavoidable.
	args, err := Expand(argv, values)
	if err != nil {
		return 0, err
	}

	env := make([]string, 0, len(os.Environ())+len(secrets))
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if _, isSecret := values[name]; !isSecret {
			env = append(env, kv)
		}
	}
	for _, s := range secrets {
		env = append(env, s.Name+"="+string(s.Value))
	}

	so, se := redact.NewWriter(stdout, secrets), redact.NewWriter(stderr, secrets)
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, stdin, so, se
	cmd.WaitDelay = 2 * time.Second // a grandchild holding the pipes must not hang Run

	// Register before Start so no signal is lost.
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, forwardSignals...)
	defer signal.Stop(sigs)

	if err := cmd.Start(); err != nil {
		// The raw error embeds the expanded argv[0], which may contain a secret.
		cause := err
		for u := errors.Unwrap(cause); u != nil; u = errors.Unwrap(cause) {
			cause = u
		}
		return 0, fmt.Errorf("cannot start %q: %w", argv[0], cause)
	}
	stop := make(chan struct{})
	fwdDone := make(chan struct{})
	go func() {
		defer close(fwdDone)
		for {
			select {
			case s := <-sigs:
				_ = cmd.Process.Signal(s)
			case <-stop:
				return
			}
		}
	}()
	_ = cmd.Wait()
	close(stop)
	<-fwdDone
	_ = so.Close()
	_ = se.Close()

	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), nil
	}
	if code := cmd.ProcessState.ExitCode(); code >= 0 {
		return code, nil
	}
	return 1, nil
}
