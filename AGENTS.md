# AGENTS.md

Rules for anyone (human or AI agent) building or changing `agent-keepassxc`. `CLAUDE.md` is a symlink to this file.

## Mission

`agent-keepassxc` (binary `akpxc`) gives AI agents **safe** access to KeePassXC entries: usernames, passwords, TOTP, and custom attributes. Agents can use secrets in commands without ever seeing them, and every request needs approval from the user.

**Security is the primary goal.** When security and convenience conflict, security wins. If a change weakens any invariant below, it does not get merged, however useful it is.

Read `docs/design.md` before changing behaviour. It explains every decision and why.

## Language

- **English only.** Code, identifiers, comments, docs, CLI output, error messages, commit messages, issues, PRs, and review comments are all in English. No exceptions, even if the person you are talking to writes in another language.

## Security invariants (never break)

1. **No secret value is ever printed, logged, or written to disk.** This includes debug logs, error messages, panics, test snapshots, and `status`/`env` listings. Only names, field names, and TTLs may appear.
2. **Secrets live only in daemon memory**, scoped to one agent session, with an expiry. Remove them on TTL, `unenv`, session end, and daemon exit.
3. **Every secret request needs user approval** via the OS user-verification prompt (`internal/approve`). The only exception is `SUPER_DANGEROUS_SKIP_APPROVAL` from the admin-owned config.
4. **Security settings are never read from environment variables, flags, or user-writable files.** The agent controls all three. Only the root/Administrator-owned admin config may change them.
5. **Never fall back to a terminal prompt.** The terminal belongs to the agent. If no OS prompt can be shown, deny.
6. **Prompts show the full request:** agent, entry title and group, every field, every target env name, the TTL, and the agent's reason labelled as unverified. Never show secret values in prompts.
7. **Return only requested fields.** Discard every other field from KeePassXC responses immediately.
8. **Run mode always redacts** stdout and stderr. There is no flag to turn redaction off.
9. **Never use `get-totp`**, and never automate, script, or pre-answer KeePassXC's own dialogs.
10. **No network access** other than the local KeePassXC socket/pipe and the daemon socket. No telemetry, no update checks.
11. **Read-only.** Never write to the KeePassXC database.

If you find a way around any invariant, treat it as a security bug. Fix it, or report it as described in `SECURITY.md`, not in a public issue.

## Platforms

- macOS and Linux are **tier 1**. Windows is **tier 2** (built in CI, best effort).
- OS-specific code only in `_darwin.go`, `_linux.go`, `_windows.go` files (or build tags) inside `internal/session`, `internal/approve`, `internal/transport`, `internal/config` (admin config ownership check), `internal/setup` (service install), `internal/daemon` (process spawn, daemon lock, socket-dir ownership), `internal/run` (signals, fd hygiene). Keep everything else portable.
- Every PR must build for `darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64`.

## Code

- Go, latest stable release. `gofmt`, `go vet ./...`, and `staticcheck ./...` must be clean.
- Prefer the standard library. A new dependency needs a reason in the PR description. Security-relevant dependencies (crypto, IPC) need a maintainer's explicit approval.
- Crypto: only `golang.org/x/crypto/nacl/box` for the KeePassXC protocol. Never write your own crypto primitives.
- Hold secrets as `[]byte`, not `string`, where practical, and zero them when you remove them.
- Errors to stderr, prefixed `akpxc:`, with one concrete next step. Use the exit codes in `docs/design.md` §6.8.

## Tests

- `go test ./...` must pass. Run it before claiming a change works.
- Never test against a real user database. Use the fake KeePassXC server in tests and throwaway databases for integration tests.
- Every bug fix in redaction, sessions, or approval gets a regression test.
- Redaction changes need fuzz coverage for chunk boundaries and every supported encoding.

## Docs

- `docs/agent-guide.md` is what `akpxc` prints without arguments and what the homepage serves to agents. **Any CLI change updates it in the same PR.**
- Behaviour or architecture changes update `docs/design.md`, including the decisions log (§12).
- Write for the reader: short sentences, concrete examples, no marketing.

## Git

- Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`, `security:`).
- One logical change per PR. Squash-merge.
