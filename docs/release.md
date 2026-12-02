# Release checklist (macOS, tier 1)

Run this by hand before every release.

## Before you start

- Use a **throwaway KeePassXC database**. Never your real one.
- Build: `go build -o akpxc ./cmd/akpxc`
- KeePassXC ≥ 2.8.0, browser integration on.
- In KeePassXC → Settings → Browser Integration → Advanced: "Allow limited access to all entries in connected databases" **on**.
- "Always allow access to entries" **off**.
- Add entries `A` to `F` (6 in total) to the database. Entry `A` has username `testuser` and password `testpass`.
- Start every item from a clean state: `akpxc unenv --all`.

## Checklist

1. **Fresh setup.** Run `akpxc setup service uninstall`, then `akpxc setup db remove <name>` for each connection, then `akpxc setup`.
   Expect: service installed, KeePassXC asks you to name the connection, `✓ connected`, the check passes, the sandbox hint prints. Exit 0.
2. **Approval prompt text.** Run `akpxc search A`.
   Expect: a macOS prompt reading "akpxc is trying to allow … to search entry titles and URLs in KeePassXC for 5 minutes." Touch ID approves. Output: `uuid  title  host`. With no Touch ID (e.g. lid closed), macOS asks for the login password instead.
3. **Deny.** Run `akpxc env U=<uuid of A>:username --reason test`, then cancel the prompt.
   Expect: exit 3 (`echo $?`), nothing listed by `akpxc env`.
4. **One prompt for two fields.** Run `akpxc env U=<uuid of A>:username P=<uuid of A>:password --reason test`.
   Expect: one akpxc approval prompt, then KeePassXC's own access dialog (allow it). Output: `U, P set for 5m (values hidden)`.
5. **Redaction.** Run `akpxc curl -v -u '{{U}}:{{P}}' https://httpbin.org/basic-auth/testuser/testpass`.
   Expect: the `Authorization: Basic` header shows `[REDACTED:U+P]`. `testuser` and `testpass` appear nowhere in the output. Exit 0.
6. **TTL expiry.** Run `akpxc env U=<uuid of A>:username --ttl 1m --reason test`, wait 70 seconds, run `akpxc env`.
   Expect: `U` is no longer listed.
7. **Unenv.** Request two names, then run `akpxc unenv --all`.
   Expect: `removed NAME` per name. `akpxc env` lists nothing.
8. **Agent exit drops secrets.** In an agent session (e.g. a new Claude Code session) run the `env` from item 4, then exit that session. In a new session run `akpxc status`.
   Expect: no secret names listed.
9. **KeePassXC locked.** Lock the database, then run `akpxc env U=<uuid of A>:username --reason test`.
   Expect: exit 4, no akpxc prompt, and KeePassXC shows its unlock window. Unlock it afterwards.
10. **Request too long.** Request 6 entries in one call: `akpxc env A=<uuid A>:password B=<uuid B>:password … F=<uuid F>:password --reason test` (use long entry titles if it still fits).
    Expect: exit 2 with a message telling you to split the request. No prompt appears.
11. **Claude Code sandbox.** Run `akpxc setup sandbox claude`, add the printed setting to `~/.claude/settings.json`, restart Claude Code, and run `akpxc search A` from it.
    Expect: it works (prompt appears, exit 0). Without the setting it exits 4 and names the socket path.
12. **Service status.** Run `akpxc setup service status`.
    Expect: `installed, running (pid N)`.
13. **LaunchAgent plist.** Run `plutil -p ~/Library/LaunchAgents/io.github.agentkeepassxc.daemon.plist`.
    Expect: `RunAtLoad` is `true` and `ProcessType` is `Interactive`. Without `RunAtLoad` the job never starts.
14. **Prompt language.** In System Settings → General → Language & Region, move Deutsch to the top of Preferred Languages, log out and in, and run `akpxc search A`.
    Expect: the whole prompt is German and reads as one sentence: „akpxc“ möchte … erlauben, 5 Minuten lang Titel und URLs von Einträgen in KeePassXC zu durchsuchen. Move your language back afterwards.

Record the result (date, macOS version, KeePassXC version, pass/fail per item) in the PR description.

## Publishing

1. Tag and push: `git tag v0.1.0 && git push origin v0.1.0`. The `release` workflow builds the macOS binaries, creates the GitHub release, and commits the updated `Formula/akpxc.rb` to `master`.
2. Check: `brew update && brew upgrade akpxc` (or `brew install akpxc` after `brew tap derN3rd/akpxc https://github.com/derN3rd/agent-keepassxc`), then `akpxc version` and `akpxc setup service install`.
