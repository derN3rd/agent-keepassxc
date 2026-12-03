# Release checklist (tier 1: macOS, Linux)

Run this by hand before every release.

## Before you start

- Use a **throwaway KeePassXC database**. Never your real one.
- Build: `go build -o akpxc ./cmd/akpxc`
- KeePassXC ≥ 2.8.0, browser integration on.
- In KeePassXC → Settings → Browser Integration → Advanced: "Allow limited access to all entries in connected databases" **on**.
- "Always allow access to entries" **off**.
- Add entries `A` to `F` (6 in total) to the database. Entry `A` has username `testuser` and password `testpass`.
- Start every item from a clean state: `akpxc unenv --all`.

## macOS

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
15. **Upgrade.** With the service running, run `brew reinstall akpxc` (Linux package: `sudo apt install --reinstall ./akpxc_<version>_<arch>.deb`), then at once `akpxc status`.
    Expect: `akpxc status` answers without exit 4, and `akpxc setup service status` shows a new pid.

## Linux

Run in a GNOME or KDE session on a throwaway user or VM, with the same database and KeePassXC settings as above. Install from the package that `scripts/build-release.sh <version> dist` builds: `sudo apt install ./dist/akpxc_<version>_<arch>.deb` or `sudo dnf install ./dist/akpxc-<version>-1.<arch>.rpm`.

1. **Fresh setup.** Run `akpxc setup service uninstall`, `akpxc setup db remove <name>` for each connection, `sudo rm /usr/share/polkit-1/actions/io.github.agentkeepassxc.approve.u$(id -u).policy`, then `akpxc setup`.
   Expect: service installed, `✓ connected`, and `✗ polkit policy not installed — run: akpxc setup polkit | sudo tee …`. Run that command, then `akpxc setup check`: every line `✓`.
2. **Approval prompt text.** Run `akpxc search A`.
   Expect: polkit's dialog reading "akpxc is trying to allow … to search entry titles and URLs in KeePassXC for 5 minutes." and asking for your password. The password approves.
3. **Deny.** Run `akpxc env U=<uuid of A>:username --reason test`, then cancel the dialog.
   Expect: exit 3, nothing listed by `akpxc env`.
4. **Timeout.** Run `akpxc search A` with a new agent session and leave the dialog open for 60 seconds.
   Expect: exit 5, and the dialog closes by itself.
5. **Not set up.** Move the policy file away and run `akpxc search A` from a new session.
   Expect: exit 4 asking to run `akpxc setup`, no dialog. Move it back.
6. **Unit.** Run `akpxc setup service status` and `systemctl --user cat agent-keepassxc.service`.
   Expect: `installed, running (pid N)`; `ExecStart=/usr/bin/env -i "HOME=…" "PATH=…" … daemon`.
7. **Prompt language.** Run `LANG=de_DE.UTF-8 akpxc setup service install`, then `akpxc search A` from a new session.
   Expect: „akpxc“ möchte … erlauben, 5 Minuten lang Titel und URLs von Einträgen in KeePassXC zu durchsuchen. Run `akpxc setup service install` again afterwards.
8. Items 4–11 and 15 of the macOS list.

Record the result (date, OS and version, desktop, polkit and KeePassXC versions, pass/fail per item) in the PR description.

## Publishing

1. Tag and push: `git tag v0.1.0 && git push origin v0.1.0`. The `release` workflow builds the macOS and Linux binaries and the Linux packages, attests them, creates the GitHub release, and commits the updated `Formula/akpxc.rb` to `master`.
2. Check: `brew update && brew upgrade akpxc` (or `brew install akpxc` after `brew tap derN3rd/akpxc https://github.com/derN3rd/agent-keepassxc`), then `akpxc version` and `akpxc status`. The daemon must restart on the new binary by itself; when upgrading from 0.2.0 or older, run `akpxc setup service install` first. Download one file from the release and run `gh attestation verify <file> --repo derN3rd/agent-keepassxc`; it must pass.
