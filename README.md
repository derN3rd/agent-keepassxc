# agent-keepassxc

Let AI agents use your KeePassXC secrets without ever seeing them.

AI agents need API tokens and passwords. Pasted into the chat or a `.env` file, a secret ends up in the model's context, transcripts, and logs. `akpxc` hands it to the command instead, after you approve the request.

```sh
akpxc search github
akpxc env GH_TOKEN=<uuid>:password --reason "call the GitHub API"   # you approve the request
akpxc curl -H 'Authorization: Bearer {{GH_TOKEN}}' https://api.github.com/user   # output redacted
akpxc unenv GH_TOKEN
```

- Every request shows which agent wants which fields of which entry, for how long, and why. You approve it in your operating system's own verification prompt, which the agent cannot click or fake.
- Secrets live only in memory, expire after 5 minutes, and are redacted from command output.
- Works with any agent that runs shell commands: Claude Code, Codex, Gemini CLI, opencode, Cursor Agent, Aider, Goose, Amp, …

## Platforms

| Platform | Status | Approval prompt |
|---|---|---|
| macOS 13+ | v0.1.0 | Touch ID, Apple Watch, or login password |
| Linux | v0.2.0 | polkit: your login password or fingerprint |
| Windows | planned | Windows Hello |

Requires KeePassXC 2.8.0 or later.

## Install

### 1. KeePassXC

In KeePassXC → Settings → Browser Integration:

- Turn on **Enable browser integration**.
- Under Advanced, turn on **Allow limited access to all entries in connected databases**. akpxc needs it to search and to check each entry before reading it.
- Under Advanced, keep **Always allow access to entries** off.

Give every entry an agent should read a URL (for example the service's website). KeePassXC 2.8 crashes when it hands out an entry without one, so akpxc refuses such entries.

### 2. akpxc

With Homebrew (macOS and Linux):

```sh
brew tap derN3rd/akpxc https://github.com/derN3rd/agent-keepassxc
brew install akpxc
akpxc setup
```

On Linux without Homebrew, install the package from the [releases](https://github.com/derN3rd/agent-keepassxc/releases):

```sh
sudo apt install ./akpxc_<version>_amd64.deb      # Debian, Ubuntu
sudo dnf install ./akpxc-<version>-1.x86_64.rpm   # Fedora, RHEL
akpxc setup
```

On other distributions, unpack `akpxc-<version>-linux-<arch>.tar.gz`, put `akpxc` on your `PATH`, and run `akpxc setup`.

To check that a download was built by this repository's release workflow: `gh attestation verify <file> --repo derN3rd/agent-keepassxc`. Each release also lists SHA-256 sums in `checksums.txt`.

On Linux, the approval prompt needs a polkit policy that only root can install. `akpxc setup` prints the command; run it once:

```sh
akpxc setup polkit | sudo tee /usr/share/polkit-1/actions/io.github.agentkeepassxc.approve.u$(id -u).policy >/dev/null
```

Linux also needs a desktop session with a polkit agent (GNOME, KDE, …) and a keyring with the Secret Service API (GNOME Keyring, KWallet).

`akpxc setup` installs the background service, connects the database that is open in KeePassXC (KeePassXC asks you to name the connection), and checks your settings. To connect another database, open it in KeePassXC and run `akpxc setup` again. `akpxc setup check` diagnoses without changing anything.

After upgrading from 0.2.0 or older, run `akpxc setup service install` once. Later versions restart the daemon by themselves.

From a local checkout: `scripts/brew-local.sh`.

### 3. Your agent

Add this to your agent's instructions (`CLAUDE.md`, `AGENTS.md`, …):

```markdown
Secrets (passwords, API tokens, TOTP codes): never ask me to paste them. Use `akpxc` (agent-keepassxc). Run `akpxc` without arguments once for the guide.
```

If your agent runs in a sandbox, allow the `akpxc` socket: `akpxc setup sandbox claude` prints the setting for Claude Code, `akpxc setup sandbox codex` the path to allow in Codex.

## Approving requests

![akpxc's approval prompt and KeePassXC's access dialog on macOS](docs/img/approval.png)

Each secret request shows two prompts:

1. **akpxc's prompt** from your operating system: the agent, the entry, every field, the variable names, the time limit, and the agent's reason.
2. **KeePassXC's access dialog** for the entry. Do not tick **Remember** there.

Why two: an agent could skip `akpxc` and talk to KeePassXC directly. Then only KeePassXC's dialog stops it. **Remember** and **Always allow access to entries** turn that dialog off.

Search asks once per agent session and then works for 5 minutes. It shows entry titles and URL hosts, never secrets.

## Limits

`akpxc` keeps secrets out of the agent's context, transcripts, and logs in normal use. It cannot stop an agent that deliberately leaks a secret through a command you approved, for example by sending it to another server. Approve only what the task needs, and read the reason. Details: [threat model](docs/design.md#8-threat-model).

## Uninstall

```sh
akpxc setup db remove <name>    # for each connection in `akpxc setup db list`
akpxc setup service uninstall
brew uninstall akpxc    # or: sudo apt remove akpxc, sudo dnf remove akpxc
sudo rm /usr/share/polkit-1/actions/io.github.agentkeepassxc.approve.u$(id -u).policy   # Linux
```

Then remove the connection in KeePassXC: Database → Database Settings → Browser Integration.

## More

- Agents: [docs/agent-guide.md](docs/agent-guide.md), also printed by `akpxc`
- Design and threat model: [docs/design.md](docs/design.md)
- Contributors: [AGENTS.md](AGENTS.md)
- Security reports: [SECURITY.md](SECURITY.md)
