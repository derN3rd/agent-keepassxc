# agent-keepassxc

Let AI agents use your KeePassXC secrets without ever seeing them.

```sh
akpxc search github
akpxc env GH_TOKEN=<uuid>:password --reason "call the GitHub API"   # you approve with Touch ID
akpxc curl -H 'Authorization: Bearer {{GH_TOKEN}}' https://api.github.com/user   # output redacted
akpxc unenv GH_TOKEN
```

- Every request shows you which agent wants which fields of which entry, for how long, and why. You approve with Touch ID, Windows Hello, or your system password, which the agent cannot fake.
- Secrets live only in memory, expire after 5 minutes, and are redacted from command output.
- Works with KeePassXC 2.8.0+ on macOS and Linux (Windows: tier 2).

**Status:** design phase. See [docs/design.md](docs/design.md).

- Agents: [docs/agent-guide.md](docs/agent-guide.md) (also printed by `akpxc`)
- Contributors: [AGENTS.md](AGENTS.md)
