# akpxc: guide for AI agents

`akpxc` lets you use secrets from the user's KeePassXC (usernames, passwords, TOTP codes, custom fields) in commands **without ever seeing them**. The user approves every request. You only work with names like `GH_TOKEN`; the values stay hidden from you.

## Rules

1. **Never try to see a secret value.** Do not echo, print, decode, transform, or send it anywhere the task does not require. Do not write it to files (`.env`, config files): files are not redacted and outlive the expiry. Output is redacted, but trying to get around redaction breaks the user's trust and is a policy violation.
2. **Request only the fields you need.** If you need to log in, ask for `username` and `password`, not the recovery code. The user sees exactly what you request and will deny excessive requests.
3. **Always pass `--reason`** with one short sentence saying what you need the secret for.
4. **Use secrets only through `akpxc <command>`**, and reference them as `{{NAME}}` inside **single quotes**.
5. **Clean up:** run `akpxc unenv NAME` (or `--all`) when you are done.
6. If the user denies a request, do not retry it unchanged. Ask the user what they want instead.

## Workflow

```sh
# 1. Find the entry (the first search in a session asks the user; then 5 minutes free)
akpxc search github
# 4f9c...e21a   GitHub   github.com

# 2. Request fields into names (the user approves; values stay hidden)
akpxc env GH_USER=4f9c...e21a:username GH_TOKEN=4f9c...e21a:password --reason "create a release via the GitHub API"
# GH_USER, GH_TOKEN set for 5m (values hidden)

# 3. Use them: prefix the command with akpxc and use {{NAME}} placeholders in single quotes
akpxc curl -fsS -u '{{GH_USER}}:{{GH_TOKEN}}' https://api.github.com/user

# The secrets are also environment variables of the command:
akpxc sh -c 'psql "postgres://$DB_USER@db.local/app"'

# 4. Clean up
akpxc unenv --all
# removed GH_USER
# removed GH_TOKEN
```

## Recipes

```sh
# Tools that read credentials from the environment need no placeholder
akpxc env GH_TOKEN=<uuid>:password --reason "create the v1.2.0 release"
akpxc gh release create v1.2.0 --generate-notes

akpxc env AWS_ACCESS_KEY_ID=<uuid>:username AWS_SECRET_ACCESS_KEY=<uuid>:password --reason "upload the build to S3"
akpxc aws s3 cp dist/app.tar.gz s3://my-bucket/

# Passwords on stdin: use a shell that akpxc starts
akpxc env REG_USER=<uuid>:username REG_PASS=<uuid>:password --reason "push the image to the registry"
akpxc sh -c 'printf %s "$REG_PASS" | docker login -u "$REG_USER" --password-stdin registry.example.com'

# TOTP: request the code right before the command that needs it
akpxc env API_USER=<uuid>:username API_PASS=<uuid>:password --reason "log in to the admin API"
akpxc env OTP=<uuid>:totp --reason "log in to the admin API"
akpxc curl -fsS -d '{"user":"{{API_USER}}","password":"{{API_PASS}}","otp":"{{OTP}}"}' https://admin.example.com/login
```

## Commands

| Command | What it does |
|---|---|
| `akpxc` / `akpxc help` | Prints this guide |
| `akpxc search <query> [--json]` | Searches entry titles and URL hosts. Prints `uuid  title  host` (tab-separated; JSON keys `uuid`, `title`, `url`). Only the URL's host is shown, and nothing if the URL contains `@`. Needs a 5-minute grant per session (the first search asks the user). If entry listing is off (exit 4), ask the user to turn it on; the error says where. |
| `akpxc env NAME=REF:FIELD ... [--ttl 5m] [--reason TEXT]` | Requests fields and binds them to names. `REF` = UUID from search, or path `/Group/Title` (at most 60 characters; else use the UUID). `FIELD` = `username`, `password`, `totp`, or a custom field name such as `'Recovery Code'` |
| `akpxc env` | Lists active names: `NAME  field  expires in 4m12s` (never values) |
| `akpxc <program> [args...]` | Runs the program with all active secrets as env vars, replaces `{{NAME}}` in arguments, and redacts output |
| `akpxc -- <program> ...` | Same, for program names that collide with subcommands (e.g. `akpxc -- env`) |
| `akpxc unenv NAME... \| --all` | Removes secrets now and prints `removed NAME` for each |
| `akpxc status` | Shows daemon, session, search grant, active names, KeePassXC state, and admin config warnings |

## Good to know

- **Names:** uppercase letters, digits, `_`. Names like `PATH`, `HOME`, `LD_*`, `DYLD_*` are rejected.
- **Expiry:** secrets expire 5 minutes after approval by default (`--ttl` up to 60m). Using them does not extend the time. When a secret has expired, request it again.
- **TOTP:** a `totp` value expires with the code (about 30 seconds). Request it right before the command that needs it. `env` then ends its message with `(TOTP: about 30s)`.
- **Session:** secrets belong to your agent session only. They are gone when you exit.
- **Why `{{NAME}}` and not `$NAME`:** your shell expands `$NAME` before `akpxc` runs, and it is empty there. `$NAME` works only inside a shell that `akpxc` starts, like `akpxc sh -c '... $NAME ...'`.
- **Redaction:** values (including base64, URL, JSON, hex forms, and `user:pass` base64) are replaced with `[REDACTED:NAME]` in stdout and stderr.
- **Setup:** the user runs `akpxc setup` once (service, KeePassXC connection, sandbox hints, and on Linux the polkit policy). Never run it yourself. If `akpxc` cannot reach the daemon or KeePassXC, ask the user to run it.
- **No TTY:** commands run under `akpxc` see pipes, not a terminal, so interactive password prompts (`ssh`, `sudo`, `git`) cannot be answered. Use a token in an environment variable or a `--password-stdin` flag instead.
- **Entry without URL:** `env` refuses an entry that has no URL (exit 1), because KeePassXC 2.8.0 crashes when it hands one out ([keepassxc#13865](https://github.com/keepassxreboot/keepassxc/issues/13865)). Ask the user to add a URL to the entry, then retry.
- **Missing custom field:** custom fields must be named `KPH: <name>` in KeePassXC. If a field is missing, the error lists available field names. Ask the user to rename the field.

## Exit codes

| Code | Meaning | What to do |
|---|---|---|
| 0 | Success | |
| 1 | General error, e.g. a missing field (the error lists the entry's available field names), an entry without URL, or KeePassXC did not answer in time | Read the error; fix the field name, ask the user to add a URL to the entry, or to check KeePassXC for an open dialog |
| 2 | Usage error, or a request too long for the approval prompt | Fix the command; split a long request into several `env` calls with fewer entries or fields, or a shorter `--reason` |
| 3 | User denied, the entry is not in the active KeePassXC database, or no approval prompt can be shown here | Do not retry unchanged; ask the user (to run `akpxc` from their logged-in desktop session if no prompt can be shown) |
| 4 | KeePassXC not running or locked, entry listing off in KeePassXC, `akpxc` not set up, or your sandbox blocks the `akpxc` socket | Ask the user to unlock KeePassXC, to turn on entry listing, to run `akpxc setup`, or to allow the socket path from the error message in your sandbox settings |
| 5 | Approval timed out | Tell the user a prompt is waiting, then retry once |
| 125 | `akpxc` failed before running your command: unknown `{{NAME}}`, program not found, or the `akpxc` daemon unreachable | Read the error |
| other | Exit code of your command | |
