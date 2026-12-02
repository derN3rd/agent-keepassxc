---
name: translate-prompts
description: Use when internal/approve/locales/en.json changed, TestLocalesUpToDate fails, or a language is added. Translates akpxc's approval-prompt strings, one Opus subagent per language.
---

# Translate approval prompts

`internal/approve/locales/en.json` holds the text akpxc shows in the OS approval prompt. It is the source. Translations sit next to it as `<code>.json`. Nothing else is translated: CLI output, errors, and docs stay English (AGENTS.md, design D14, D33).

**The prompt is what the user approves.** A translation that drops, softens, or changes any part of the request is a security bug (AGENTS.md invariant 6).

## Languages

The most common first languages of developers after English, by developer population per country (GitHub Octoverse). To add one, add a row and run the skill for it.

| Code | Language | loctable key |
|---|---|---|
| zh-CN | Chinese (Simplified) | zh_CN |
| es | Spanish | es |
| pt-BR | Portuguese (Brazil) | pt_BR |
| hi | Hindi | hi |
| ja | Japanese | ja |
| de | German | de |
| ru | Russian | ru |
| fr | French | fr |
| id | Indonesian | id |
| ko | Korean | ko |
| tr | Turkish | tr |
| vi | Vietnamese | vi |
| pl | Polish | pl |
| uk | Ukrainian | uk |

`approve.Lang` maps the user's first preferred macOS language to these codes. A new code with an unusual tag (like `zh-Hans`) may need a case there.

## How macOS shows the text

macOS wraps our text in its own sentence, in the user's macOS language: key `APP_ASKING_AUTH` in coreautha's `UIAgent.loctable`. The first `%@` becomes `akpxc`, the second our whole text. For example, English `%@ is trying to %@.` gives "akpxc is trying to allow Claude Code … to read these KeePassXC fields for 5 minutes: …". German `„%@“ möchte %@.` needs text that continues after "möchte". Hindi puts our text in quotes in the middle of its sentence.

```sh
LOC=/System/Library/Frameworks/LocalAuthentication.framework/Support/coreautha.bundle/Contents/Resources/UIAgent.loctable
plutil -convert json -o - "$LOC" | python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]]["APP_ASKING_AUTH"].replace("%[tt]@", "%@"))' <loctable key>
```

## Steps

1. `SRC=$(shasum -a 256 internal/approve/locales/en.json | cut -c1-12)`.
2. For each language, read the macOS sentence with the command above. This needs macOS. Elsewhere, keep the `macos` value of the existing file.
3. Spawn one subagent per language, **all in one message** so they run in parallel: Agent tool with `subagent_type: "general-purpose"`, `model: "opus"`, `effort: "high"`, and the prompt below.
4. **Review the back-translations** in the replies against `en.json`. Each must still say who is allowed what, for how long, and that the reason is the agent's and unverified. On any drift, send that agent the problem and let it fix the file.
5. `go test ./internal/approve/` must pass. `go test -v -run TestEveryLocaleShowsWholeRequest ./internal/approve/` prints every prompt as macOS shows it. Show those to the user, and put them in the PR description so native speakers can review them before merge.

## Subagent prompt

Fill in `<…>`.

```text
Translate akpxc's approval-prompt strings into <Language> (<code>). Write internal/approve/locales/<code>.json. Do not edit any other file.

Read first: internal/approve/locales/en.json (the source), internal/approve/locale.go and message.go (how the strings are used), and docs/design.md §6.3 and §7.2 (what the prompt is for). If <code>.json exists, keep its wording where the English did not change (`git show HEAD:internal/approve/locales/en.json` is the previous English).

The user reads our text inside macOS's own sentence, in <Language>:
  <macOS sentence>
The first %@ is "akpxc". The second is our whole text: the "search" or the "read" line, then entry lines with one "field" line per field, the "totp" line, and the "reason" line. Write "search" and "read" so they continue that sentence grammatically.

File: the same keys as en.json, plus
  "macos": "<macOS sentence>" (copy it exactly, including any non-breaking spaces)
  "source": "<SRC>"

Rules:
- This prompt is what the user approves. Keep every part and its exact meaning: who is allowed (the agent, %[1]s), what (search entry titles and URLs, or read these fields), how long (%[2]s), and that the reason comes from the agent and is unverified. Never soften, strengthen, or drop anything.
- Keep the format verbs exactly as in en.json (%[1]s, %[2]s, %[1]d). You may reorder them. Use no other "%".
- "minutes" must be grammatical for every number from 2 to 60. If your language changes the noun with the number, use the standard abbreviation.
- Keep "KeePassXC" and "TOTP" as they are.
- Use the short, plain register of macOS system dialogs in <Language>. The dialog is narrow, so keep lines short.
- Run `go test ./internal/approve/` and fix your file until no failure names <code>. Other languages are being written at the same time; ignore their failures.

Reply with the file path, then one line per key: the key, your text, and a literal English back-translation.
```
