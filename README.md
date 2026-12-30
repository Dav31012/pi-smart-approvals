# pi-smart-approvals

[![npm version](https://img.shields.io/npm/v/pi-smart-approvals)](https://www.npmjs.com/package/pi-smart-approvals)
[![install with pi](https://img.shields.io/badge/pi-install%20npm%3Api--smart--approvals-blue)](https://pi.dev/packages/pi-smart-approvals)
[![GitHub](https://img.shields.io/badge/GitHub-Dav31012%2Fpi--smart--approvals-181717?logo=github)](https://github.com/Dav31012/pi-smart-approvals)

Hermes-style **smart approvals** for the [Pi coding agent](https://github.com/earendil-works/pi).

Pi ships no permission system. This extension adds one that behaves like Hermes Agent's
`approvals.mode: smart`: flagged shell commands are sent to a reviewer LLM, which answers
`APPROVE`, `DENY` or `ESCALATE` in one word. Only uncertain cases reach you.

- **No extra API key or service.** The reviewer is your chat model by default (`ctx.model`), so it
  follows `/model` and model cycling — or pick any model already configured in Pi.
- **Model verdict, not a rule list.** Rule-based gates ask/block on patterns; this asks a model
  whether *this* command is safe in context, and escalates only when it is unsure.
- **Zero runtime dependencies.** One TypeScript file using `node:*` built-ins only.
- **Fails closed.** Escalations with no interactive UI (print/json/rpc) are blocked.

```
flagged command ──▶ reviewer model  ──▶ APPROVE  → runs silently
                                        ├─ DENY      → blocked
                                        └─ ESCALATE  → asks you (or blocks with no UI)
```

![pi-smart-approvals demo — APPROVE runs silently, ESCALATE asks](https://raw.githubusercontent.com/Dav31012/pi-smart-approvals/main/docs/demo.gif)

## Install

```bash
pi install npm:pi-smart-approvals
```

Other ways: `pi install git:github.com/Dav31012/pi-smart-approvals` or
try it without installing with `pi -e npm:pi-smart-approvals`.

Reload with `/reload` or restart Pi.

## What it does

| Step | Behaviour |
|---|---|
| **Hardline floor** | `rm -rf /`, system dirs and `~`, `mkfs`, `dd of=/dev/sdX`, redirects to block devices, fork bombs, `reboot`/`shutdown`/`systemctl reboot`, `kill -1` — blocked outright, never reviewed, no prompt. |
| **Flagging** | ~55 dangerous-shell patterns (sudo, `rm -r/-f`, chmod/chown, disk ops, `curl \| sh`, uploads via curl/wget, `git push`/force/reset, `systemctl stop`, kill, `sed -i`, package installs, `.ssh`/credentials/`.env` access, heredoc, `python -c`, invisible Unicode, container/infra lifecycle, …). Ordinary commands run untouched and cost no model call. |
| **Reviewer** | The chat model by default (follows `/model`), or any model you choose. Same system prompt as Hermes' guardian; the command is wrapped in `<command>` after shell comments are stripped; text that forges `<command>` or chat-template markers skips the model and goes to you. `temperature: 0`, 16 tokens, thinking off. |
| **Verdicts** | Strict one-word parse: two verdicts, a condition, or "APPROVE IF…" counts as uncertain. |
| **Escalation** | `Allow once` / `Always allow this command (this session)` / `Deny`. Without an interactive UI (print/json/rpc) it fails closed. |
| **Caching** | Exact-command `APPROVE`/`DENY` verdicts are remembered for the session. Escalations and "Allow once" are never cached; "Always" lasts only for the session. |
| **Protected writes** | `write`/`edit` to `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.config/gcloud`, `~/.kube/config`, `~/.pi/agent`, shell rc files, `.env`-adjacent credential files, `/etc`, `/boot` require explicit confirmation. |

## Changing the reviewer model

Default: the **same model as the chat** (`ctx.model`), so it follows `/model` and model cycling.

```
/smart-approvals                           status (reviewer model, its source, session state)
/smart-approvals model                     pick from the available models
/smart-approvals model chat                follow the chat model again
/smart-approvals model deepseek/deepseek-v4-pro
```

A value can be `provider/model-id`, a bare `model-id`, or a display name. The choice is saved to
`~/.pi/agent/smart-approvals.json`:

```json
{
  "reviewerModel": "deepseek/deepseek-v4-pro"
}
```

`"chat"` (or `"default"`) means follow the chat model. If the configured model is not available,
the extension falls back to the chat model and says so in `/smart-approvals`.

Environment overrides:

| Variable | Effect |
|---|---|
| `PI_SMART_APPROVALS_MODEL` | Reviewer model for this run (beats the config file). `chat` = follow chat model. |
| `PI_SMART_APPROVALS` | `off` disables all checks. |
| `PI_SMART_APPROVALS_CONFIG` | Alternate path for `smart-approvals.json`. |

A local reasoning model works too: no `reasoning` option is sent, so thinking is off and the
16-token one-word verdict comes back directly.

## How it compares

| Approach | Examples | Behaviour |
|---|---|---|
| Rule gates | `pi-permission-system`, `@gotgenes/pi-permission-system`, `cc-safety-net`, `pi-hooks/permission` | Allow/deny/ask patterns; no model call, no context judgement |
| Guardrails + sandbox | `@aliou/pi-guardrails`, `pi-sandbox` | File/path policies or OS-level isolation; different layer |
| Model reviewers needing an external service | `pi-warden`, `pi-jev` (TypeSafe Jev / OpenRouter keys) | Model judgement, but a separate API key and service |
| **pi-smart-approvals** | this package | Reviewer is your chat model — no extra key; `APPROVE` / `DENY` / `ESCALATE`, only uncertain commands ask you |

## Notes

- Extensions run with your permissions; review the source before installing third-party ones.
  This extension has no runtime dependencies (only `node:*` built-ins).
- Don't stack it with rule-based permission extensions such as `pi-permission-system`: two gates
  both run and the stricter prompt wins, so remove the other one
  (`pi remove npm:pi-permission-system`).
- The reviewer call is not added to Pi's session usage counter.

## License

MIT
