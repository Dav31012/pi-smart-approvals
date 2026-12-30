# Changelog

## [0.1.1] - 2026-12-30

### Changed

- Compact reviewer prompts: system prompt 2,104 → 1,346 chars and the user prompt template
  231 → 47 chars (plus the command itself). Roughly 40% fewer input tokens per flagged command
  (~350 instead of ~590), same three-way rules and strict verdict parsing.

## [0.1.0] - 2026-12-30

### Added

- Hermes-style smart approvals for Pi: hardline blocklist, dangerous-command flagging, and an
  LLM reviewer answering `APPROVE` / `DENY` / `ESCALATE` (strict one-word parse, fail-closed).
- Reviewer model defaults to the chat model (`ctx.model`) and can be changed with
  `/smart-approvals model [chat | provider/model-id]`, saved to `~/.pi/agent/smart-approvals.json`,
  or overridden per run with `PI_SMART_APPROVALS_MODEL`.
- `/smart-approvals` status command; `PI_SMART_APPROVALS=off` kill switch.
- Protected-path confirmation for `write`/`edit` (SSH, GPG, cloud credentials, shell rc files,
  `~/.pi/agent`, `/etc`, `/boot`).
- Session cache for exact-command verdicts, "Always allow this command (this session)", and
  serialized prompts for parallel tool calls.
