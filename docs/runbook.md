# Audit session runbook

Start an audit with `drystone audit <project>` or `drystone audit --new <name>`.
The launcher passes `--prompt-suggestions false` to Claude Code so its input box
cannot offer ready-to-send next actions (including account operations or audit
decisions). It sets `CLAUDE_CODE_ENABLE_AWAY_SUMMARY=0` only for the launched
process, so an automatic away recap does not occupy the session after an answer.
These are Claude Code UI controls, not restrictions on the auditor's own prompts.
Do not use a plain `claude` invocation for an audit: it does not apply these controls.

Manual check in Claude Code: open both a saved and a new audit project, ask a
read-only question, and confirm there is no ghost-text suggested action in the
input box after the reply and no automatic away summary that delays the next
question. Confirm the settings remain confined to the audit session.
