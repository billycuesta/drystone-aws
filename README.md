# Drystone

Drystone is an AWS account audit engine that works inside [Claude Code](https://claude.com/claude-code). The engine collects the evidence (account snapshots) and keeps the phase scripts, the logbook, findings, client questions and phase closures. Claude Code provides the conversation and uses Drystone through an MCP server.

See [GLOSSARY.md](GLOSSARY.md) for audit terminology and its Spanish UI equivalents.

## Architecture

![Drystone inside Claude Code](docs/diagrams/drystone-claude-code.svg)

Interactive version with links to the source: [docs/diagrams/drystone-claude-code.html](docs/diagrams/drystone-claude-code.html).

- **Launcher** (`drystone audit <project>`): starts Claude Code with only Drystone's tools and web search, in the default permission mode, on Sonnet, with the auditor conduct rules and the visual mod.
- **MCP server**: exposes Drystone's tools (evidence reading, phase status, logbook, findings, phase closure, snapshots and live AWS reads). Sensitive actions ask for confirmation in a dialog.
- **Python engine**: read-only AWS collectors, phase scripts, an append-only logbook and secret masking. It does not depend on Claude Code.
- **Scribe** (*Stop* hook): at the end of each turn it records what belongs in the logbook.
- **Visual mod**: welcome logo, status band above the prompt, side pane and the `/phase`, `/pending` and `/summary` commands.
- **Project on disk** (`~/.local/share/drystone/projects/<project>/`): snapshots, logbook and state. It is the single source of truth. Treat the project directory as private. Preserve `.credential-marker-key` in private project backups: item 7.7 uses it to retain finding decisions across captures. If the file is lost or unusable, restore the original; Drystone pauses new credential proposals rather than replacing the key when proposals already exist.

The assistant replies in the language of each question. The interface uses the project's language (English or Spanish), while command names and the base phase catalog are in English.

## Requirements and installation

Python ≥ 3.11 and Claude Code are required. To install the `drystone` command from this repository:

```bash
uv tool install --editable .
```

For development: `uv sync --extra dev`.

## Project commands

```bash
drystone audit --new <name>      # create a project from the session
drystone audit <project>         # open a saved project by slug
drystone project list            # show saved projects, newest opened first
drystone project delete <name>   # permanently delete a project by slug
```

Deletion shows the snapshot and logbook entry counts and requires typing the exact project slug. Close any running audit sessions first. To keep evidence snapshots, export them with `drystone snapshot export <project>` before deleting.

Without arguments, `drystone` prints its help. The `verify`, `logs` and `ai` subcommands are also available. Projects are stored in `$XDG_DATA_HOME/drystone/projects`, or `~/.local/share/drystone/projects` when it is not set, with private permissions.

## Development

```bash
uv run --extra dev pytest
uv run --extra dev ruff check drystone tests
uv run --extra dev ruff format --check drystone tests
```

## License and attribution

Drystone is licensed under the [Apache License 2.0](LICENSE). It includes portions derived from [Prowler](https://github.com/prowler-cloud/prowler), also under Apache 2.0; see [NOTICE](NOTICE) for attribution.
