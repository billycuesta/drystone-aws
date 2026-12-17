"""``drystone`` entry point.

Without arguments it prints help for opening or creating an audit. Subcommands
provide project settings, evidence verification, run logs, and AI configuration.
"""

import argparse
import sys
import time
from pathlib import Path
from typing import TextIO

from drystone import crash
from drystone.ai.backends import get_backend
from drystone.ai.config import (
    DEFAULT_STYLE,
    LANGUAGE_NAMES,
    RESPONSE_STYLES,
    AIConfig,
    ConfigError,
    configured_setting,
    default_language,
    load_config,
    save_config,
)
from drystone.audit.integrity import (
    CONVERSATION_LOG,
    LIVE_READ,
    LIVE_READ_TEMP,
    verify_snapshot,
)
from drystone.cli import actions, update_check
from drystone.cli.actions import ORIGIN_FLAG_ADVICE, ORIGIN_WARNING, has_origin_anchor
from drystone.cli.style import sanitize_text
from drystone.collect import drystone_commit, drystone_version
from drystone.core.errors import UserError
from drystone.core.runlog import (
    RunLog,
    command_from_args,
    latest_log_file,
    log_directory,
    monotonic_ms_since,
)
from drystone.crash.bundle import crash_directory
from drystone.crash.redact import neutralize_untrusted
from drystone.project.models import FRAMEWORKS, NO_FRAMEWORK, PROJECT_LANGUAGES
from drystone.project.store import ProjectError, save_language

EXIT_OK = 0
EXIT_ERROR = 1


_EPILOG = """\
commands:
  create an audit        drystone audit --new <name>
  open an audit          drystone audit <project>
  list projects          drystone project list
  open reports           drystone project reports <project> [--latest]
  delete a project       drystone project delete <name>
  set a framework        drystone project framework <project> <framework>
  restart an audit       drystone project restart <project>
  export evidence        drystone snapshot export <project> --output <file.tar.gpg>
  import evidence        drystone snapshot import <file.tar.gpg> --new <name>
  import into a project  drystone snapshot import <file.tar.gpg> <project>

Snapshot export is encrypted with a password through gpg (AES256). Only the
evidence travels: not the audit state (phases, decisions or logbook).
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="drystone",
        description="Collect and verify AWS evidence snapshots.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"drystone {drystone_version()}")
    parser.add_argument("--no-color", action="store_true", help="disable colored output")
    commands = parser.add_subparsers(dest="command", metavar="command")

    def add_verification_options(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--root", help="expected root hash recorded out of band")
        sub.add_argument("--require-signature", action="store_true", help="require hashes.json.sig")
        sub.add_argument(
            "--signer",
            type=_fingerprint,
            help="expected signer fingerprint (40 or 64 hex chars); requires a signature",
        )

    verify = commands.add_parser("verify", help="verify snapshot integrity hashes")
    verify.add_argument("snapshot", type=Path, help="snapshot directory")
    add_verification_options(verify)
    logs = commands.add_parser("logs", help="inspect run logs")
    logs_commands = logs.add_subparsers(dest="logs_command", metavar="logs-command", required=True)
    logs_commands.add_parser("path", help="print the run log directory and latest log file")
    ai = commands.add_parser("ai", help="configure or inspect AI backend")
    ai_commands = ai.add_subparsers(dest="ai_command", metavar="ai-command", required=True)
    ai_commands.add_parser("status", help="show AI backend status")
    configure = ai_commands.add_parser("configure", help="save AI backend configuration")
    configure.add_argument("--backend", choices=("claude-code", "anthropic-api"), required=True)
    configure.add_argument("--model", help="optional model name")
    configure.add_argument(
        "--language", choices=tuple(LANGUAGE_NAMES), help="first explanation language"
    )
    configure.add_argument("--style", choices=RESPONSE_STYLES, help="response style")
    mcp = commands.add_parser("mcp", help="serve a saved audit project over MCP stdio")
    mcp.add_argument("--project", required=True, help="project slug")
    mcp.add_argument("--pending", action="store_true", help="allow a project not yet created")
    mcp.add_argument("--name", help="name of the pending project")
    mcp.add_argument("--projects-dir", type=Path, help="override the saved projects directory")
    audit = commands.add_parser("audit", help="open or create an audit project in Claude Code")
    audit_target = audit.add_mutually_exclusive_group(required=True)
    audit_target.add_argument("slug", nargs="?", help="saved project slug")
    audit_target.add_argument("--new", metavar="NAME", help="create a project from the session")
    project = commands.add_parser("project", help="manage saved audit projects")
    project_commands = project.add_subparsers(dest="project_command", required=True)
    project_commands.add_parser("list", help="list saved projects")
    delete = project_commands.add_parser("delete", help="permanently delete a saved project")
    delete.add_argument("slug", metavar="name", help="saved project slug")
    reports = project_commands.add_parser(
        "reports", help="open a saved project's reports folder in the default app"
    )
    reports.add_argument("slug", metavar="project", help="saved project slug")
    reports.add_argument("--latest", action="store_true", help="open the newest report instead")
    reports.add_argument("--projects-dir", type=Path, help="override the saved projects directory")
    language = project_commands.add_parser("language", help="set a saved project's language")
    language.add_argument("slug", help="saved project slug")
    language.add_argument("language", choices=PROJECT_LANGUAGES)
    restart = project_commands.add_parser(
        "restart", help="archive a project's audit work and keep its evidence"
    )
    restart.add_argument("slug", metavar="project", help="saved project slug")
    framework_setting = project_commands.add_parser(
        "framework", help="set a saved project's framework"
    )
    framework_setting.add_argument("slug", metavar="project", help="saved project slug")
    framework_setting.add_argument(
        "framework",
        choices=(*FRAMEWORKS, NO_FRAMEWORK),
        help="supported framework, or none (no framework references)",
    )
    framework = commands.add_parser("framework", help="inspect framework reference format")
    framework_commands = framework.add_subparsers(dest="framework_command", required=True)
    framework_commands.add_parser(
        "schema", help="print reference JSON schema and synthetic example"
    )
    snapshot = commands.add_parser("snapshot", help="export or import encrypted evidence snapshots")
    transfer_commands = snapshot.add_subparsers(dest="snapshot_command", required=True)
    export_parser = transfer_commands.add_parser(
        "export", help="export an encrypted evidence snapshot (gpg password)"
    )
    export_parser.add_argument("project", help="saved project slug to export from")
    export_parser.add_argument(
        "--snapshot",
        help="full snapshot to export; omit for the most recent finished full snapshot "
        "(by capture time), with its inventory and complement snapshots",
    )
    export_parser.add_argument(
        "--output",
        type=Path,
        help="encrypted file to write; defaults to <project>-<last exported snapshot>.tar.gpg",
    )
    import_parser = transfer_commands.add_parser(
        "import", help="import an encrypted evidence snapshot (gpg password)"
    )
    import_parser.add_argument("file", type=Path, help="encrypted snapshot file to import")
    import_target = import_parser.add_mutually_exclusive_group(required=True)
    import_target.add_argument("project", nargs="?", help="existing saved project slug")
    import_target.add_argument(
        "--new", metavar="NAME", help="create a new project with this name from the snapshot"
    )
    hook = commands.add_parser("hook", help="run a Claude Code audit hook")
    hooks = hook.add_subparsers(dest="hook_command", required=True)
    hooks.add_parser("stop", help="archive the latest turn from a Stop payload")
    hooks.add_parser("extract", help="annotate pending audit turns")
    capture = commands.add_parser("capture")  # Internal worker; omitted from public help.
    capture_commands = capture.add_subparsers(
        dest="capture_command", metavar="command", required=True
    )
    capture_run = capture_commands.add_parser("run")
    capture_run.add_argument("--project", required=True)
    capture_run.add_argument("--projects-dir", required=True, type=Path)
    capture_run.add_argument("--job", required=True)
    return parser


def main(
    argv: list[str] | None = None,
    *,
    out: TextIO | None = None,
    err: TextIO | None = None,
    session_factory: actions.SessionFactory = actions.boto3_session,
) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    run_started = time.monotonic()
    raw_args = list(sys.argv[1:] if argv is None else argv)
    # Internal commands are silent and keep their state in the project.
    command = next((arg for arg in raw_args if arg != "--no-color"), None)
    if command == "hook":
        from drystone.mcp.scribe.hook import run_hook

        return run_hook(build_parser().parse_args(raw_args).hook_command, sys.stdin)
    if command == "capture":
        from drystone.mcp.capture.runner import run_capture

        args = build_parser().parse_args(raw_args)
        try:
            ok = run_capture(
                args.project, args.projects_dir, args.job, session_factory=session_factory
            )
        except (OSError, ValueError):
            return EXIT_ERROR
        return EXIT_OK if ok else EXIT_ERROR
    with RunLog(command=command_from_args(argv), args=raw_args) as runlog:
        runlog.run_start(version=drystone_version(), git_commit=drystone_commit())
        try:
            parser = build_parser()
            args = parser.parse_args(argv)
            if args.command is None:
                parser.print_help(file=out)
                exit_code = EXIT_OK
            elif args.command == "framework":
                from drystone.mcp.framework import schema_output

                print(schema_output(), end="", file=out)
                exit_code = EXIT_OK
            elif args.command == "logs":
                exit_code = _logs(args, out, current=runlog.path)
            elif args.command == "ai":
                exit_code = _ai(args, out)
            elif args.command == "verify":
                exit_code = _verify(
                    args.snapshot, args.root, args.require_signature, args.signer, out
                )
            elif args.command == "mcp":
                from drystone.mcp.server import serve_project

                if args.name is not None and not args.pending:
                    raise UserError("--name requires --pending")
                try:
                    serve_project(
                        args.project, base=args.projects_dir, pending=args.pending, name=args.name
                    )
                except ProjectError as exc:
                    raise UserError(str(exc)) from exc
                exit_code = EXIT_OK
            elif args.command == "audit":
                from drystone.mcp.launcher import launch_audit

                update_check.notify_if_outdated(err, _update_notice_language(args.slug))
                try:
                    if args.new is None:
                        launch_audit(args.slug)
                    else:
                        launch_audit(args.new, new=True)
                except (ProjectError, OSError) as exc:
                    raise UserError(str(exc)) from exc
                exit_code = EXIT_OK
            elif args.command == "snapshot":
                from drystone.mcp.i18n import engine_text
                from drystone.project.models import resolve_project_language
                from drystone.project.store import load_project, project_dir
                from drystone.project.transfer import TransferError, import_snapshot
                from drystone.project.transfer import export as export_snapshot

                if args.snapshot_command == "import" and args.new is not None:
                    saved = None
                    directory = None
                    language = resolve_project_language()
                else:
                    saved = load_project(args.project)
                    directory = project_dir(args.project)
                    language = resolve_project_language(saved.language)
                try:
                    if args.snapshot_command == "export":
                        result = export_snapshot(
                            directory,
                            snapshot=args.snapshot,
                            destination=args.output,
                            account_id=saved.account_id,
                            partition=saved.partition,
                        )
                        message = engine_text("transfer.export_success", language, path=result)
                    else:
                        result = import_snapshot(
                            args.file,
                            directory,
                            account_id=saved.account_id if saved else None,
                            partition=saved.partition if saved else None,
                            new=args.new,
                        )
                        imported = ", ".join(result.imported)
                        skipped = ", ".join(result.skipped)
                        message = engine_text(
                            "transfer.import_success", language, imported=imported, skipped=skipped
                        )
                except TransferError as exc:
                    raise UserError(engine_text(exc.key, language, **exc.values)) from exc
                except ValueError as exc:
                    raise UserError(str(exc)) from exc
                print(message, file=out)
                exit_code = EXIT_OK
            elif args.command == "project":
                from drystone.cli.projects import (
                    delete_project,
                    open_reports,
                    print_projects,
                    restart_project,
                    set_framework,
                )

                if args.project_command == "list":
                    update_check.notify_if_outdated(err, _update_notice_language(None))
                    print_projects(out)
                elif args.project_command == "delete":
                    delete_project(args.slug, sys.stdin, out)
                elif args.project_command == "reports":
                    open_reports(args.slug, args.latest, out, args.projects_dir)
                elif args.project_command == "restart":
                    restart_project(args.slug, sys.stdin, out)
                elif args.project_command == "framework":
                    set_framework(args.slug, args.framework, out)
                else:
                    try:
                        save_language(args.slug, args.language)
                    except (ProjectError, OSError) as exc:
                        raise UserError(str(exc)) from exc
                    print(f"Project {args.slug!r} language set to {args.language}", file=out)
                exit_code = EXIT_OK
            else:
                raise UserError(f"unknown command: {args.command}")
        except SystemExit as exc:
            exit_code = _system_exit_code(exc)
            runlog.run_end(exit_code=exit_code, duration_ms=monotonic_ms_since(run_started))
            raise
        except KeyboardInterrupt as exc:
            runlog.exception(exc)
            print("drystone: interrupted", file=err)
            exit_code = EXIT_ERROR
        except Exception as exc:  # noqa: BLE001 - CLI top-level reporting
            runlog.exception(exc)
            print(f"drystone: error: {neutralize_untrusted(str(exc))}", file=err)
            if not crash.is_expected_error(exc):
                try:
                    crash.handle_crash(
                        crash.CrashContext(
                            exception=exc,
                            runlog=runlog,
                            command=command_from_args(argv),
                            args=raw_args,
                        ),
                        # Crash diagnostics never go to stdout, which may be piped data.
                        out=err,
                        err=err,
                    )
                except KeyboardInterrupt as crash_exc:
                    runlog.exception(crash_exc)
                    message = "drystone: crash report interrupted"
                    if _crash_bundle_exists(runlog.run_id):
                        message += "; local bundle kept"
                    print(message, file=err)
                except Exception as crash_exc:  # noqa: BLE001 - preserve original failure
                    runlog.exception(crash_exc)
                    message = neutralize_untrusted(str(crash_exc))
                    print(f"drystone: crash reporter failed: {message}", file=err)
            exit_code = EXIT_ERROR
        runlog.run_end(exit_code=exit_code, duration_ms=monotonic_ms_since(run_started))
        return exit_code


def _update_notice_language(slug: str | None) -> str:
    """Project language for the update notice; the global default when none applies."""
    from drystone.project.models import resolve_project_language
    from drystone.project.store import load_project

    language = resolve_project_language()
    if slug is not None:
        try:
            language = resolve_project_language(load_project(slug).language)
        except Exception:  # noqa: BLE001 - a notice language must not fail the command
            pass
    return language


def _system_exit_code(exc: SystemExit) -> int:
    if exc.code is None:
        return EXIT_OK
    if isinstance(exc.code, int):
        return exc.code
    return EXIT_ERROR


def _crash_bundle_exists(run_id: str) -> bool:
    try:
        return any(
            path.is_dir() and path.name.endswith(run_id) for path in crash_directory().glob("*")
        )
    except OSError:
        return False


def _logs(args: argparse.Namespace, out: TextIO, *, current: Path | None = None) -> int:
    if args.logs_command == "path":
        directory = log_directory()
        latest = latest_log_file(directory, exclude=current)
        print(f"Directory: {directory}", file=out)
        print(f"Latest: {latest if latest is not None else '(none)'}", file=out)
        return EXIT_OK
    raise UserError(f"unknown logs command: {args.logs_command}")


def _ai(args: argparse.Namespace, out: TextIO) -> int:
    if args.ai_command == "configure":
        try:
            previous = load_config()
        except ConfigError:
            previous = None  # An explicit configure may repair an invalid file.
        language = args.language or configured_setting(previous, "language", default_language())
        style = args.style or configured_setting(previous, "style", DEFAULT_STYLE)
        config = AIConfig(backend=args.backend, model=args.model, language=language, style=style)
        save_config(config)
        print("Saved AI configuration", file=out)
        return EXIT_OK
    config = load_config() or AIConfig()
    backend = get_backend(config)
    available, reason = backend.available()
    print(f"Backend: {config.backend}", file=out)
    print(f"Model: {config.model or '(default)'}", file=out)
    print(f"Language: {config.language or default_language()}", file=out)
    print(f"Style: {config.style}", file=out)
    print(f"Available: {'yes' if available else 'no'}", file=out)
    print(f"Reason: {reason}", file=out)
    return EXIT_OK


def _fingerprint(value: str) -> str:
    normalized = "".join(value.split()).upper()
    if len(normalized) not in (40, 64) or any(c not in "0123456789ABCDEF" for c in normalized):
        raise argparse.ArgumentTypeError("signer must be a 40 or 64 character hex fingerprint")
    return normalized


def _verify(
    snapshot_dir: Path,
    root: str | None,
    require_signature: bool,
    signer: str | None,
    out: TextIO,
) -> int:
    report = verify_snapshot(
        snapshot_dir,
        expected_root=root,
        require_signature=require_signature or signer is not None,
        expected_signer=signer,
    )
    for name, category in report.categories.items():
        line = f"{name}: {'OK' if category.ok else 'FAIL'} {category.message}".rstrip()
        print(sanitize_text(line), file=out)
    print(sanitize_text(f"Root: {report.root or '(none)'}"), file=out)
    derived_areas = []
    for area, patterns in (
        ("conversations", (CONVERSATION_LOG,)),
        ("live", (LIVE_READ, LIVE_READ_TEMP)),
    ):
        directory = snapshot_dir / area
        if directory.is_dir() and any(
            path.is_file()
            and not path.is_symlink()
            and any(pattern.fullmatch(path.name) for pattern in patterns)
            for path in directory.iterdir()
        ):
            derived_areas.append(f"{area}/")
    if derived_areas:
        print(
            f"Derived files: {', '.join(derived_areas)} — NOT covered by "
            "evidence root or signature",
            file=out,
        )
    if report.ok and not has_origin_anchor(report, root):
        print(ORIGIN_WARNING + ORIGIN_FLAG_ADVICE, file=out)
    return EXIT_OK if report.ok else EXIT_ERROR
