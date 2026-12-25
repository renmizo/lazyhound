"""CLI entry point for LazyHound."""

from __future__ import annotations

import json
import shlex
import sys

import click

from lazyhound import __version__
from lazyhound.headless import run_headless

_SEVERITIES = ["info", "low", "medium", "high", "critical"]
_WORKFLOW_VERBS = ["collect", "analyze", "scan", "report", "search"]


@click.group(invoke_without_command=True)
@click.option("--config", "-c", default=None, help="Path to YAML config file")
@click.option("--profile", "-p", default=None, help="Config profile name")
@click.option("--project", default=None,
              help="Project folder to run against (default: discover from cwd)")
@click.option("--collection", default=None,
              help="Collection id to operate on (overrides the active pointer)")
@click.option("--json", "json_out", is_flag=True,
              help="Emit structured JSON (supported commands); human output goes to stderr")
@click.option("--fail-on", type=click.Choice(_SEVERITIES), default=None,
              help="Exit non-zero (4) if a finding at or above this severity is produced")
@click.option("--quiet", is_flag=True, help="Suppress progress/banner output")
@click.option("--theme", default=None, metavar="NAME",
              help="Output colour theme (built-in or a project custom theme)")
@click.option("-e", "--exec", "exec_cmd", default=None, metavar="COMMAND",
              help='Run one interactive command non-interactively, '
                   'e.g. -e "analyze run"')
@click.pass_context
def main(ctx: click.Context, config: str | None, profile: str | None,
         project: str | None, collection: str | None, json_out: bool,
         fail_on: str | None, quiet: bool, theme: str | None,
         exec_cmd: str | None) -> None:
    """LazyHound – Active Directory & Entra attack-path analysis.

    \b
    Run with no subcommand to launch the interactive shell. To run one command
    non-interactively (scripts and AI agents), use the exact command you'd type
    at the prompt:
      lazyhound exec "analyze run"        # or:  lazyhound -e "analyze run"
      lazyhound exec collect run          # quote only when a value has spaces
      lazyhound --json exec "analyze run" # headless flags go OUTSIDE the quotes
    """
    ctx.ensure_object(dict)
    ctx.obj["config_path"] = config
    ctx.obj["profile"] = profile
    ctx.obj["project"] = project
    ctx.obj["collection"] = collection
    ctx.obj["json_out"] = json_out
    ctx.obj["fail_on"] = fail_on
    ctx.obj["quiet"] = quiet
    ctx.obj["theme"] = theme

    # -e is a shorthand for the `exec` subcommand; a real subcommand always
    # takes precedence, so -e is honored only when none was invoked.
    if exec_cmd is not None and ctx.invoked_subcommand is None:
        try:
            argv = shlex.split(exec_cmd)
        except ValueError as e:
            click.echo(f"Could not parse command: {e}", err=True)
            ctx.exit(1)
        ctx.exit(_run_exec(argv, ctx.obj))

    if ctx.invoked_subcommand is None:
        # Launch interactive shell
        from lazyhound.config import Config
        cfg = Config.load(path=config, profile=profile)
        from lazyhound.shell import InteractiveShell
        shell = InteractiveShell(config=cfg)
        shell.run()


def _argv_from_tokens(tokens: tuple[str, ...]) -> list[str]:
    """Normalize `exec`'s raw tokens to a REPL token list without double-parsing.

    One token is the quoted-string form ("analyze run") and is shlex-split.
    Many tokens mean the real shell already tokenized (and preserved any quoted
    value as a single token), so they are used verbatim. May raise ``ValueError``
    on unbalanced quotes in the one-token form.
    """
    if len(tokens) == 1:
        return shlex.split(tokens[0])
    return list(tokens)


# Headless-only options that must precede `exec`. Deliberately excludes
# --json and --profile/-p: those are ALSO valid interactive command flags
# (e.g. `scan run --profile strict`, export/search `--json`), so inside the
# command they belong to the command, not to lazyhound.
_HEADLESS_ONLY_FLAGS = frozenset({
    "--fail-on", "--collection", "--project", "--config", "--quiet", "--theme",
})


def _run_exec(argv: list[str], obj: dict) -> int:
    """Dispatch a normalized [verb, *rest] token list through run_headless."""
    if not argv:
        click.echo("exec: no command given", err=True)
        return 1
    # A headless-only flag placed after exec would otherwise be silently
    # swallowed into the command (e.g. --fail-on would never gate). Diagnose it.
    for tok in argv:
        name = tok.split("=", 1)[0]
        if name in _HEADLESS_ONLY_FLAGS:
            click.echo(
                f"{name} is a lazyhound option and must come before exec, "
                f'e.g.  lazyhound {name} <value> exec "<command>"',
                err=True,
            )
            return 1
    return run_headless(
        argv[0], argv[1:],
        theme=obj.get("theme"),
        project=obj.get("project"),
        config=obj.get("config_path"),
        collection=obj.get("collection"),
        json_out=obj.get("json_out", False),
        fail_on=obj.get("fail_on"),
        quiet=obj.get("quiet", False),
    )


@main.command(
    "exec",
    context_settings={"ignore_unknown_options": True, "allow_extra_args": True},
)
@click.argument("tokens", nargs=-1, type=click.UNPROCESSED)
@click.pass_context
def exec_command(ctx: click.Context, tokens: tuple[str, ...]) -> None:
    """Run one interactive command non-interactively.

    \b
    The command is exactly what you'd type at the REPL prompt:
      lazyhound exec collect run
      lazyhound exec "search info --name 'John Smith'"
    """
    try:
        argv = _argv_from_tokens(tokens)
    except ValueError as e:
        click.echo(f"Could not parse command: {e}", err=True)
        sys.exit(1)
    sys.exit(_run_exec(argv, ctx.obj))


@main.command("commands")
@click.option("--json", "json_out", is_flag=True, help="Emit the command tree as JSON")
def commands_cmd(json_out: bool) -> None:
    """List the workflow verbs and their subcommands (for discovery/automation)."""
    from lazyhound.shell import WORKFLOW_VERBS, VERB_SUBCOMMANDS

    verbs = [v for v in _WORKFLOW_VERBS if v in WORKFLOW_VERBS]
    tree = {v: sorted(VERB_SUBCOMMANDS[v]) for v in verbs}
    usage = 'run a command with:  lazyhound exec "<verb> <sub> …"'
    if json_out:
        click.echo(json.dumps({"verbs": verbs, "tree": tree, "usage": usage}, indent=2))
    else:
        for v in verbs:
            click.echo(f"{v}: {', '.join(tree[v])}")
        click.echo(f"\n{usage}")


@main.command()
def version() -> None:
    """Show version information."""
    from lazyhound.formatting import _render_logo, console
    _render_logo()
    console.print(f"\n[bold]LazyHound[/bold] v{__version__}")


def _scaffold_project(project_dir, force: bool = False, echo=None):
    """Create/verify a project folder: config, subdirs, and databases.

    Everything (config, databases, logs, reports) lives inside the
    project folder so nothing is scattered across the system.  The written
    config pins ``paths.base_dir`` to the folder's *absolute* path, so all
    relative paths resolve there regardless of the current working directory.

    Returns the path to the project's ``lazyhound.yml``.  *echo* is an optional
    ``callable(str)`` used for progress output (e.g. ``click.echo``).
    """
    from pathlib import Path
    from lazyhound.config import Config

    echo = echo or (lambda _msg: None)
    project = Path(project_dir).expanduser().resolve()
    project.mkdir(parents=True, exist_ok=True)

    # 1. Write YAML config inside project folder, base_dir pinned to it.
    config_path = project / "lazyhound.yml"
    if config_path.exists() and not force:
        echo(f"Config already exists: {config_path} (use --force to overwrite)")
    else:
        template = Config.generate_template(base_dir=str(project))
        config_path.write_text(template, encoding="utf-8")
        echo(f"Config: {config_path}")

    # 2. Create subdirectories (all under the project folder).
    subdirs = {
        "logs":        project / "logs",
        "reports":     project / "reports",
        "exports":     project / "exports",
    }
    for label, d in subdirs.items():
        d.mkdir(parents=True, exist_ok=True)
        echo(f"  {label + '/':15s} {d}")

    # 2b. Drop editable report templates (one Markdown file per report type).
    from lazyhound.finder.reports.report_template import scaffold_templates
    templates_dir = project / "templates"
    written = scaffold_templates(templates_dir)
    echo(f"  {'templates/':15s} {templates_dir}  ({len(written)} report templates)")

    # 2c. Drop a sample colour theme (themes/*.yml are auto-discovered).
    from lazyhound.theming import scaffold_themes
    themes_dir = project / "themes"
    tw = scaffold_themes(themes_dir)
    echo(f"  {'themes/':15s} {themes_dir}  ({len(tw)} example theme)")

    # 2d. Drop editable report definitions (reports/*.yml are auto-discovered;
    # a project copy shadows the built-in and new files add new report types).
    from lazyhound.finder.reports.report_defs import scaffold_report_defs
    reports_dir = project / "reports"
    rw = scaffold_report_defs(reports_dir)
    echo(f"  {'reports/':15s} {reports_dir}  ({len(rw)} report definitions)")

    # 3. Initialize the local history/state DB.
    from lazyhound.storage.history import HistoryStore
    db_path = project / "lazyhound_history.db"
    HistoryStore(db_path).close()
    echo(f"  {'history.db':15s} {db_path}")

    # 4. Initialize finder (scan + collection) history DB.
    from lazyhound.finder.storage.history import ScanHistory
    finder_db = project / "lazyhound_finder_history.db"
    finder_history = ScanHistory(finder_db)
    finder_history.open()
    finder_history.close()
    echo(f"  {'scanner.db':15s} {finder_db}")

    return config_path


@main.command()
@click.argument("project_dir", default=".")
@click.option("--force", is_flag=True, help="Overwrite existing config")
def init(project_dir: str, force: bool) -> None:
    """Initialize a project folder with config, directories, and databases.

    \b
    Usage:
      lazyhound init /opt/engagements/acme
      lazyhound init .          # current directory
      lazyhound init            # same as '.'

    Everything (config, databases, logs, reports) lives
    inside the project folder so nothing is scattered across the system.
    """
    from pathlib import Path

    config_path = _scaffold_project(project_dir, force=force, echo=click.echo)
    project = config_path.parent
    click.echo(f"\nProject initialized: {project}")
    click.echo(f"Start with: cd {project} && lazyhound")


if __name__ == "__main__":
    main()
