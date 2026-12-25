"""Interactive readline-based REPL for LazyHound.

Mirrors lazyhound finder's shell architecture with submenu navigation,
tab completion, and Rich console output.
"""

from __future__ import annotations

import contextlib
import json
import os
import readline
import shlex
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from lazyhound.config import Config
from lazyhound.headless_errors import HeadlessPromptError
from lazyhound.finder.finder_utils import _timed_prompt
from lazyhound.formatting import (
    BANNER_LINES,
    VERSION_SUBTITLE,
    clean_panel,
    clean_table,
    pop_flag,
    pop_flag_or_value,
    pop_option,
    pop_top_skip,
    show_banner,
    show_command_help,
    show_detailed_help,
)
from lazyhound.storage.history import HistoryStore

from lazyhound import theming as _theming
console = _theming.console

# Remembers the last project folder chosen at first-run so that launching
# ``lazyhound`` from an unconfigured directory defaults the prompt to it.
_LAST_PROJECT_FILE = Path.home() / ".lazyhound" / "last_project"


def _load_last_project() -> str | None:
    """Return the most recently used project folder, or None."""
    try:
        path = _LAST_PROJECT_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return path if path and Path(path).is_dir() else None


def _save_last_project(path: str) -> None:
    """Persist *path* as the most recently used project folder."""
    try:
        _LAST_PROJECT_FILE.parent.mkdir(parents=True, exist_ok=True)
        _LAST_PROJECT_FILE.write_text(path, encoding="utf-8")
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Command definitions: (name, args_hint, description)
# ---------------------------------------------------------------------------

_MAIN_COMMANDS = [
    ("collect", "run [flags] | <subcommand>", "Collect AD (LDAP) & Entra (Graph); import/export BloodHound & AzureHound"),
    ("analyze", "run [flags] | <subcommand>", "Attack-path analysis (graph-based)"),
    ("scan", "run [flags] | <subcommand>", "Live security assessment (76 checks)"),
    ("report", "run [--type analyze|scan|heatmap|dashboard|graph|killchain|radar|target|leaderboard] …", "Report generation from analyze or scan data"),
    ("search", "<subcommand> …", "Explore collected AD & Entra data"),
    ("options", "[key=value ...]", "View/set connection settings"),
    ("domain", "[<fqdn|netbios|sid>]", "Show/switch the active domain"),
    ("theme", "[<name> | preview <name>]", "List/switch/preview the output colour theme"),
    ("version", "", "Show version information"),
    ("help", "[verb]", "Show help; 'help <verb>' lists a verb's subcommands"),
    ("exit", "", "Exit shell"),
]

# Top-level menu groups (display only): the two workflow tracks.
# Anything not listed here falls under "General".
_MAIN_GROUPS = [
    ("Map", ["collect", "search", "analyze"]),
    ("Assess", ["scan", "report"]),
]

_COLLECT_COMMANDS = [
    ("run", "[dconly|all|hybrid|adcs|crawl|azure ...] [-D/--dc host] [-d/--domain fqdn] [-u/--username user] [-p/--password pw | -H/--nthash hash | -k/--ccache file] [-a/--auth ntlm|kerberos|simple] [-P/--port n] [-t/--timeout secs] [-q/--query-timeout secs] [-s/--stealth low|med|high] [-A/--all] [-C/--adcs] [-n/--network] [--azure --tenant <id> [--device-code|--azure-user <upn>|--client-id <id>] [--azure-secret] [--save-json [path]] [--combine-anyway]] [-N/--nodisabled] [-S/--slim]", "Collect AD and/or Azure in one run. Bare=DCOnly; all=on-prem (DCOnly+ADCS+Network); hybrid=AD+Azure; azure alone=Azure-only. Tokens or --flags, additive."),
    ("dconly", "", "AD baseline collection (DCOnly) — alias for 'run' with AD only"),
    ("crawl", "[--targets all|dcs|servers|workstations] [--batch-size N]", "Session + local group enumeration via SMB (adds +Network to the loaded collection)"),
    ("adcs", "", "CA-host ADCS enrichment (ESC6/7/8/11) of the loaded collection (adds +ADCS)"),
    ("mssql", "[--timeout secs] [--query-timeout secs]", "Enumerate MSSQL sysadmins via TDS (SQLAdmin edges) on the loaded collection (adds +MSSQL)"),
    ("mssqlhound", "<mssqlhound.zip|.json>", "Import MSSQLHound OpenGraph output into the loaded collection's MSSQL plane (adds +MSSQL)"),
    ("sccm", "", "Passive SCCM topology via LDAP (site server Tier Zero + container-write findings) on the loaded collection (adds +SCCM)"),
    ("cmbp", "<configmanbearpig.zip|.json>", "Import ConfigManBearPig OpenGraph output into the loaded collection's SCCM plane + site-DB cross-link (adds +SCCM)"),
    ("clear", "--sessions | --local-admins | --adcs | --mssql | --sccm | --azure | --all", "Strip crawl-derived / MSSQL / SCCM / Azure data from the loaded collection"),
    ("load", "<collection_id|file>", "Load a previous collection"),
    ("unload", "", "Unload the current collection from memory"),
    ("list", "", "List stored collections"),
    ("stats", "", "Quick collection summary (objects, realms, totals)"),
    ("delete", "<collection_id> | --all", "Delete a stored collection"),
    ("export", "[--bloodhound] [--azurehound] [--raw] -o <path>", "Export collection data (BloodHound .zip / AzureHound .json / raw)"),
    ("import", "<bloodhound.zip|json | azurehound.json> [--nodisabled] [--slim]", "Import BloodHound or AzureHound data as a fresh collection (auto-detected)"),
    ("azure", "<azurehound.json> | --tenant <id|domain> [--device-code | --azure-user <upn> | --client-id <id>] [--save-json [path]] [--combine-anyway] [--nodisabled] [--slim]", "Add a live Entra collection (or AzureHound file) to the loaded collection — hybrid merge with match guardrail, or standalone. For a fresh hybrid run use 'run hybrid'."),
    ("options", "[key=value ...]", "View/set connection settings"),
    ("search", "", "Jump to the search menu (Ctrl+S)"),
    ("analyze", "", "Jump to the analyze menu"),
    ("scan", "", "Jump to the scan menu"),
    ("report", "", "Jump to the report menu"),
    ("domain", "[<fqdn|netbios|sid>]", "Show/switch the active domain (multi-domain collections)"),
    ("back", "", "Return to main menu"),
    ("help", "[command]", "Show help"),
]

_SCAN_COMMANDS = [
    ("run", "[--category CAT] [--check ID] [--exclude ID] [--profile strict|balanced|lenient] [--no-collection]", "Run security scan (collection-aware if one is loaded)"),
    ("checks", "", "List available scan checks (85)"),
    ("list", "", "List past scans"),
    ("show", "<scan_id>", "Re-render stored scan results"),
    ("delete", "<scan_id> | --all", "Delete a stored scan"),
    ("diff", "<id_a> <id_b>", "Compare two scans"),
    ("export", "<scan_id> --format <fmt> -o <path>", "Export scan results"),
    ("scoring", "[--profile strict|balanced|lenient]", "Show the scoring/grading model scans will use"),
    ("options", "[key=value ...]", "View/set connection settings"),
    ("collect", "", "Jump to the collect menu"),
    ("search", "", "Jump to the search menu (Ctrl+S)"),
    ("analyze", "", "Jump to the analyze menu"),
    ("report", "", "Jump to the report menu"),
    ("domain", "[<fqdn|netbios|sid>]", "Show/switch the active domain (multi-domain collections)"),
    ("back", "", "Return to main menu"),
    ("help", "[command]", "Show help"),
]

_SEARCH_COMMANDS = [
    ("info", "<object> [--domain all|<fqdn>]", "Object details (name, SID, DN)"),
    ("members", "<group> [--recursive] [--domain all|<fqdn>]", "Group membership"),
    ("memberof", "<principal> [--domain all|<fqdn>]", "Groups a principal belongs to"),
    ("acl", "<object> [--domain all|<fqdn>]", "DACL for an object"),
    ("who-can", "<right> <target> [--domain all|<fqdn>]", "Principals with a right on target"),
    ("custom", "<filter> [attrs] [--domain all|<fqdn>]", "Open attribute search"),
    ("graph", "<source> [--depth N] [--weighted]", "Attack path graph"),
    ("kerberoastable", "[--domain all|<fqdn>]", "List kerberoastable accounts"),
    ("delegation-map", "[--domain all|<fqdn>]", "All delegation relationships"),
    ("computers", "[--os-filter TEXT] [--domain all|<fqdn>]", "Computer listing"),
    ("trusts", "", "Domain trusts"),
    ("templates", "", "Certificate templates"),
    ("spns", "[--domain all|<fqdn>]", "Objects with SPNs"),
    ("stats", "", "Detailed collection stats (enabled/disabled, realms, OS)"),
    ("collect", "", "Jump to the collect menu"),
    ("analyze", "", "Jump to the analyze menu"),
    ("scan", "", "Jump to the scan menu"),
    ("report", "", "Jump to the report menu"),
    ("domain", "[<fqdn|netbios|sid>]", "Show/switch the active domain (multi-domain collections)"),
    ("back", "", "Return to main menu"),
    ("help", "[command]", "Show help"),
]

_ANALYZE_COMMANDS = [
    ("run", "[--category CAT] [--checks CHK] [--exclude CHK] [--owned USER,...] [--notier0] [--prune] [--aggregate SLUG,...] [--noexpand] [--expand-cap N] [--domain all|<fqdn>]", "Run attack path analysis"),
    ("shortest", "[--from USER] [--to TARGET] [--depth N] [--domain all|<fqdn>]", "Shortest attack paths to DA/high-value"),
    ("trace", "--to <target> [--from <source>] [--depth N] [--domain all|<fqdn>]", "Shortest path(s) to ANY target object"),
    ("paths", "[--show] [--category CAT[,CAT2,...]] [--severity SEV] [--top N] [--show-inherited] [--domain all|<fqdn>]", "Findings summary; --show for full tables, --category to filter"),
    ("graph", "[paths|blast|trusts]", "Render a diagram in the terminal (ASCII)"),
    ("find", "<predicates> [--reaches <target|tier0>] [--from <source>]", "Ad-hoc graph query by attribute/reachability"),
    ("export", "--format <json|csv|ascii|mermaid|dot|svg|png> [--type KIND] [--category CAT] [--severity SEV] [--from ACCT] [--to TARGET] [--domain all|<fqdn>] -o <path>", "Export analysis / diagrams. --category/--severity draws those findings (e.g. laps_read); --from scopes a path to its nearest Tier-Zero target (--to overrides)"),
    ("checks", "", "List available analysis checks"),
    ("collect", "", "Jump to the collect menu"),
    ("search", "", "Jump to the search menu (Ctrl+S)"),
    ("scan", "", "Jump to the scan menu"),
    ("report", "", "Jump to the report menu"),
    ("domain", "[<fqdn|netbios|sid>]", "Show/switch the active domain (multi-domain collections)"),
    ("back", "", "Return to main menu"),
    ("help", "[command]", "Show help"),
]

_REPORT_COMMANDS = [
    ("run", "[--type analyze|scan|heatmap|dashboard|graph|killchain|radar|target|leaderboard] [--id <scan_id>] [--format html|pdf|markdown] [--style 1-5] [-o <path>]", "Build a report from the loaded analyze / scan data (--id reports a stored scan)"),
    ("collect", "", "Jump to the collect menu"),
    ("search", "", "Jump to the search menu (Ctrl+S)"),
    ("analyze", "", "Jump to the analyze menu"),
    ("scan", "", "Jump to the scan menu"),
    ("domain", "[<fqdn|netbios|sid>]", "Show/switch the active domain (multi-domain collections)"),
    ("back", "", "Return to main menu"),
    ("help", "[command]", "Show help"),
]


from collections import namedtuple

WORKFLOW_VERBS = frozenset({"collect", "analyze", "scan", "report", "search"})
GLOBAL_CMDS = frozenset({"domain", "options", "help", "exit", "quit", "version", "theme"})

# --- options taxonomy -------------------------------------------------------
# Core connection identity — shown in the default `options` view when set.
_CORE_OPTION_KEYS = ("dc", "domain", "username", "password", "nthash",
                     "ccache", "port", "auth_method")
# Transport tuning — lives in lazyhound.yml; hidden from the default view but
# visible/settable via `options all`.
_TRANSPORT_OPTION_KEYS = ("use_ssl", "use_start_tls", "validate_cert",
                          "timeout", "nameserver")
# Entra/Azure identity — persisted like the on-prem connection keys so a hybrid
# or Azure-only run works from stored state. Per-run --azure-* / --tenant /
# --device-code flags override these. azure_auth (device|user|client) selects
# the method when the command carries no explicit Azure auth flag. azure_secret
# is the client-credential secret (masked); a ROPC user password is never
# persisted here — it is prompted / read from $LAZYHOUND_PASSWORD.
_AZURE_OPTION_KEYS = ("azure_tenant", "azure_client_id", "azure_username",
                      "azure_secret", "azure_auth")
_AZURE_AUTH_VALUES = ("device", "user", "client")
# Derived caches — never presented as settable options.
_DERIVED_OPTION_KEYS = ("dc_fqdn", "base_dn", "target_host")
# UI preferences — persisted across sessions, but NOT connection state, so
# `options clear` (which resets only connection keys) leaves them untouched.
_PREFERENCE_OPTION_KEYS = ("theme", "scoring_profile")
# Every key the options command recognises (guards state-restore so a stale DB
# can't resurrect removed keys).
_VALID_OPTION_KEYS = frozenset(
    _CORE_OPTION_KEYS + _TRANSPORT_OPTION_KEYS + _AZURE_OPTION_KEYS
    + _PREFERENCE_OPTION_KEYS
    + _DERIVED_OPTION_KEYS)


def _coerce_like(value: Any, template: Any) -> Any:
    """Coerce *value* to the type of *template* (an option's default).

    Keeps restored options correctly typed: old persisted DBs stored every
    value as a string, so a saved ``"False"``/``"636"`` must come back as a
    bool/int, not a truthy string. ``bool`` is checked before ``int`` because
    ``bool`` is an ``int`` subclass. A ``None`` template (keys with no baseline
    default, e.g. theme/derived) leaves the value as a string.
    """
    if isinstance(template, bool):
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() not in ("false", "no", "0", "off", "")
    if isinstance(template, int):
        try:
            return int(value)
        except (TypeError, ValueError):
            return template
    if value is None:
        return ""
    return str(value)

# Subcommands per verb. Launching is explicit: 'run' is a subcommand for the
# four workflow verbs (search has no run — its actions are its subcommands). A
# bare verb (or a first token that isn't a subcommand) shows the verb's help.
VERB_SUBCOMMANDS = {
    "collect": frozenset({"run", "crawl", "adcs", "mssql", "mssqlhound", "sccm", "cmbp", "load", "unload",
                          "list", "stats", "delete", "clear", "import", "export", "azure", "options"}),
    "analyze": frozenset({"run", "shortest", "trace", "paths", "graph", "find",
                          "export", "checks"}),
    "scan": frozenset({"run", "checks", "list", "show", "delete", "diff",
                       "export", "scoring", "options"}),
    "report": frozenset({"run"}),
    "search": frozenset({"custom", "info", "members", "memberof", "acl",
                        "who-can", "graph", "kerberoastable", "delegation-map",
                        "computers", "trusts", "templates", "spns", "stats"}),
}

_VERB_TABLES = {
    "collect": _COLLECT_COMMANDS, "analyze": _ANALYZE_COMMANDS,
    "scan": _SCAN_COMMANDS, "report": _REPORT_COMMANDS, "search": _SEARCH_COMMANDS,
}

Parsed = namedtuple("Parsed", "kind verb sub args message")


def _resolve_prefix(token: str, names) -> tuple[str | None, list[str]]:
    """(resolved_name, matches). Exact wins; unique prefix resolves; multiple
    prefix matches -> (None, matches); no match -> (None, [])."""
    names = list(names)
    if token in names:
        return token, [token]
    matches = sorted({n for n in names if n.startswith(token)})
    if len(matches) == 1:
        return matches[0], matches
    return None, matches


def parse_command(line: str) -> Parsed:
    """Route a REPL line under the flat verb+subcommand grammar.

    kind: noop | run | sub | global | help | error | unknown
    """
    try:
        tokens = shlex.split(line)
    except ValueError:
        tokens = line.split()
    if not tokens:
        return Parsed("noop", None, None, [], "")
    head = tokens[0].lower()
    rest = tokens[1:]

    # '??' (and 'help all') = the full command tree; '?' = the minimal menu.
    if head == "??":
        return Parsed("help", None, None, ["all"], "")
    if head == "?":
        head = "help"

    # help [verb [sub] | global | all]
    if head == "help":
        if rest:
            token = rest[0].lower()
            if token == "all":
                return Parsed("help", None, None, ["all"], "")
            v, _ = _resolve_prefix(token, WORKFLOW_VERBS)
            if v:
                # 'help <verb> <sub>' == '<verb> <sub> --help' (detailed help).
                if len(rest) >= 2:
                    sub, _ = _resolve_prefix(rest[1].lower(), VERB_SUBCOMMANDS[v])
                    if sub:
                        return Parsed("sub", v, sub, ["--help"], "")
                return Parsed("help", v, None, [], "")
            # 'help <global>' -> that global's detailed help.
            g, _ = _resolve_prefix(token, {"options", "domain", "version", "theme"})
            if g:
                return Parsed("global", g, None, ["--help"], "")
        return Parsed("help", None, None, rest, "")

    # other globals (domain / exit / quit / version)
    if head in GLOBAL_CMDS:
        return Parsed("global", head, None, rest, "")

    # resolve the verb (prefix-aware)
    verb, matches = _resolve_prefix(head, WORKFLOW_VERBS)
    if verb is None:
        if matches:
            return Parsed("error", None, None, [],
                          f"Ambiguous command '{head}': {', '.join(matches)}")
        return Parsed("unknown", None, None, [head] + rest,
                      f"Unknown command: {head}. Type 'help'.")

    subs = VERB_SUBCOMMANDS[verb]

    # Uniform: a known subcommand ('run' included for the workflow verbs)
    # dispatches; a bare verb — or a first token that isn't a subcommand
    # (e.g. a flag) — shows the verb's subcommand help. Launching is explicit
    # via 'run', so you never launch by accident.
    if rest:
        sub, sm = _resolve_prefix(rest[0].lower(), subs)
        if sub:
            return Parsed("sub", verb, sub, rest[1:], "")
        if sm:
            return Parsed("error", verb, None, [],
                          f"Ambiguous {verb} subcommand: {', '.join(sm)}")
    return Parsed("help", verb, None, [], "")


class InteractiveShell:
    """LazyHound interactive REPL."""

    def __init__(self, config: Config | None = None, interactive: bool = True):
        self.config = config or Config.load()
        self._history_path = Path.home() / ".lazyhound_history"

        # Interactive = the REPL (prompts allowed). Headless = one-shot CLI
        # invocation: any code path that would block on stdin must instead
        # raise HeadlessPromptError naming the flag/env that supplies the value.
        self._interactive = interactive
        # Whether stdin is a real terminal, captured before any headless stdin
        # guard swaps it. In headless (-e) mode a missing *secret* is still
        # prompted for when a human is at the keyboard, but never when piped to
        # a script/agent (so automation can't hang).
        try:
            self._stdin_is_tty = sys.stdin.isatty()
        except Exception:
            self._stdin_is_tty = False

        # Connection options (mutable from the `options` command). Only the
        # connection settings are surfaced — tool-path / screenshot / pacing
        # keys were unused everywhere and have been removed.
        self._options: dict[str, Any] = dict(self.config.connection)

        # Storage — opened in run() via _open_storage(), after the project
        # folder has been resolved, so databases never land in a stray CWD.
        self.history: HistoryStore | None = None
        self._finder_history = None

        self._completion_matches: list[str] = []

        # LazyHound collection/scan state
        self._collection_data: dict | None = None
        self._collection_file: Path | None = None
        self._collection_domain: str = ""
        self._active_domain_sid: str = ""   # active domain in a multi-domain collection
        self._collection_id: str = ""
        self._scan_results: dict | None = None
        self._analysis_result = None  # AnalysisResult from analyzer

        # Active crawl job (network enumeration)
        self._enum_job = None

        # When set to a list (by the headless runner in --json mode), command
        # handlers append structured result dicts here instead of only printing.
        self._capture: list | None = None

    # ------------------------------------------------------------------
    # Non-interactive (headless) prompt guards
    # ------------------------------------------------------------------

    def _ask_secret(self, label: str, *, env: str, stdin_ok: bool = True) -> str:
        """Resolve a secret without ever putting it on argv.

        Order: ``$env`` → (headless + *stdin_ok* + piped stdin) one line from
        stdin → (interactive) ``getpass`` → raise ``HeadlessPromptError``.
        Reading the env var first means the REPL only prompts when it is unset.
        """
        val = os.environ.get(env)
        if val:
            return val
        # Headless + piped (no tty): never block — name the env var and exit 3.
        # Interactive, or headless at a real terminal: prompt (hidden). getpass
        # reads /dev/tty, so the headless stdin guard does not interfere.
        if (not getattr(self, "_interactive", True)
                and not getattr(self, "_stdin_is_tty", False)):
            raise HeadlessPromptError(env=env, message=f"{label}: set ${env}")
        import getpass
        return getpass.getpass(f"{label}: ")

    @contextlib.contextmanager
    def _guard_stdin(self):
        """Backstop for the anti-hang guarantee.

        In headless mode, swap ``sys.stdin`` for a sentinel whose reads raise
        ``HeadlessPromptError`` so that any *unmigrated* bare ``input()`` call
        fails fast instead of blocking a script or agent forever. No-op in
        interactive mode.
        """
        if getattr(self, "_interactive", True):
            yield
            return

        class _BlockingStdin:
            def readline(self, *a, **k):
                raise HeadlessPromptError(
                    message="Interactive input requested in non-interactive mode")

            read = readline

            def fileno(self):
                # select()/_timed_prompt call fileno(); raise the headless error
                # here too so those sites surface as exit 3, not a cryptic crash.
                raise HeadlessPromptError(
                    message="Interactive input requested in non-interactive mode")

            def isatty(self):
                return False

        saved = sys.stdin
        sys.stdin = _BlockingStdin()
        try:
            yield
        finally:
            sys.stdin = saved

    # ------------------------------------------------------------------
    # Project folder & storage
    # ------------------------------------------------------------------

    def _project_base(self) -> Path:
        """Absolute project folder that all artifacts resolve under."""
        return self.config.resolve_path("history_db").parent

    def _project_tmp_dir(self) -> Path:
        """Project-local scratch dir (<project>/tmp), created on demand.

        Every intermediate/sensitive artifact (raw collection JSON, import
        staging) is written here rather than to the system temp dir, so nothing
        sensitive ever lands outside the operator's chosen project folder.
        """
        d = self._project_base() / "tmp"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _ensure_project(self) -> None:
        """On first run (no config file found), prompt for the project folder.

        The launch directory is offered as the default; the operator presses
        Enter to accept it or types another path.  The chosen folder is
        scaffolded (config + subdirs + databases) with ``base_dir`` pinned to
        its absolute path, then loaded so every subsequent artifact — sqlite
        databases, logs, reports, exports — lands inside it.

        When a config file was already discovered, this is a no-op.
        """
        if getattr(self.config, "source_path", None) is not None:
            return  # project already established via a discovered lazyhound.yml

        default = _load_last_project() or str(Path.cwd())
        console.print(
            "\n[bold]First-time setup[/bold] — choose your LazyHound project folder.\n"
            "[dim]All databases, logs, reports and templates will be stored here.[/dim]"
        )
        project = self._prompt_project_folder(default)

        from lazyhound.cli import _scaffold_project
        config_path = _scaffold_project(
            str(project), echo=lambda m: console.print(f"[dim]{m}[/dim]"))
        self.config = Config.load(path=config_path)
        _save_last_project(str(config_path.parent))
        console.print(f"[ok]Project ready:[/ok] {config_path.parent}\n")

    def _prompt_project_folder(self, default: str) -> Path:
        """Prompt (re-prompting on bad input) for a usable project folder.

        Enter accepts *default*. A typed value must resolve to a real filesystem
        path; a non-existent folder is confirmed before creation so a stray
        keypress (e.g. '?') can't silently create a junk directory under the cwd.
        Ctrl+C / Ctrl+D aborts.
        """
        from rich.markup import escape

        def _ask(prompt: str) -> str:
            try:
                return input(prompt).strip()
            except (EOFError, KeyboardInterrupt):
                console.print("\n[warn]Cancelled — no project created.[/warn]")
                raise SystemExit(130)

        while True:
            answer = _ask(f"Project folder [{default}]: ")

            if answer:
                if answer in ("?", "??", "help") or any(c in answer for c in "*?[]"):
                    console.print(
                        "[warn]Enter a filesystem path (e.g. /opt/engagements/acme "
                        f"or ./acme) — '{escape(answer)}' isn't one.[/warn]")
                    continue
                target = answer
            else:
                target = default

            try:
                project = Path(target).expanduser()
                if not project.is_absolute():
                    project = Path.cwd() / project
                project = project.resolve()
            except (OSError, ValueError) as exc:
                console.print(f"[warn]Not a valid path: {escape(str(exc))}[/warn]")
                continue

            if project.exists() and not project.is_dir():
                console.print(f"[warn]{project} exists but is not a folder.[/warn]")
                continue

            if not project.exists():
                confirm = _ask(f"Create new project folder {project}? [Y/n]: ").lower()
                if confirm in ("n", "no"):
                    continue

            try:
                project.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                console.print(f"[warn]Can't use {project}: {escape(str(exc))}[/warn]")
                continue

            return project

    def _open_storage(self) -> None:
        """Open the validation and finder history databases under base_dir."""
        db_path = self.config.resolve_path("history_db")
        self.history = HistoryStore(db_path)

        from lazyhound.finder.storage.history import ScanHistory
        finder_db = self._project_base() / "lazyhound_finder_history.db"
        self._finder_history = ScanHistory(finder_db)
        self._finder_history.open()

    # ------------------------------------------------------------------
    # Main loop
    # ------------------------------------------------------------------

    def run(self) -> None:
        """Start the interactive REPL."""
        show_banner()
        self._init_readline()
        self._ensure_project()
        self._open_storage()
        self._restore_state()

        console.print("[dim]Type 'help' or '?' for commands · a bare verb "
                      "(collect · analyze · scan · report · search) shows its "
                      "subcommands · add 'run' to launch (analyze run) or a "
                      "subcommand (analyze paths, search info)[/dim]\n")

        while True:
            try:
                prompt = self._prompt()
                line = input(prompt).strip()
                if not line:
                    # Empty Enter is a no-op — just re-prompt. Use 'back'/'b'/
                    # Ctrl+B to leave a submenu; 'help' or '?' for the menu.
                    continue
                self._dispatch(line)
            except (EOFError, KeyboardInterrupt):
                console.print("\n[dim]Saving state...[/dim]")
                break
            except Exception as e:
                console.print(f"[bad]Error: {e}[/bad]")

        self._persist_state()
        self._save_readline()
        self.history.close()
        try:
            self._finder_history.close()
        except Exception:
            pass

    def _restore_state(self) -> None:
        """Restore persisted shell state from previous session."""
        # Restore shell options — only recognised keys, so a stale DB from an
        # older build can't resurrect removed tool-path / screenshot keys.
        saved_opts = self.history.load_options()
        if saved_opts:
            from lazyhound.config import _DEFAULTS
            conn_defaults = _DEFAULTS.get("connection", {})
            restored = 0
            for k, v in saved_opts.items():
                if k not in _VALID_OPTION_KEYS:
                    continue
                # Policy: an explicit config-file / CLI value — one that differs
                # from the baseline default — wins over saved session state.
                # Otherwise the saved value is restored, coerced to the default's
                # type so both bools and old stringified DBs round-trip. (The
                # previous `not self._options[k]` guard could never restore a
                # changed value whose default was truthy: validate_cert,
                # use_start_tls, auth_method, port, timeout.)
                default = conn_defaults.get(k)
                current = self._options.get(k)
                if (k in self._options and default is not None
                        and current != default):
                    continue
                self._options[k] = _coerce_like(v, default)
                restored += 1
            if restored:
                console.print(f"[dim]Restored {restored} options from previous session.[/dim]")
        # Discover drop-in custom themes for this project, then apply the saved
        # theme preference. An unknown or since-deleted theme leaves Classic
        # active (set_active_theme returns False without raising).
        try:
            _theming.discover_custom_themes(self._project_base())
        except Exception:
            pass
        # An explicit --theme override (headless) wins over the persisted
        # preference; otherwise fall back to the saved theme, then Classic.
        override = getattr(self, "_theme_override", None)
        _theming.set_active_theme(override or self._options.get("theme") or "classic")

    def _persist_state(self) -> None:
        """Save shell state before exit."""
        # Save options
        self.history.save_options(self._options)

    def _prompt(self) -> str:
        label = self._active_domain_fqdn() if self._collection_data else self._collection_domain
        domain_tag = f" [{label}]" if label else ""
        return f"lazyhound{domain_tag}> "

    def _dispatch(self, line: str) -> None:
        p = parse_command(line)
        if p.kind == "noop":
            return
        if p.kind == "error":
            console.print(f"[warn]{p.message}[/warn]")
            return
        if p.kind == "unknown":
            console.print(f"[bad]{p.message}[/bad]")
            return

        # help / help <verb> / help all (== '??')
        if p.kind == "help":
            if p.verb:
                self._show_verb_help(p.verb)
            elif p.args and p.args[0].lower() == "all":
                self._show_full_help()
            else:
                self._show_main_help()
            return

        # globals (domain / exit / quit / version)
        if p.kind == "global":
            if p.verb in ("exit", "quit"):
                raise EOFError
            # Global commands take a different branch from the workflow verbs, so
            # wire their '--help' here too (options/domain/version/theme).
            if ("--help" in p.args or "-h" in p.args) and \
                    p.verb in ("domain", "options", "version", "theme"):
                show_detailed_help(p.verb, _MAIN_COMMANDS, "")
                return
            if p.verb == "domain":
                self._cmd_domain(p.args)
            elif p.verb == "options":
                self._handle_options(p.args)
            elif p.verb == "version":
                from lazyhound.formatting import show_version
                show_version()
            elif p.verb == "theme":
                self._cmd_theme(p.args)
            return

        # workflow subcommand -> the verb's existing router, which maps the
        # subcommand string (incl. "run") to its handler.
        router = {
            "collect": self._collect_dispatch,
            "analyze": self._analyze_dispatch,
            "scan": self._scan_dispatch,
            "report": self._report_dispatch,
            "search": self._query_dispatch,
        }[p.verb]
        cmd = p.sub

        # <verb> <sub> --help -> detailed help for that specific subcommand
        if "--help" in p.args or "-h" in p.args:
            show_detailed_help(cmd, _VERB_TABLES[p.verb], p.verb)
            return

        start = time.monotonic()
        try:
            router(cmd, p.args)
        except KeyboardInterrupt:
            console.print("\n[warn]Cancelled.[/warn]")
        elapsed = time.monotonic() - start
        self.history.log_command(submenu=p.verb, command=cmd,
                                 args=" ".join(p.args), duration=elapsed)

    def _show_main_help(self):
        # Minimal top-level menu: the verbs + globals. Point users at the full
        # tree ('help all' / '??') and per-command help ('<command> --help').
        self._show_menu_help(
            _MAIN_COMMANDS, "LazyHound", groups=_MAIN_GROUPS, show_args=False,
            hint="Type a command to see its subcommands · '<command> --help' for "
                 "details · 'help all' (or '??') for every command & subcommand")

    def _show_full_help(self):
        # The full enchilada: every workflow verb expanded into its subcommands.
        subtrees = {
            verb: [c for c in _VERB_TABLES[verb] if c[0] in VERB_SUBCOMMANDS[verb]]
            for verb in WORKFLOW_VERBS
        }
        self._show_menu_help(
            _MAIN_COMMANDS, "LazyHound — all commands", groups=_MAIN_GROUPS,
            show_args=False, subtrees=subtrees,
            hint="Every command & subcommand · '<command> <sub> --help' for "
                 "parameters (e.g. 'scan run --help', 'search custom --help')")

    def _show_verb_help(self, verb):
        # Only this verb's real subcommands ('run' included; nav/help dropped).
        subs = VERB_SUBCOMMANDS[verb]
        rows = [c for c in _VERB_TABLES[verb] if c[0] in subs]
        self._show_menu_help(rows, f"{verb} — subcommands")

    # ------------------------------------------------------------------
    # Validate submenu
    # ------------------------------------------------------------------
    # Collect submenu (LDAP collection)
    # ------------------------------------------------------------------

    def _collect_dispatch(self, cmd: str, args: list[str]) -> None:
        if cmd == "run":
            self._collect_run(args)
        elif cmd == "dconly":
            # AD baseline alias — the Entra analog of `collect adcs`/`collect
            # crawl`. Forwards to the run pipeline with the AD plane selected.
            self._collect_run(["dconly"] + args)
        elif cmd == "crawl":
            if args and args[0] in ("status", "pause", "resume", "stop"):
                self._collect_crawl_dispatch(args[0])
            else:
                self._collect_crawl(args)
        elif cmd == "adcs":
            self._collect_adcs(args)
        elif cmd == "mssql":
            self._collect_mssql(args)
        elif cmd == "mssqlhound":
            self._collect_mssqlhound(args)
        elif cmd == "sccm":
            self._collect_sccm(args)
        elif cmd == "cmbp":
            self._collect_cmbp(args)
        elif cmd == "clear":
            self._collect_clear(args)
        elif cmd == "load":
            self._collect_load(args)
        elif cmd == "unload":
            self._collect_unload()
        elif cmd == "list":
            self._collect_list()
        elif cmd == "delete":
            self._collect_delete(args)
        elif cmd == "stats":
            # Quick summary on the collect menu; the detailed per-class view
            # lives on 'search > stats'.
            if not self._collection_data:
                console.print("[dim]No collection loaded.[/dim]")
            else:
                self._print_collection_stats(self._ensure_query_index().stats())
        elif cmd == "export":
            self._collect_export(args)
        elif cmd == "import":
            self._collect_import(args)
        elif cmd == "azure":
            self._collect_ingest_azure(args)
        elif cmd == "options":
            self._handle_options(args)
        elif cmd == "help":
            if args:
                show_detailed_help(args[0], _COLLECT_COMMANDS, "collect")
            else:
                self._show_menu_help(_COLLECT_COMMANDS, "Collect")
        else:
            console.print(f"[bad]Unknown command: {cmd}[/bad]")

    def _collect_run(self, args: list[str]) -> None:
        """Collect — AD and/or Azure — per the plane/component grammar.

        Planes/components are additive, given as positional tokens or --flags;
        the stored method label is the union. ``all`` is on-prem only; Azure is
        opt-in (azure/hybrid/--azure). AD runs first, then Azure folds in
        (hybrid) with the match guardrail; if one plane fails the other is
        still saved.
        """
        from lazyhound.finder.collect.collect_planes import resolve_collect_planes
        nodisabled = pop_flag(args, "--nodisabled", aliases=("-N",))
        slim = pop_flag(args, "--slim", aliases=("-S",))
        planes = resolve_collect_planes(args)

        # Azure-only flags (namespaced so they never collide with the AD bind).
        combine_anyway = pop_flag(args, "--combine-anyway")
        save_json = pop_flag_or_value(args, "--save-json")
        azure_tokens = self._extract_azure_auth_tokens(args) if planes.azure else []

        ran_ad_ok = False
        if planes.ad:
            ran_ad_ok = self._collect_ad_plane(
                args, nodisabled=nodisabled, slim=slim,
                auto_adcs=planes.adcs, auto_network=planes.network)

        # MSSQL folds into the AD collection this run produced (needs its SPNs).
        # Connect/query timeouts use defaults here; `collect mssql` takes its
        # own --timeout / --query-timeout for fine control.
        if planes.mssql and ran_ad_ok and self._collection_data is not None:
            self._run_mssql_enumeration(self._connection_dict(), 5, 10)

        # SCCM topology folds into the AD collection this run produced (it
        # corroborates site servers against the collected computers).
        if planes.sccm and ran_ad_ok and self._collection_data is not None:
            self._run_sccm_collection(self._connection_dict())

        if planes.azure:
            entries = self._collect_azure_live(azure_tokens)
            if entries:
                # `collect run` is the FRESH verb: only merge Azure into the AD
                # collection this same run just produced. Never fold into a
                # previously-loaded collection (that is `collect azure`'s job),
                # and never into a stale one when the AD plane failed.
                self._ingest_azure_entries(
                    entries, save_json=save_json,
                    combine_anyway=combine_anyway,
                    merge_into_loaded=(planes.ad and ran_ad_ok),
                    nodisabled=nodisabled, slim=slim)

    def _extract_azure_auth_tokens(self, args: list[str]) -> list[str]:
        """Pop namespaced Azure auth flags from *args* and return a token list
        for ``_collect_azure_live`` (translating --azure-user/--azure-secret to
        its --username/--secret so they never collide with the AD bind's -u/-p)."""
        toks: list[str] = []
        for name in ("tenant", "client-id"):
            v = pop_option(args, name)
            if v:
                toks += [f"--{name}", v]
        au = pop_option(args, "azure-user")
        if au:
            toks += ["--username", au]
        asec = pop_option(args, "azure-secret")
        if asec:
            toks += ["--secret", asec]
        if pop_flag(args, "--device-code"):
            toks.append("--device-code")
        return toks

    def _collect_ad_plane(self, args: list[str], *, nodisabled: bool, slim: bool,
                          auto_adcs: bool, auto_network: bool) -> bool:
        """Collect the AD (LDAP) plane: DCOnly [+ADCS] [+Network]. Returns True
        on success, False on failure (so a combined run can still do Azure)."""
        # Shape B: connection flags apply to THIS run only (ephemeral — they are
        # not persisted; 'options key=value' is the persistent path). A flag
        # overrides the stored option for the run.
        for flag, key, short in (("dc", "dc", "D"), ("domain", "domain", "d"),
                                 ("username", "username", "u"),
                                 ("auth", "auth_method", "a"),
                                 ("port", "port", "P"), ("ccache", "ccache", "k")):
            val = pop_option(args, flag, aliases=(short,))
            if not val:
                continue
            if key == "port":
                if not val.isdigit():
                    raise ValueError(f"--port must be a number, got {val!r}")
                self._options["port"] = int(val)
                continue
            if key in ("dc", "domain"):
                self._options["dc_fqdn"] = ""   # re-derive from new dc/domain
            self._options[key] = val

        # Secrets may be passed like any other flag (--password / --nthash),
        # supplied via $LAZYHOUND_PASSWORD/$LAZYHOUND_NTHASH, or prompted for at
        # a terminal when omitted. Ephemeral (not persisted). Setting one clears
        # the competing credential — only one bind method applies at a time.
        pw = pop_option(args, "password", aliases=("p",))
        nh = pop_option(args, "nthash", aliases=("H",))
        if pw:
            self._options["password"], self._options["nthash"] = pw, ""
            self._options["ccache"] = ""
        elif nh:
            self._options["nthash"], self._options["password"] = nh, ""
            self._options["ccache"] = ""

        # Reject an unknown auth method rather than silently falling through to a
        # cleartext SIMPLE bind (a typo'd '--auth ntml' must not send creds in the
        # clear). Covers both the --auth flag and a stale stored auth_method.
        auth = str((getattr(self, "_options", None) or {}).get(
            "auth_method", "") or "").lower()
        if auth and auth not in ("ntlm", "kerberos", "simple"):
            raise ValueError(
                f"unknown auth method {auth!r} — use one of: ntlm, kerberos, simple")

        # Two independent timeouts: --timeout is the connect/reachability budget
        # (a down DC fails fast), --query-timeout is the per-operation wait once
        # connected. Both optional, positive integers; defaults live in the
        # collector and apply when a flag is absent.
        def _opt_timeout(name: str, short: str) -> int | None:
            raw = pop_option(args, name, aliases=(short,))
            if not raw:
                return None
            if not raw.isdigit() or int(raw) <= 0:
                raise ValueError(f"--{name} must be a positive number, got {raw!r}")
            return int(raw)

        connect_timeout = _opt_timeout("timeout", "t")
        query_timeout = _opt_timeout("query-timeout", "q")

        if not self._ensure_credentials(operation="collect"):
            return False
        conn = self._connection_dict()
        dc = conn.get("dc", "")
        domain = conn.get("domain", "")

        # Default to 'low' when no --stealth is given, and always show the active
        # profile (abort on an invalid name rather than running at full speed).
        stealth = pop_option(args, "stealth", "", aliases=("s",)) or "low"
        from lazyhound.finder.stealth import get_preset
        try:
            stealth_cfg = get_preset(stealth)
        except ValueError as e:
            console.print(f"[bad]{e}[/bad]")
            return False
        console.print(
            f"\n[bold yellow]Stealth: {stealth.upper()}[/bold yellow] — "
            f"{stealth_cfg.summary()}"
        )

        # LDAP connection and auth prompts
        ldap_opts = self._prompt_ldap_connection()
        if ldap_opts is None:
            return False
        port = ldap_opts["port"]
        use_ssl = ldap_opts["use_ssl"]
        use_start_tls = ldap_opts["use_start_tls"]
        auth_method = ldap_opts["auth_method"]

        auto_negotiate = ldap_opts.get("auto_negotiate", False)
        if auto_negotiate:
            mode_label = "auto-detect"
        elif use_ssl:
            mode_label = "SSL"
        elif use_start_tls:
            mode_label = "StartTLS"
        else:
            mode_label = "plaintext"
        console.print(
            f"\n[bold cyan]Starting LDAP collection from {dc}:{port} "
            f"({mode_label}) auth={self._effective_auth_label(auth_method)}...[/bold cyan]"
        )

        try:
            from lazyhound.finder.collect.collector import collect as finder_collect

            import tempfile

            with tempfile.TemporaryDirectory(
                prefix="lazyhound_collect_", dir=self._project_tmp_dir()
            ) as tmpdir:
                _timeouts = {}
                if connect_timeout is not None:
                    _timeouts["connect_timeout"] = connect_timeout
                if query_timeout is not None:
                    _timeouts["query_timeout"] = query_timeout
                output_file = finder_collect(
                    dc_host=dc,
                    domain=domain,
                    username=conn.get("username", ""),
                    password=conn.get("password", ""),
                    output_dir=tmpdir,
                    use_ssl=use_ssl,
                    port=port,
                    auth_method=auth_method,
                    nthash=conn.get("nthash") or None,
                    ccache=conn.get("ccache", ""),
                    validate_cert=self._option_bool("validate_cert", True),
                    use_start_tls=use_start_tls,
                    auto_negotiate=ldap_opts.get("auto_negotiate", False),
                    stealth=stealth_cfg,
                    **_timeouts,
                )

                # Load collected data into memory
                data = json.loads(output_file.read_text(encoding="utf-8"))

            if nodisabled:
                from lazyhound.finder.collect.postprocess import drop_disabled
                n = drop_disabled(data)
                console.print(f"[dim]--nodisabled: dropped {n} disabled object(s).[/dim]")
            if slim:
                from lazyhound.finder.collect.postprocess import slim_objects
                n = slim_objects(data)
                console.print(f"[dim]--slim: dropped {n} unused property value(s).[/dim]")

            # Temp dir and JSON file cleaned up automatically.
            # Drop the previous collection + derived caches before loading the new one.
            self._reset_collection_state()
            self._collection_data = data
            self._collection_domain = domain
            self._collection_file = None

            # Count objects by class from the flat objects list
            objects = data.get("objects", [])
            meta = data.get("meta", {})
            counts: dict[str, int] = {}
            for obj in objects:
                oc = obj.get("object_class", "unknown")
                counts[oc] = counts.get(oc, 0) + 1

            total = meta.get("object_count", len(objects))
            parts = [f"{v} {k}(s)" for k, v in sorted(counts.items()) if v > 0]
            console.print(
                f"[ok]Collection complete: {total} objects — "
                f"{', '.join(parts) if parts else 'no objects'}[/ok]"
            )
            console.print("[dim]Collection available for search and scan.[/dim]")

            # Save to DB
            try:
                cid = self._finder_history.save_collection(data, log_path="")
                self._collection_id = cid
                self._set_active_pointer(cid)
                console.print(f"[dim]Collection saved to DB ({cid}).[/dim]")
            except Exception as e:
                console.print(f"[bad]Could not save to DB: {e}[/bad]")

            # Chained enrichment: run ADCS and/or the full network crawl right
            # after the DCOnly collection, then persist the enriched result.
            if auto_adcs:
                self._collect_adcs([])
            if auto_network:
                self._collect_crawl(["--targets", "all"])

            return True

        except ImportError as e:
            console.print(f"[bad]Missing dependency: {e}[/bad]")
            console.print("[dim]Install it with: pip install ldap3[/dim]")
            return False
        except Exception as e:
            console.print(f"[bad]Collection failed: {e}[/bad]")
            return False

    # ------------------------------------------------------------------
    # Crawl — session + local group enumeration via SMB
    # ------------------------------------------------------------------

    def _crawl_select_from_file(self, path: str, summary) -> list[dict]:
        """Select crawl targets from a plaintext file of FQDNs/IPs.

        Matches each line (case-insensitive) against collection computers by
        dNSHostName (full or short label) or sAMAccountName. Reports skipped
        (unknown) entries. Returns matched computer dicts.
        """
        p = Path(path).expanduser()
        if not p.is_file():
            console.print(f"[bad]File not found: {p}[/bad]")
            return []
        try:
            lines = p.read_text(encoding="utf-8").splitlines()
        except Exception as e:
            console.print(f"[bad]Could not read file: {e}[/bad]")
            return []

        def _field(comp: dict, key: str) -> str:
            v = comp.get(key, "")
            if isinstance(v, list):
                v = v[0] if v else ""
            return str(v)

        by_key: dict[str, dict] = {}
        for comp in summary.all_computers:
            dns = _field(comp, "dNSHostName").lower()
            sam = _field(comp, "sAMAccountName").rstrip("$").lower()
            if dns:
                by_key.setdefault(dns, comp)
                by_key.setdefault(dns.split(".")[0], comp)
            if sam:
                by_key.setdefault(sam, comp)

        matched: list[dict] = []
        seen: set[int] = set()
        skipped: list[str] = []
        for raw in lines:
            entry = raw.strip()
            if not entry or entry.startswith("#"):
                continue
            key = entry.lower()
            comp = by_key.get(key) or by_key.get(key.split(".")[0])
            if comp is not None:
                if id(comp) not in seen:
                    seen.add(id(comp))
                    matched.append(comp)
            else:
                skipped.append(entry)

        console.print(f"  Matched {len(matched)} host(s) from {p.name}")
        if skipped:
            shown = ", ".join(skipped[:10]) + ("..." if len(skipped) > 10 else "")
            console.print(f"  [warn]Skipped {len(skipped)} not in collection:[/warn] {shown}")
        return matched

    def _collect_crawl(self, args: list[str]) -> None:
        """Network crawl: enumerate sessions and local groups on computers via SMB."""
        if self._collection_data is None:
            console.print("[bad]No collection loaded. Run 'collect run' or 'collect load <id>' first.[/bad]")
            return

        if not self._ensure_credentials(operation="smb"):
            return
        conn = self._connection_dict()

        from lazyhound.finder.collect.network_collector import (
            summarize_targets,
            format_ou_tree,
            NetworkCollectionJob,
            EnumerationTracker,
        )

        tokens = list(args)
        targets_opt = pop_option(tokens, "targets")
        ou_filter = pop_option(tokens, "ou")
        batch_size_str = pop_option(tokens, "batch-size", "50")
        smb_workers_str = pop_option(tokens, "smb-workers", "10")
        smb_timeout_str = pop_option(tokens, "smb-timeout", "5")
        recheck = pop_flag(tokens, "--recheck")
        background = pop_flag(tokens, "--background")

        console.print("\n[bold cyan]Network Crawl — session & local group enumeration via SMB[/bold cyan]\n")

        objects = self._collection_data.get("objects", [])
        summary = summarize_targets(objects)

        if summary.total == 0:
            console.print("[bad]No computer objects in loaded collection.[/bad]")
            return

        # Load tracker from collection (tracks previously crawled hosts)
        tracker = EnumerationTracker.from_collection(self._collection_data)
        ts = tracker.summary()

        # Display classification
        table = clean_table(title="Computer Targets", show_header=True, header_style="bold")
        table.add_column("Category", style="cyan", min_width=22)
        table.add_column("Count", justify="right", style="bold")
        table.add_row("Domain Controllers", str(len(summary.domain_controllers)))
        table.add_row("Servers", str(len(summary.servers)))
        table.add_row("Workstations", str(len(summary.workstations)))
        table.add_row("[bold]Total[/bold]", f"[bold]{summary.total}[/bold]")
        console.print(table)

        # Show previous crawl state
        if ts["total_tracked"] > 0:
            console.print()
            pt = clean_table(title="Previous Crawl State", show_header=True, header_style="bold")
            pt.add_column("Metric", style="cyan", min_width=22)
            pt.add_column("Value", justify="right", style="bold")
            pt.add_row("Hosts tracked", str(ts["total_tracked"]))
            pt.add_row("Reachable", str(ts["reachable"]))
            pt.add_row("Unreachable", str(ts["unreachable"]))
            pt.add_row("Sessions collected", str(ts["sessions_collected"]))
            pt.add_row("Local groups collected", str(ts["local_groups_collected"]))
            console.print(pt)
            if not recheck:
                console.print("  [dim]Use --recheck to re-enumerate already collected hosts[/dim]")

        # OU hierarchy
        ou_lines = format_ou_tree(summary.ou_roots)
        if ou_lines:
            console.print("\n[bold]OU Hierarchy (computer counts):[/bold]")
            for line in ou_lines:
                console.print(f"  {line}")

        console.print()

        # Target selection
        selected = summary.all_computers
        if targets_opt:
            selected = self._crawl_select_by_name(targets_opt, summary)
        elif ou_filter:
            selected = self._crawl_select_by_ou(ou_filter, summary)
        else:
            # Interactive menu
            console.print("[bold]Select targets:[/bold]")
            console.print(f"  1) All ({summary.total})")
            console.print(f"  2) Domain Controllers only ({len(summary.domain_controllers)})")
            console.print(f"  3) Servers only ({len(summary.servers)})")
            console.print(f"  4) Workstations only ({len(summary.workstations)})")
            console.print(f"  5) DCs + Servers ({len(summary.domain_controllers) + len(summary.servers)})")
            console.print("  6) Select by OU")
            console.print("  7) Import host FQDNs/IPs from a file")
            console.print()
            try:
                choice = input("Choice [1]: ").strip() or "1"
            except (EOFError, KeyboardInterrupt):
                console.print()
                return
            if choice == "1":
                selected = summary.all_computers
            elif choice == "2":
                selected = summary.domain_controllers
            elif choice == "3":
                selected = summary.servers
            elif choice == "4":
                selected = summary.workstations
            elif choice == "5":
                selected = summary.domain_controllers + summary.servers
            elif choice == "6":
                selected = self._crawl_interactive_ou(summary)
                if selected is None:
                    return
            elif choice == "7":
                try:
                    fpath = input("Path to host list file: ").strip()
                except (EOFError, KeyboardInterrupt):
                    console.print()
                    return
                if not fpath:
                    return
                selected = self._crawl_select_from_file(fpath, summary)
                if not selected:
                    console.print("[bad]No targets matched the file.[/bad]")
                    return
            else:
                console.print(f"[bad]Invalid choice: {choice}[/bad]")
                return

        if not selected:
            console.print("[bad]No targets selected.[/bad]")
            return

        # Filter pending hosts
        skipped_count = 0
        if recheck:
            pending = selected
            console.print(f"  [bold]--recheck:[/bold] re-enumerating all {len(selected)} host(s)")
        else:
            pending, already = tracker.filter_pending(selected, True, True)
            skipped_count = len(already)
            if already:
                console.print(f"  Skipping {len(already)} already-collected ({len(pending)} remaining)")
            if not pending:
                console.print("[ok]All selected hosts already crawled. Use --recheck to force.[/ok]")
                return

        batch_size = int(batch_size_str)
        total_batches = max(1, (len(pending) + batch_size - 1) // batch_size)
        console.print(
            f"\n[bold]Crawling {len(pending)} host(s) in {total_batches} batch(es) "
            f"(size {batch_size}, {smb_workers_str} workers)[/bold]"
        )

        # Build job
        job = NetworkCollectionJob(
            targets=pending,
            username=conn.get("username", ""),
            password=conn.get("password", ""),
            domain=conn.get("domain", ""),
            nthash=conn.get("nthash") or "",
            ccache=conn.get("ccache", ""),
            collect_sessions=True,
            collect_local_groups=True,
            max_workers=int(smb_workers_str),
            timeout=int(smb_timeout_str),
            batch_size=batch_size,
            tracker=tracker,
            nameserver=conn.get("nameserver", ""),
        )

        def _on_batch(progress):
            console.print(
                f"    Batch {progress.batch_number}/{progress.total_batches}: "
                f"{progress.hosts_scanned_total}/{progress.hosts_total} scanned, "
                f"reachable={progress.reachable}, "
                f"sessions={progress.sessions}, "
                f"local_members={progress.local_group_members}"
            )

        job.set_batch_callback(_on_batch)
        self._enum_job = job

        if background:
            job.start()
            console.print("[ok]Crawl started in background.[/ok]")
            console.print("  [dim]Use: crawl status | crawl pause | crawl resume | crawl stop[/dim]")
            return

        console.print("[dim]Starting crawl (Ctrl+C to cancel)...[/dim]\n")
        job.start()
        try:
            job.wait()
        except KeyboardInterrupt:
            console.print()
            job.stop()
            job.wait(timeout=5)
            self._finalize_crawl(job, tracker, skipped_count)
            s = job.status()
            console.print(
                f"[warn]Crawl cancelled. Partial results saved: "
                f"{s['hosts_scanned']}/{s['hosts_total']} scanned, "
                f"{s['sessions']} sessions, "
                f"{s['local_group_members']} local group members[/warn]"
            )
            return

        # Finalize
        self._finalize_crawl(job, tracker, skipped_count)

    def _collect_adcs(self, args: list[str]) -> None:
        """`collect adcs` — CA-host ADCS enrichment of the loaded collection."""
        if self._collection_data is None:
            console.print("[bad]No collection loaded. Run 'collect run' or "
                          "'collect load <id>' first.[/bad]")
            return
        if not self._ensure_credentials(operation="smb"):
            return
        tokens = list(args)
        timeout = int(pop_option(tokens, "smb-timeout", "5"))
        self._run_adcs_enrichment(self._connection_dict(), timeout)

    def _collect_mssql(self, args: list[str]) -> None:
        """`collect mssql` — enumerate MSSQL sysadmins on the loaded collection.

        Discovers instances from MSSQLSvc SPNs, authenticates with the current
        AD identity, reads server sysadmin membership, and attaches the result
        (``sql_admins`` + ``mssql_stats``) so analyze can draw SQLAdmin edges
        and raise findings. Opt-in and never part of ``collect run all``.
        """
        if self._collection_data is None:
            console.print("[bad]No collection loaded. Run 'collect run' or "
                          "'collect load <id>' first.[/bad]")
            return
        if not self._ensure_credentials(operation="smb"):
            return
        tokens = list(args)
        timeout = int(pop_option(tokens, "timeout", "5"))
        query_timeout = int(pop_option(tokens, "query-timeout", "10"))
        self._run_mssql_enumeration(self._connection_dict(), timeout,
                                    query_timeout)

    def _collect_mssqlhound(self, args: list[str]) -> None:
        """`collect mssqlhound <zip|json>` — import MSSQLHound OpenGraph output
        into the loaded collection's shared MSSQL plane.

        Parses the OpenGraph nodes/edges into the same first-class
        mssql_server/login/database objects and edges the native TDS collector
        emits (node ids collide by construction), folds them in, and stamps
        ``mssql_stats`` so the +MSSQL marker and analyze findings surface.
        Reads a local file only — no credentials, no network.
        """
        if self._collection_data is None:
            console.print("[bad]No collection loaded. Run 'collect run' or "
                          "'collect load <id>' first.[/bad]")
            return
        path = next((a for a in args if not a.startswith("-")), "")
        if not path:
            console.print("[bad]Usage: collect mssqlhound "
                          "<mssqlhound.zip|.json>[/bad]")
            return
        if not os.path.isfile(path):
            console.print(f"[bad]File not found: {path}[/bad]")
            return
        from lazyhound.finder.utils_pkg import mssql_ingestor
        from lazyhound.finder.collect.collection_meta import (
            compose_collection_method,
        )

        try:
            objs, edges, stats = mssql_ingestor.ingest_zip(
                path, self._collection_data.get("objects", []))
        except Exception as exc:  # noqa: BLE001
            console.print(f"[bad]Failed to parse MSSQLHound output: {exc}[/bad]")
            return

        self._fold_mssql_plane(objs, edges)
        meta = self._collection_data.setdefault("meta", {})
        prev = meta.get("mssql_stats") or {}
        # Merge so a prior native run's counts are not lost.
        merged = dict(prev)
        for k, v in stats.items():
            merged[k] = (merged.get(k, 0) or 0) + v if isinstance(v, int) else v
        meta["mssql_stats"] = merged
        meta["collection_method"] = compose_collection_method(meta)
        self._update_collection_in_db()
        console.print(
            f"[ok]MSSQLHound import complete: {stats['nodes']} node(s), "
            f"{stats['edges']} edge(s) "
            f"({stats.get('hostfor_synthesized', 0)} HostFor synthesized). "
            f"Method: {meta['collection_method']}[/ok]")
        console.print("[dim]Re-run 'analyze run' to see MSSQL findings.[/dim]")

    def _fold_mssql_plane(self, mssql_objects: list[dict],
                          mssql_edges: list[dict]) -> None:
        """Fold first-class MSSQL nodes into the unified ``objects`` list and
        stamp the edges onto ``mssql_edges`` (mirrors the Azure plane). Deduped
        by ``object_sid`` and ``(edge_type, source_id, target_id)`` so
        re-running ``collect mssql`` is idempotent.
        """
        if mssql_objects:
            existing = self._collection_data.setdefault("objects", [])
            have = {o.get("object_sid") for o in existing
                    if o.get("object_sid")}
            for o in mssql_objects:
                oid = o.get("object_sid")
                if oid and oid not in have:
                    existing.append(o)
                    have.add(oid)
        if mssql_edges:
            edges = self._collection_data.setdefault("mssql_edges", [])
            seen = {(e.get("edge_type"), e.get("source_id"),
                     e.get("target_id")) for e in edges}
            for e in mssql_edges:
                key = (e.get("edge_type"), e.get("source_id"),
                       e.get("target_id"))
                if key not in seen:
                    edges.append(e)
                    seen.add(key)

    def _fold_sccm_plane(self, sccm_objects: list[dict],
                         sccm_edges: list[dict]) -> None:
        """Fold first-class SCCM nodes into the unified ``objects`` list and
        stamp the edges onto ``sccm_edges`` (mirrors the MSSQL plane). Deduped
        by ``object_sid`` and ``(edge_type, source_id, target_id)`` so a repeat
        ``collect cmbp`` is idempotent.
        """
        if sccm_objects:
            existing = self._collection_data.setdefault("objects", [])
            have = {o.get("object_sid") for o in existing
                    if o.get("object_sid")}
            for o in sccm_objects:
                oid = o.get("object_sid")
                if oid and oid not in have:
                    existing.append(o)
                    have.add(oid)
        if sccm_edges:
            edges = self._collection_data.setdefault("sccm_edges", [])
            seen = {(e.get("edge_type"), e.get("source_id"),
                     e.get("target_id")) for e in edges}
            for e in sccm_edges:
                key = (e.get("edge_type"), e.get("source_id"),
                       e.get("target_id"))
                if key not in seen:
                    edges.append(e)
                    seen.add(key)

    def _collect_cmbp(self, args: list[str]) -> None:
        """`collect cmbp <zip|json>` — import ConfigManBearPig OpenGraph output
        into the loaded collection's shared SCCM plane, and fold the embedded
        MSSQL site-database block into the MSSQL plane (the SCCM↔MSSQL
        cross-link). Reads a local file only — no credentials, no network.
        """
        if self._collection_data is None:
            console.print("[bad]No collection loaded. Run 'collect run' or "
                          "'collect load <id>' first.[/bad]")
            return
        path = next((a for a in args if not a.startswith("-")), "")
        if not path:
            console.print("[bad]Usage: collect cmbp "
                          "<configmanbearpig.zip|.json>[/bad]")
            return
        if not os.path.isfile(path):
            console.print(f"[bad]File not found: {path}[/bad]")
            return
        from lazyhound.finder.utils_pkg import sccm_ingestor
        from lazyhound.finder.collect.collection_meta import (
            compose_collection_method,
        )

        try:
            sccm_objs, sccm_edges, mssql_objs, mssql_edges, stats = (
                sccm_ingestor.ingest_zip(
                    path, self._collection_data.get("objects", [])))
        except Exception as exc:  # noqa: BLE001
            console.print(
                f"[bad]Failed to parse ConfigManBearPig output: {exc}[/bad]")
            return

        self._fold_sccm_plane(sccm_objs, sccm_edges)
        if mssql_objs or mssql_edges:
            self._fold_mssql_plane(mssql_objs, mssql_edges)

        meta = self._collection_data.setdefault("meta", {})
        prev = meta.get("sccm_stats") or {}
        merged = dict(prev)
        for k, v in stats.items():
            merged[k] = (merged.get(k, 0) or 0) + v if isinstance(v, int) else v
        meta["sccm_stats"] = merged
        if mssql_objs or mssql_edges:
            meta.setdefault("mssql_stats", {})
            meta["mssql_stats"]["cmbp_nodes"] = stats.get("mssql_nodes", 0)
            meta["mssql_stats"]["cmbp_edges"] = stats.get("mssql_edges", 0)
        meta["collection_method"] = compose_collection_method(meta)
        self._update_collection_in_db()
        console.print(
            f"[ok]ConfigManBearPig import complete: {stats['sccm_nodes']} "
            f"SCCM node(s), {stats['sccm_edges']} SCCM edge(s), "
            f"{stats['sites']} site(s); {stats['mssql_nodes']} MSSQL node(s) / "
            f"{stats['mssql_edges']} edge(s) cross-linked. "
            f"Method: {meta['collection_method']}[/ok]")
        console.print("[dim]Re-run 'analyze run' to see SCCM findings.[/dim]")

    def _run_mssql_enumeration(self, conn: dict, timeout: int,
                               query_timeout: int) -> None:
        from lazyhound.finder.connectors import mssql as mssql_mod
        from lazyhound.finder.collect.collection_meta import (
            compose_collection_method,
        )

        objects = self._collection_data.get("objects", [])
        instances = mssql_mod.discover_instances(objects)
        console.print("\n[bold cyan]MSSQL SQLAdmin — sysadmin enumeration "
                      "via TDS[/bold cyan]\n")
        if not instances:
            console.print("[warn]No MSSQLSvc SPNs in the loaded collection "
                          "— nothing to enumerate.[/warn]")
            return
        console.print(f"Discovered {len(instances)} MSSQL instance(s) from "
                      "MSSQLSvc SPNs; authenticating with the AD identity...")

        sql_admins, mssql_objects, mssql_edges, stats = (
            mssql_mod.collect_mssql(
                objects, conn, timeout=timeout, query_timeout=query_timeout))

        self._collection_data["sql_admins"] = sql_admins
        self._fold_mssql_plane(mssql_objects, mssql_edges)
        meta = self._collection_data.setdefault("meta", {})
        meta["mssql_stats"] = stats
        meta["collection_method"] = compose_collection_method(meta)
        self._update_collection_in_db()

        console.print(
            f"[ok]MSSQL enumeration complete: {stats['reachable']}/"
            f"{stats['instances']} instance(s) reachable, "
            f"{stats['edges']} SQLAdmin edge(s). "
            f"Method: {meta['collection_method']}[/ok]")
        if sql_admins:
            console.print("[dim]Re-run 'analyze run' to see SQLAdmin findings "
                          "and paths.[/dim]")

    def _collect_sccm(self, args: list[str]) -> None:
        """`collect sccm` — passive SCCM topology enrichment of the loaded
        collection.

        Reads the AD System Management container over LDAP (site server[s] via
        its DACL, management points, sites), tags the corroborated primary site
        server Tier Zero, and attaches ``sccm_stats`` so analyze surfaces the
        site-takeover findings. Opt-in and never part of ``collect run all``.
        """
        if self._collection_data is None:
            console.print("[bad]No collection loaded. Run 'collect run' or "
                          "'collect load <id>' first.[/bad]")
            return
        if not self._ensure_credentials(operation="ldap"):
            return
        self._run_sccm_collection(self._connection_dict())

    def _run_sccm_collection(self, conn: dict) -> None:
        from lazyhound.finder.collect.sccm_collect import (
            collect_sccm_objects, connect_ldap, merge_sccm_into_collection,
        )

        console.print("\n[bold cyan]SCCM — passive topology via LDAP[/bold cyan]\n")
        try:
            connection, base_dn = connect_ldap(conn)
        except Exception as exc:  # noqa: BLE001 - report and continue
            console.print(f"[bad]LDAP bind failed: {exc}[/bad]")
            return
        try:
            objects = collect_sccm_objects(connection, base_dn)
        finally:
            try:
                connection.unbind()
            except Exception:
                pass

        if not objects:
            console.print("[warn]No SCCM data in AD (System Management "
                          "container absent, or the SCCM schema extension is "
                          "not applied). Nothing added.[/warn]")
            return

        merge_sccm_into_collection(self._collection_data, objects)
        if hasattr(self, "_query_index"):
            self._query_index = None
        self._update_collection_in_db()
        stats = self._collection_data["meta"]["sccm_stats"]
        servers = sum(
            1 for o in self._collection_data.get("objects", [])
            if (o.get("properties") or {}).get("sccm_role") == "primary_site_server")
        console.print(
            f"[ok]SCCM collection complete: {stats['management_points']} "
            f"management point(s), {stats['sites']} site(s), {servers} primary "
            f"site server(s) identified. "
            f"Method: {self._collection_data['meta']['collection_method']}[/ok]")
        console.print("[dim]Re-run 'analyze run' to see SCCM site-takeover "
                      "findings.[/dim]")

    def _run_adcs_enrichment(self, conn: dict, timeout: int) -> None:
        """CA-host ADCS enrichment: gather ESC6/7/8/11 data and merge it into
        the loaded collection so analyze/report can surface it offline."""
        from lazyhound.finder.collect.adcs_enrich import (
            ca_hosts_from_collection, enrich_ca, merge_adcs_into_collection,
        )
        console.print("\n[bold cyan]ADCS Enrichment — CA-host ESC collection[/bold cyan]\n")
        cas = ca_hosts_from_collection(self._collection_data)
        if not cas:
            console.print("[warn]No CA (pKIEnrollmentService) objects in the loaded "
                          "collection. Run 'collect run' against a domain with AD CS "
                          "first.[/warn]")
            return
        console.print(f"[dim]Enriching {len(cas)} CA host(s): HTTP web-enrollment probe + "
                      f"registry (EDITF/InterfaceFlags/Security)...[/dim]\n")
        results: dict[str, dict] = {}
        for ca in cas:
            console.print(f"[*] {ca['ca_name']} @ {ca['host']} ...")
            try:
                block = enrich_ca(
                    ca,
                    username=conn.get("username", ""),
                    password=conn.get("password", ""),
                    domain=conn.get("domain", ""),
                    nthash=conn.get("nthash") or "",
                    ccache=conn.get("ccache", ""),
                    timeout=timeout,
                )
            except Exception as exc:  # noqa: BLE001 - report and continue
                console.print(f"    [bad]enrichment failed: {exc}[/bad]")
                continue
            results[ca["key"]] = block
            web = "reachable" if block["web_enrollment_http"] else "not reachable"
            if block["editf_san2"] is None:
                reg = "registry unreadable (Remote Registry off?)"
            else:
                reg = (f"EDITF_SAN2={block['editf_san2']}, "
                       f"RPC-encrypt-enforced={block['enforce_encrypt_rpc']}")
            console.print(f"    web enrollment: {web}  ·  {reg}")

        if not results:
            console.print("[warn]No CA hosts enriched.[/warn]")
            return

        merge_adcs_into_collection(self._collection_data, results)
        if hasattr(self, "_query_index"):
            self._query_index = None
        self._update_collection_in_db()
        enr = self._collection_data["meta"]["adcs_enrichment"]
        console.print(
            f"\n[ok]ADCS enrichment complete: {enr['cas_enriched']}/{enr['cas_total']} "
            f"CA(s); registry {'reachable' if enr['registry_reachable'] else 'unreadable'}. "
            f"Method: {self._collection_data['meta']['collection_method']}[/ok]"
        )
        console.print("[dim]Re-run 'analyze run' to see ESC6/7/8/11 findings.[/dim]")

    def _collect_crawl_dispatch(self, subcmd: str) -> None:
        """Handle crawl subcommands: status, pause, resume, stop."""
        if subcmd == "status":
            self._crawl_status()
        elif subcmd == "pause":
            if self._enum_job:
                self._enum_job.pause()
                console.print("[warn]Crawl paused after current batch.[/warn]")
            else:
                console.print("[dim]No crawl job active.[/dim]")
        elif subcmd == "resume":
            if self._enum_job:
                self._enum_job.resume()
                console.print("[ok]Crawl resumed.[/ok]")
            else:
                console.print("[dim]No crawl job active.[/dim]")
        elif subcmd == "stop":
            if self._enum_job:
                self._enum_job.stop()
                self._enum_job.wait(timeout=5)
                if self._collection_data and self._enum_job._tracker:
                    self._finalize_crawl(self._enum_job, self._enum_job._tracker)
                s = self._enum_job.status()
                console.print(
                    f"[warn]Crawl cancelled. Partial results saved: "
                    f"{s['hosts_scanned']}/{s['hosts_total']} scanned, "
                    f"{s['sessions']} sessions, "
                    f"{s['local_group_members']} local group members[/warn]"
                )
            else:
                console.print("[dim]No crawl job active.[/dim]")

    def _crawl_status(self) -> None:
        from lazyhound.finder.collect.network_collector import EnumerationTracker

        ts = None
        if self._collection_data:
            tracker = EnumerationTracker.from_collection(self._collection_data)
            ts = tracker.summary()
            if ts["total_tracked"] > 0:
                console.print("\n[bold]Crawl Tracker (persisted):[/bold]")
                console.print(f"  Hosts tracked:          {ts['total_tracked']}")
                console.print(f"  Reachable:              {ts['reachable']}")
                console.print(f"  Unreachable:            {ts['unreachable']}")
                console.print(f"  Sessions collected:     {ts['sessions_collected']}")
                console.print(f"  Local groups collected: {ts['local_groups_collected']}")

        if self._enum_job is None:
            if not (ts and ts["total_tracked"] > 0):
                console.print("[dim]No crawl job active.[/dim]")
            return

        s = self._enum_job.status()
        console.print(f"\n[bold]Active Crawl Job:[/bold]")
        console.print(f"  State:         {s['state'].upper()}")
        console.print(f"  Batch:         {s['batch']}/{s['total_batches']}")
        console.print(f"  Hosts scanned: {s['hosts_scanned']}/{s['hosts_total']}")
        console.print(f"  Reachable:     {s['hosts_reachable']}")
        console.print(f"  Sessions:      {s['sessions']}")
        console.print(f"  Local members: {s['local_group_members']}")

    def _finalize_crawl(self, job, tracker, skipped_count: int = 0) -> None:
        """Merge crawl results into loaded collection and update DB.

        *skipped_count* is the number of already-collected hosts skipped this
        run (0 when finalising from a job control command with no such context).
        """
        from lazyhound.finder.collect.network_collector import (
            resolve_member_names,
            merge_network_into_collection,
        )

        net_result = job.result
        tracker.save_to_collection(self._collection_data)

        if net_result.hosts_reachable > 0:
            sid_map = self._collection_data.get("sid_map", {})
            resolve_member_names(net_result, sid_map)
            merge_network_into_collection(self._collection_data, net_result)
            # Invalidate query index so it rebuilds with new data
            if hasattr(self, "_query_index"):
                self._query_index = None

        self._update_collection_in_db()

        ts = tracker.summary()
        for line in self._crawl_summary_lines(net_result, ts, skipped_count):
            console.print(line)

    @staticmethod
    def _crawl_summary_lines(net_result, ts: dict, skipped_count: int) -> list[str]:
        """Build the two crawl-summary lines, each labelled with its scope.

        The counts come from two different scopes and previously read as
        contradictory (e.g. '0/11 reachable' next to '1 reachable'):
          * 'this run' — only the hosts crawled just now (skipped hosts excluded)
          * 'all runs' — the cumulative tracker across every crawl of the
            loaded collection.
        Labelling each makes the divergence self-explanatory.
        """
        skipped_note = (
            f", {skipped_count} skipped (already collected)" if skipped_count else ""
        )
        return [
            f"\n[ok]Crawl complete (this run): "
            f"{net_result.hosts_reachable}/{net_result.hosts_total} reachable, "
            f"{net_result.total_sessions} sessions, "
            f"{net_result.total_local_group_members} local group members"
            f"{skipped_note}[/ok]",
            f"[dim]Cumulative (all runs): {ts['total_tracked']} hosts tracked — "
            f"{ts['reachable']} reachable, {ts['unreachable']} unreachable[/dim]",
        ]

    def _update_collection_in_db(self) -> None:
        """Update the DB entry for the loaded collection."""
        if not self._collection_id or not self._collection_data:
            return
        try:
            self._finder_history.update_collection(
                self._collection_id, self._collection_data
            )
        except Exception as e:
            console.print(f"[dim]Could not update collection in DB: {e}[/dim]")

    def _crawl_select_by_name(self, targets_opt: str, summary) -> list:
        mapping = {
            "all": summary.all_computers,
            "dcs": summary.domain_controllers,
            "domain-controllers": summary.domain_controllers,
            "servers": summary.servers,
            "workstations": summary.workstations,
        }
        selected = []
        for part in targets_opt.lower().split(","):
            part = part.strip()
            if part in mapping:
                selected.extend(mapping[part])
            else:
                console.print(f"[bad]Unknown target: {part}. Valid: {', '.join(mapping.keys())}[/bad]")
                return []
        return selected

    def _crawl_select_by_ou(self, ou_filter: str, summary) -> list:
        matched = [c for c in summary.all_computers if ou_filter.lower() in c.ou.lower()]
        if not matched:
            console.print(f"[bad]No computers in OUs matching '{ou_filter}'[/bad]")
        return matched

    def _crawl_interactive_ou(self, summary) -> list | None:
        ous = [(dn, node) for dn, node in summary.ou_map.items()
               if node.total_computer_count > 0]
        ous.sort(key=lambda x: x[1].name.lower())
        if not ous:
            console.print("[bad]No OUs with computers found.[/bad]")
            return None

        console.print("\n[bold]OUs with computers:[/bold]")
        for i, (dn, node) in enumerate(ous, 1):
            console.print(f"  {i:3d}) {node.name} ({node.total_computer_count} computers)  [dim]{node.dn}[/dim]")
        console.print("\nEnter OU number(s), comma-separated (e.g. 1,3,5), or 'all':")

        try:
            choice = input("OU selection: ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print()
            return None

        if choice.lower() == "all":
            return summary.all_computers

        selected = []
        seen = set()
        for part in choice.split(","):
            part = part.strip()
            try:
                idx = int(part) - 1
                if 0 <= idx < len(ous):
                    dn, node = ous[idx]
                    for comp in summary.all_computers:
                        if comp.ou.lower() == node.dn.lower() or \
                                comp.dn.lower().endswith("," + node.dn.lower()):
                            key = comp.dn.lower()
                            if key not in seen:
                                seen.add(key)
                                selected.append(comp)
                else:
                    console.print(f"[bad]Invalid OU number: {part}[/bad]")
            except ValueError:
                console.print(f"[bad]Invalid input: {part}[/bad]")
        return selected if selected else None

    def _collect_clear(self, args: list[str]) -> None:
        """Strip session and/or local-admin data from the loaded collection."""
        if not self._collection_data:
            console.print("[bad]No collection loaded.[/bad]")
            return

        tokens = list(args)
        clear_sessions = pop_flag(tokens, "--sessions")
        clear_local_admins = pop_flag(tokens, "--local-admins")
        clear_adcs = pop_flag(tokens, "--adcs")
        clear_sccm = pop_flag(tokens, "--sccm")
        clear_mssql = pop_flag(tokens, "--mssql")
        clear_azure = pop_flag(tokens, "--azure")
        clear_all = pop_flag(tokens, "--all")

        if clear_all:
            clear_sessions = True
            clear_local_admins = True
            clear_adcs = True
            clear_sccm = True
            clear_mssql = True
            clear_azure = True

        if not clear_sessions and not clear_local_admins and not clear_adcs \
                and not clear_sccm and not clear_mssql and not clear_azure:
            # Interactive menu
            sess_count = len(self._collection_data.get("sessions", []))
            lg_count = len(self._collection_data.get("local_group_members", []))
            console.print("\n[bold]Clear network enumeration data:[/bold]")
            console.print(f"  1) All — sessions ({sess_count:,}) + local-admins ({lg_count:,}) + tracker")
            console.print(f"  2) Sessions only ({sess_count:,})")
            console.print(f"  3) Local-admins only ({lg_count:,})")
            console.print(f"  4) Cancel")
            try:
                choice = input("\nChoice [4]: ").strip() or "4"
            except (EOFError, KeyboardInterrupt):
                console.print()
                return
            if choice == "1":
                clear_sessions = True
                clear_local_admins = True
            elif choice == "2":
                clear_sessions = True
            elif choice == "3":
                clear_local_admins = True
            else:
                return

        cleared: list[str] = []
        meta = self._collection_data.get("meta", {})

        if clear_sessions:
            count = len(self._collection_data.get("sessions", []))
            self._collection_data["sessions"] = []
            cleared.append(f"{count:,} sessions")

        if clear_local_admins:
            count = len(self._collection_data.get("local_group_members", []))
            self._collection_data["local_group_members"] = []
            cleared.append(f"{count:,} local-admin entries")

        if clear_sessions and clear_local_admins:
            meta.pop("enumeration_tracker", None)
            meta.pop("network_stats", None)

        if clear_adcs:
            n = 0
            for o in self._collection_data.get("objects", []):
                if o.get("object_class") == "pki" and o.pop("adcs", None) is not None:
                    n += 1
            meta.pop("adcs_enrichment", None)
            cleared.append(f"ADCS enrichment on {n} CA(s)")

        if clear_sccm:
            objs = self._collection_data.get("objects", [])
            before = len(objs)
            self._collection_data["objects"] = [
                o for o in objs
                if not str(o.get("object_class", "")).startswith("sccm_")
            ]
            removed = before - len(self._collection_data["objects"])
            untagged = 0
            for o in self._collection_data["objects"]:
                if (o.get("properties") or {}).pop("sccm_role", None) is not None:
                    untagged += 1
            # Drop the SCCM-plane edges and the native MSSQL site-DB cross-link
            # (mssql_server nodes + HostFor/ExecuteOnHost edges we synthesized),
            # so no SCCM finding or graph edge survives the clear.
            self._collection_data.pop("sccm_edges", None)
            xlink = {o.get("object_sid") for o in self._collection_data["objects"]
                     if (o.get("properties") or {}).get("source") == "sccm_crosslink"}
            if xlink:
                self._collection_data["objects"] = [
                    o for o in self._collection_data["objects"]
                    if (o.get("properties") or {}).get("source") != "sccm_crosslink"
                ]
                m_edges = self._collection_data.get("mssql_edges")
                if m_edges:
                    self._collection_data["mssql_edges"] = [
                        e for e in m_edges
                        if e.get("source_id") not in xlink
                        and e.get("target_id") not in xlink
                    ]
            meta.pop("sccm_stats", None)
            cleared.append(f"SCCM topology ({removed} object(s), "
                           f"{untagged} site-server tag(s))")

        if clear_mssql:
            objs = self._collection_data.get("objects", [])
            before = len(objs)
            self._collection_data["objects"] = [
                o for o in objs
                if not str(o.get("object_class", "")).startswith("mssql_")
            ]
            removed = before - len(self._collection_data["objects"])
            # Drop every MSSQL-plane edge and the plane stats so no MSSQL
            # finding or graph edge survives the clear.
            self._collection_data.pop("mssql_edges", None)
            meta.pop("mssql_stats", None)
            cleared.append(f"MSSQL plane ({removed} object(s))")

        if clear_azure:
            objs = self._collection_data.get("objects", [])
            before = len(objs)
            self._collection_data["objects"] = [
                o for o in objs
                if not str(o.get("object_class", "")).startswith(("aad_", "azure_"))
            ]
            n = before - len(self._collection_data["objects"])
            self._collection_data.pop("azure_objects", None)
            self._collection_data.pop("azure_edges", None)
            self._collection_data.pop("hybrid_edges", None)
            meta.pop("azure_stats", None)
            meta.pop("azure_ingested_at", None)
            cleared.append(f"Azure plane ({n} object(s))")

        # Recompose the method label from the remaining markers.
        from lazyhound.finder.collect.collection_meta import compose_collection_method
        meta["collection_method"] = compose_collection_method(meta)

        if hasattr(self, "_query_index"):
            self._query_index = None

        self._update_collection_in_db()
        console.print(f"[ok]Cleared: {', '.join(cleared)}[/ok]")

    def _collect_load(self, args: list[str]) -> None:
        if not args:
            console.print("[bad]Usage: load <collection_id|file_path>[/bad]")
            self._collect_list()
            return
        ref = args[0]

        # Resolve a (possibly partial) collection id against the DB: an exact id
        # or a unique prefix -> full id; >1 match -> ambiguous (stop and show
        # them); no match -> leave ref unchanged so a file path still loads below.
        try:
            matches = self._finder_history.match_collection_ids(ref)
        except Exception:
            matches = []
        if len(matches) == 1:
            ref = matches[0]
        elif len(matches) > 1:
            console.print(f"[warn]Ambiguous collection id '{ref}' — "
                          f"{len(matches)} matches:[/warn]")
            for m in matches[:8]:
                console.print(f"  [dim]{m}[/dim]")
            return

        # Try loading from DB by collection_id first
        try:
            data = self._finder_history.get_collection(ref)
            if data:
                # Drop the previous collection's derived caches (active domain,
                # query index, prior analyze/scan results) before switching —
                # otherwise a stale active domain scopes the new collection's
                # findings to the wrong realm ("No actionable findings in scope").
                self._reset_collection_state()
                self._collection_data = data
                self._collection_file = None
                self._collection_id = ref
                self._set_active_pointer(ref)
                self._collection_domain = data.get("meta", {}).get("domain", "unknown")
                objects = data.get("objects", [])
                total = data.get("meta", {}).get("object_count", len(objects))
                console.print(
                    f"[ok]Loaded from DB: {self._collection_id} — "
                    f"{self._collection_domain} ({total} objects)[/ok]"
                )
                return
        except Exception:
            pass

        # Fall back to file path
        path = Path(ref).expanduser()
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                self._reset_collection_state()
                self._collection_data = data
                self._collection_file = path
                self._collection_domain = data.get("meta", {}).get("domain", "unknown")
                objects = data.get("objects", [])
                total = data.get("meta", {}).get("object_count", len(objects))
                console.print(
                    f"[ok]Loaded from file: {path.name} — "
                    f"{self._collection_domain} ({total} objects)[/ok]"
                )
            except Exception as e:
                console.print(f"[bad]Load failed: {e}[/bad]")
        else:
            console.print(f"[bad]Collection not found: {ref}[/bad]")

    def _set_active_pointer(self, cid: str) -> None:
        """Persist the active-collection pointer so a later headless command
        resolves to what was just loaded, not a stale previous collection. Best
        effort: a pointer-write failure must never break a successful load."""
        hist = getattr(self, "history", None)
        if hist is not None and cid:
            try:
                hist.save_state("active_collection", cid)
            except Exception:
                pass

    def _reset_collection_state(self) -> None:
        """Clear the active collection and all derived per-collection caches."""
        self._collection_data = None
        self._collection_file = None
        self._collection_domain = ""
        self._active_domain_sid = ""
        self._collection_id = ""
        if hasattr(self, "_query_index"):
            self._query_index = None
        if hasattr(self, "_analysis_result"):
            self._analysis_result = None
        if hasattr(self, "_scan_results"):
            self._scan_results = None
        # The cached attack graph belongs to the previous collection — drop it.
        try:
            from lazyhound.finder.collect.analyzer import clear_graph_cache
            clear_graph_cache()
        except Exception:
            pass

    def _collect_unload(self) -> None:
        if self._collection_data:
            domain = self._collection_domain or "unknown"
            self._reset_collection_state()
            console.print(f"[ok]Collection unloaded ({domain}).[/ok]")
        else:
            console.print("[dim]No collection loaded.[/dim]")

    def _collect_list(self) -> None:
        try:
            db_collections = self._finder_history.list_collections()
        except Exception:
            db_collections = []

        if not db_collections:
            console.print("[dim]No stored collections found.[/dim]")
            return

        table = clean_table(title="Stored Collections", show_header=True, header_style="bold", expand=True)
        table.add_column("", width=3)
        table.add_column("ID", width=40, no_wrap=True)
        table.add_column("Domain", width=18)
        table.add_column("User", width=15)
        table.add_column("DC", width=16)
        table.add_column("Objects", width=8, justify="right")
        table.add_column("Method", width=10)
        table.add_column("Collected", width=20)

        for c in db_collections:
            cid = str(c.collection_id)
            loaded = self._collection_id and c.collection_id.startswith(self._collection_id)
            marker = "[bold green]*[/bold green]" if loaded else ""
            table.add_row(
                marker,
                cid,
                c.domain,
                c.run_as_user,
                c.dc or "",
                str(c.object_count),
                c.collection_method or "",
                (c.collected_at or "")[:19],
            )
        console.print(table)
        console.print(f"[dim]{len(db_collections)} collection(s). [ok]*[/ok] = loaded. Load with: collect load <collection_id>[/dim]")

    def _print_detailed_stats(self) -> None:
        """Detailed collection stats (search menu): per-class object breakdowns
        with enabled/disabled splits, realms, and OS inventory."""
        if not self._collection_data:
            console.print("[dim]No collection loaded.[/dim]")
            return

        objects = self._collection_data.get("objects", [])
        meta = self._collection_data.get("meta", {})
        total = meta.get("object_count", len(objects))

        # UAC flag constant (for the enabled/disabled split)
        UAC_DISABLED = 0x0002

        # Classify objects — AD (on-prem) vs Entra/Azure. The ingestor stores
        # Azure objects into 'objects' with aad_*/azure_* classes (also mirrored
        # into 'azure_objects'), so classify from 'objects' alone (no double-count).
        _AZ_PREFIXES = ("aad_", "azure_")
        _is_az = lambda o: str(o.get("object_class", "")).lower().startswith(_AZ_PREFIXES)
        ad_objs = [o for o in objects if not _is_az(o)]
        az_objs = [o for o in objects if _is_az(o)]
        users = [o for o in ad_objs if o.get("object_class") == "user"]
        computers = [o for o in ad_objs if o.get("object_class") == "computer"]
        groups = [o for o in ad_objs if o.get("object_class") == "group"]
        ous = sum(1 for o in ad_objs if o.get("object_class") == "ou")
        gpos = sum(1 for o in ad_objs if o.get("object_class") == "gpo")

        # Enabled/disabled split (for the object breakdown)
        enabled = disabled = 0
        for u in users:
            uac = u.get("properties", {}).get("userAccountControl", 0) or 0
            if uac & UAC_DISABLED:
                disabled += 1
            else:
                enabled += 1

        # Operating-system inventory (descriptive)
        os_counts: dict[str, int] = {}
        for c in computers:
            osys = c.get("properties", {}).get("operatingSystem", "") or "Unknown"
            os_counts[osys] = os_counts.get(osys, 0) + 1

        # Header panel
        collected_at = meta.get("collected_at", "")[:19].replace("T", " ")
        method = meta.get("collection_method", "")
        dc = meta.get("dc", "")
        run_as = meta.get("run_as_user", "")

        meta_bits = []
        if dc:
            meta_bits.append(f"DC: {dc}")
        if collected_at:
            meta_bits.append(f"Collected: {collected_at}")
        if method:
            meta_bits.append(method)
        if run_as:
            meta_bits.append(f"As: {run_as}")
        head = f"[bold cyan]{self._collection_domain}[/bold cyan]"
        if meta_bits:
            head += "\n[dim]" + "  ·  ".join(meta_bits) + "[/dim]"
        console.print()
        console.print(clean_panel(Text.from_markup(head),
                            title="[bold]Collection Overview[/bold]",
                            border_style="cyan", expand=False))

        # AD + Entra object breakdowns, stacked one-per-row, each bordered.
        obj_table = ent_table = None
        if ad_objs:
            obj_table = clean_table(title="Active Directory", title_style="bold green",
                              header_style="dim", expand=False)
            obj_table.add_column("Type", min_width=16)
            obj_table.add_column("Count", justify="right")
            obj_table.add_column("", style="dim")
            obj_table.add_row("Users", f"{len(users):,}",
                              f"{enabled:,} enabled · {disabled:,} disabled")
            obj_table.add_row("Computers", f"{len(computers):,}", "")
            obj_table.add_row("Groups", f"{len(groups):,}", "")
            obj_table.add_row("OUs", f"{ous:,}", "")
            obj_table.add_row("GPOs", f"{gpos:,}", "")
            obj_table.add_row("[dim]Total[/dim]", f"[bold]{len(ad_objs):,}[/bold]", "")
        if az_objs:
            _azn = lambda c: sum(1 for o in az_objs
                                 if str(o.get("object_class", "")).lower() == c)
            az_users = [o for o in az_objs
                        if str(o.get("object_class", "")).lower() == "aad_user"]
            az_enabled = sum(1 for o in az_users
                             if o.get("properties", {}).get("accountEnabled", True))
            ent_table = clean_table(title="Entra / Azure", title_style="bold blue",
                              header_style="dim", expand=False)
            ent_table.add_column("Type", min_width=16)
            ent_table.add_column("Count", justify="right")
            ent_table.add_column("", style="dim")
            ent_table.add_row("Users", f"{len(az_users):,}",
                              f"{az_enabled:,} enabled · {len(az_users) - az_enabled:,} disabled")
            for label, cls in (("Groups", "aad_group"),
                               ("Service Principals", "aad_sp"),
                               ("Applications", "aad_app"),
                               ("Devices", "aad_device"),
                               ("Tenants", "azure_tenant"),
                               ("Subscriptions", "azure_sub"),
                               ("Resource Groups", "azure_rg"),
                               ("Virtual Machines", "azure_vm"),
                               ("Key Vaults", "azure_kv")):
                c = _azn(cls)
                if c:
                    ent_table.add_row(label, f"{c:,}", "")
            ent_table.add_row("[dim]Total[/dim]", f"[bold]{len(az_objs):,}[/bold]", "")
        for t in (obj_table, ent_table):
            if t is not None:
                console.print()
                console.print(t)

        # Realms / domains in this collection (forest + Entra tenant breakdown)
        try:
            realms = self._ensure_query_index().domains()
        except Exception:
            realms = []
        if len(realms) > 1:
            console.print()
            realm_table = clean_table(title=f"Realms / Domains ({len(realms)})",
                                title_style="bold", header_style="dim",
                                expand=False)
            realm_table.add_column("Realm", min_width=24)
            realm_table.add_column("Type", width=13)
            realm_table.add_column("Objects", justify="right", width=9)
            realm_table.add_column("Users", justify="right", width=8)
            for d in realms:
                is_tenant = d.netbios.upper().startswith("ENTRA")
                # Uppercase domain-looking labels (AD FQDN / onmicrosoft); leave
                # a display-name or SID fallback as-is.
                name = d.label.upper() if "." in d.label else d.label
                rtype = "Entra tenant" if is_tenant else "AD domain"
                realm_table.add_row(name, rtype,
                                    f"{d.object_count:,}", f"{d.user_count:,}")
            console.print(realm_table)

        # OS breakdown (if any)
        if computers:
            console.print()
            os_table = clean_table(title="Computer Operating Systems",
                             title_style="bold", header_style="dim",
                             expand=False)
            os_table.add_column("Operating System", min_width=30)
            os_table.add_column("Count", justify="right", width=8)
            for osys, cnt in sorted(os_counts.items(), key=lambda x: -x[1]):
                os_table.add_row(osys, str(cnt))
            console.print(os_table)

        # File info
        if self._collection_file:
            console.print(f"\n[dim]Source: {self._collection_file}[/dim]")

    def _pick_collection(self, prompt: str = "Select collection to export"):
        """Pick a stored collection to act on. Returns (data, domain) or None.

        Default is the currently loaded collection (Enter keeps it). Picking
        another collection does NOT change the active loaded collection.
        """
        try:
            cols = self._finder_history.list_collections()
        except Exception:
            cols = []

        if not cols and not self._collection_data:
            console.print("[dim]No collections available.[/dim]")
            return None

        if cols:
            table = clean_table(title="Stored Collections", show_header=True,
                          header_style="bold", expand=True)
            table.add_column("#", width=3, justify="right")
            table.add_column("", width=2)
            table.add_column("ID", width=40, no_wrap=True)
            table.add_column("Domain", width=18)
            table.add_column("Objects", width=8, justify="right")
            table.add_column("Collected", width=20)
            for i, c in enumerate(cols, 1):
                cid = str(getattr(c, "collection_id", "") or "")
                loaded = self._collection_id and cid.startswith(self._collection_id)
                table.add_row(
                    str(i),
                    "[bold green]*[/bold green]" if loaded else "",
                    cid,
                    str(getattr(c, "domain", "") or ""),
                    str(getattr(c, "object_count", "") or ""),
                    str(getattr(c, "collected_at", "") or "")[:20],
                )
            console.print(table)

        default_label = (self._collection_domain or "current") if self._collection_data else "none"
        if not getattr(self, "_interactive", True):
            choice = ""  # headless: take the Enter-default (loaded collection)
        else:
            try:
                choice = input(f"\n{prompt} [#/id, Enter = {default_label}]: ").strip()
            except (EOFError, KeyboardInterrupt):
                console.print()
                return None

        if not choice:
            if self._collection_data:
                return (self._collection_data, self._collection_domain)
            console.print("[warn]No collection loaded; nothing selected.[/warn]")
            return None

        chosen_cid = None
        if choice.isdigit():
            idx = int(choice) - 1
            if 0 <= idx < len(cols):
                chosen_cid = str(getattr(cols[idx], "collection_id", "") or "")
        else:
            all_ids = [str(getattr(c, "collection_id", "") or "") for c in cols]
            if choice in all_ids:
                chosen_cid = choice                      # exact id wins
            else:
                hits = [i for i in all_ids if i.startswith(choice)]
                if len(hits) == 1:
                    chosen_cid = hits[0]
                elif len(hits) > 1:
                    console.print(f"[warn]Ambiguous collection id '{choice}' — "
                                  f"{len(hits)} matches[/warn]")
                    return None

        if not chosen_cid:
            console.print(f"[warn]No collection matched: {choice}[/warn]")
            return None

        if (self._collection_id and chosen_cid.startswith(self._collection_id)
                and self._collection_data):
            return (self._collection_data, self._collection_domain)

        try:
            data = self._finder_history.get_collection(chosen_cid)
        except Exception as e:
            console.print(f"[bad]Could not load collection {chosen_cid}: {e}[/bad]")
            return None
        if not data:
            console.print(f"[warn]Collection not found: {chosen_cid}[/warn]")
            return None
        domain = data.get("meta", {}).get("domain", "unknown")
        return (data, domain)

    def _collect_export(self, args: list[str]) -> None:
        picked = self._pick_collection()
        if picked is None:
            return
        data, domain = picked

        tokens = list(args)
        output = pop_option(tokens, "o", "")
        fmt = pop_option(tokens, "format", "")

        # If flags passed directly, use them
        if pop_flag(tokens, "--bloodhound") or fmt == "bloodhound":
            fmt = "bloodhound"
        elif pop_flag(tokens, "--azurehound") or fmt == "azurehound":
            fmt = "azurehound"
        elif pop_flag(tokens, "--json") or pop_flag(tokens, "--raw") or fmt in ("json", "raw"):
            fmt = "json"

        # Interactive menu if no format specified
        if not fmt:
            console.print("\n[bold]Export format:[/bold]")
            console.print("  1) JSON (raw collection data)")
            console.print("  2) BloodHound CE (.zip for BloodHound Community Edition)")
            console.print("  3) AzureHound (.json for BloodHound CE / azurehound tools)")
            console.print("  4) Cancel")
            try:
                choice = input("\nChoice [1]: ").strip() or "1"
            except (EOFError, KeyboardInterrupt):
                console.print()
                return
            if choice == "1":
                fmt = "json"
            elif choice == "2":
                fmt = "bloodhound"
            elif choice == "3":
                fmt = "azurehound"
            else:
                return

        domain = domain or "collection"

        if fmt == "azurehound":
            from lazyhound.finder.utils_pkg.azure_export import (
                export_azurehound, build_azurehound_payload)
            payload, _ = build_azurehound_payload(data)
            if not payload["data"]:
                console.print("[warn]Loaded collection has no Azure data — nothing "
                              "to export; use --bloodhound for on-prem.[/warn]")
                return
            if not output:
                output = self._default_output_path("exports", f"azurehound_{domain}.json")
            output = self._prompt_export_path(output)
            if not output:
                return
            result = export_azurehound(data, output)
            note = (f" ({result.degraded} degraded)" if result.degraded else "")
            console.print(f"[ok]AzureHound export: {result.path} "
                          f"({result.entries} entries{note})[/ok]")
            return

        if fmt == "bloodhound":
            try:
                from lazyhound.finder.utils_pkg.bh_converter import export_zip
                if not output:
                    output = self._default_output_path("exports", f"{domain}_bloodhound.zip")
                output = self._prompt_export_path(output)
                if not output:
                    return
                out = export_zip(data, output)
                console.print(f"[ok]BloodHound CE export: {out}[/ok]")
            except ImportError:
                console.print("[bad]BloodHound converter not available. Check dependencies.[/bad]")
            except Exception as e:
                console.print(f"[bad]Export failed: {e}[/bad]")
        else:
            if not output:
                output = self._default_output_path("exports", f"collection_{domain}.json")
            output = self._prompt_export_path(output)
            if not output:
                return
            Path(output).write_text(
                json.dumps(data, indent=2, default=str),
                encoding="utf-8",
            )
            console.print(f"[ok]Exported to: {output}[/ok]")

    def _read_importable_collection(self, path: Path) -> dict:
        """Read an external file into a lazyhound collection dict (auto-detect).

        .zip / zipfile -> BloodHound CE; .json with a top-level ``objects`` list
        -> already a lazyhound collection (used directly); any other JSON
        (BH-shaped) -> routed through the BloodHound converter. Raises on
        unreadable/unconvertible input.
        """
        import tempfile
        import zipfile

        is_zip = path.suffix.lower() == ".zip" or zipfile.is_zipfile(str(path))
        if not is_zip:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("objects"), list):
                return raw  # already a lazyhound collection

            # AzureHound JSON — a bare [{kind,data}] array, a {meta.type=azure}
            # payload, or a {data:[{kind,...}]} wrapper. Stand it up standalone.
            def _ah(entries) -> bool:
                return isinstance(entries, list) and any(
                    isinstance(e, dict) and "kind" in e for e in entries[:20])

            is_azurehound = (
                (isinstance(raw, list) and _ah(raw))
                or (isinstance(raw, dict)
                    and ((raw.get("meta") or {}).get("type") == "azure"
                         or _ah(raw.get("data"))))
            )
            if is_azurehound:
                from lazyhound.finder.utils_pkg.azure_ingestor import (
                    AzureHoundIngestor, load_azurehound_file)
                ing = AzureHoundIngestor()
                ing.load_entries(load_azurehound_file(path))
                return ing.to_standalone()

        from lazyhound.finder.utils_pkg.bh_converter import import_bloodhound
        with tempfile.TemporaryDirectory(
            prefix="lazyhound_import_", dir=self._project_tmp_dir()
        ) as td:
            out = import_bloodhound(path, Path(td) / "collection.json")
            return json.loads(Path(out).read_text(encoding="utf-8"))

    def _collect_import(self, args: list[str]) -> None:
        nodisabled = pop_flag(args, "--nodisabled")
        slim = pop_flag(args, "--slim")
        if not args:
            console.print(
                "[bad]Usage: import <bloodhound.zip | bloodhound.json | "
                "lazyhound_collection.json> [--nodisabled] [--slim][/bad]"
            )
            console.print(
                "[dim]Imports an external collection as a new saved collection "
                "and loads it.[/dim]"
            )
            return

        path = Path(args[0]).expanduser()
        if not path.is_file():
            console.print(f"[bad]File not found: {path}[/bad]")
            return

        try:
            data = self._read_importable_collection(path)
        except Exception as e:
            console.print(f"[bad]Import failed: {e}[/bad]")
            return

        objects = data.get("objects", []) if isinstance(data, dict) else []
        if not objects:
            console.print("[bad]Import produced no objects — not a recognized collection.[/bad]")
            return

        if nodisabled:
            from lazyhound.finder.collect.postprocess import drop_disabled
            n = drop_disabled(data)
            objects = data.get("objects", [])
            console.print(f"[dim]--nodisabled: dropped {n} disabled object(s).[/dim]")
        if slim:
            from lazyhound.finder.collect.postprocess import slim_objects
            n = slim_objects(data)
            console.print(f"[dim]--slim: dropped {n} unused property value(s).[/dim]")

        try:
            cid = self._finder_history.save_collection(data, log_path="")
        except Exception as e:
            console.print(f"[bad]Could not save imported collection: {e}[/bad]")
            return

        # Success — drop the old collection + caches, make the import active.
        self._reset_collection_state()
        self._collection_data = data
        self._collection_id = cid
        self._collection_domain = data.get("meta", {}).get("domain", "unknown")
        console.print(
            f"[ok]Imported {len(objects)} objects as collection {cid} "
            f"({self._collection_domain}) — loaded.[/ok]"
        )

    def _azure_device_code(self, tenant: str, client_id: str, *,
                           return_refresh: bool = False):
        """Device-code sign-in: print the code/URL, then wait for approval.
        With return_refresh, returns (access_token, refresh_token | None)."""
        from lazyhound.finder.collect.azure_auth import (
            acquire_token_device_code, GRAPH_SCOPE)
        return acquire_token_device_code(
            tenant, client_id, scope=GRAPH_SCOPE, return_refresh=return_refresh,
            on_prompt=lambda msg: console.print(f"[bold cyan]{msg}[/bold cyan]"))

    def _acquire_azure_tokens(self, flow: str, tenant: str, client_id: str, *,
                              secret: str = "", username: str = "",
                              password: str = ""):
        """Return (graph_token, arm_token_or_None).

        The Graph token is required — acquisition errors propagate. The ARM token
        is best-effort: on any failure (e.g. no Azure RBAC, or a device-code
        client not consented for ARM) we warn and return None, so AzureRM
        collection is simply skipped (Entra-only), per the warn-and-continue
        contract."""
        from lazyhound.finder.collect.azure_auth import (
            acquire_token_client_credentials, acquire_token_password,
            acquire_token_by_refresh, ARM_SCOPE, GRAPH_SCOPE, AzureAuthError)
        arm = None
        if flow == "device":
            graph, refresh = self._azure_device_code(
                tenant, client_id, return_refresh=True)
            if refresh:
                try:
                    arm = acquire_token_by_refresh(
                        tenant, refresh, client_id, scope=ARM_SCOPE)
                except AzureAuthError as e:
                    console.print(f"[dim]ARM token unavailable ({e}); Entra only.[/dim]")
        elif flow == "password":
            graph = acquire_token_password(
                tenant, username, password, client_id, scope=GRAPH_SCOPE)
            try:
                arm = acquire_token_password(
                    tenant, username, password, client_id, scope=ARM_SCOPE)
            except AzureAuthError as e:
                console.print(f"[dim]ARM token unavailable ({e}); Entra only.[/dim]")
        else:  # client credentials (service principal)
            graph = acquire_token_client_credentials(
                tenant, client_id, secret, scope=GRAPH_SCOPE)
            try:
                arm = acquire_token_client_credentials(
                    tenant, client_id, secret, scope=ARM_SCOPE)
            except AzureAuthError as e:
                console.print(f"[dim]ARM token unavailable ({e}); Entra only.[/dim]")
        return graph, arm

    def _collect_azure_live(self, tokens: list[str]):
        """Authenticate to a tenant and pull an Entra collection via MS Graph.

        Returns the collected AzureHound entries as an in-memory list (the
        caller ingests them directly — no intermediate file). Returns None on
        bad args or collection failure.
        """
        try:
            from lazyhound.finder.collect.azure_auth import (
                PUBLIC_CLIENT_ID, AzureAuthError, AzureMfaRequired)
            from lazyhound.finder.collect.azure_collector import (
                collect_azure, AzureCollectError)
        except ModuleNotFoundError as e:
            console.print(f"[bad]Live Azure collection needs the '{e.name}' "
                          f"package, which isn't installed.[/bad]")
            console.print("[dim]Install it:  pip install requests   "
                          "(or reinstall lazyhound to pull current deps)[/dim]")
            return None

        # Per-run flags first; capture which were explicitly supplied so they
        # win over stored azure_auth. Then fall back to the persisted azure_*
        # options — EXCEPT the ROPC password, which is never stored (it is
        # prompted / read from $LAZYHOUND_PASSWORD).
        f_tenant = pop_option(tokens, "tenant", "")
        f_client = pop_option(tokens, "client-id", "")
        f_secret = pop_option(tokens, "secret", "")
        f_user = pop_option(tokens, "username", "")
        password = pop_option(tokens, "password", "")
        f_device = pop_flag(tokens, "--device-code")

        opts = getattr(self, "_options", None) or {}
        tenant = f_tenant or opts.get("azure_tenant", "")
        client_id = f_client or opts.get("azure_client_id", "")
        secret = f_secret or opts.get("azure_secret", "")
        username = f_user or opts.get("azure_username", "")
        stored_auth = str(opts.get("azure_auth", "") or "").lower()

        # Method precedence: an explicit per-run flag, then stored azure_auth,
        # then legacy inference from whichever credential is present.
        if f_device:
            method = "device"
        elif f_user:
            method = "user"
        elif f_client:
            method = "client"
        elif stored_auth in _AZURE_AUTH_VALUES:
            method = stored_auth
        elif username:
            method = "user"
        elif client_id:
            method = "client"
        else:
            method = ""

        if not tenant:
            console.print("[bad]Usage: azure --run --tenant <id|domain> "
                          "(--username <upn> | --device-code | --client-id <id>)[/bad]")
            console.print("[dim]User auth needs no app registration; service-principal "
                          "needs --client-id (+ secret). Omit secrets to be prompted.[/dim]")
            return None

        try:
            if method == "device":
                graph_token, arm_token = self._acquire_azure_tokens(
                    "device", tenant, client_id or PUBLIC_CLIENT_ID)
            elif method == "user":
                if not password:
                    try:
                        password = self._ask_secret(
                            f"Password for {username}", env="LAZYHOUND_PASSWORD")
                    except (EOFError, KeyboardInterrupt):
                        console.print()
                        return None
                console.print(f"[dim]Authenticating to {tenant} as {username}…[/dim]")
                try:
                    graph_token, arm_token = self._acquire_azure_tokens(
                        "password", tenant, client_id or PUBLIC_CLIENT_ID,
                        username=username, password=password)
                except AzureMfaRequired:
                    console.print("[warn]MFA/interaction required — falling back "
                                  "to device-code sign-in…[/warn]")
                    graph_token, arm_token = self._acquire_azure_tokens(
                        "device", tenant, client_id or PUBLIC_CLIENT_ID)
            elif method == "client":
                if not secret:
                    try:
                        secret = self._ask_secret(
                            "Client secret", env="LAZYHOUND_CLIENT_SECRET")
                    except (EOFError, KeyboardInterrupt):
                        console.print()
                        return None
                if not secret:
                    console.print("[bad]No client secret provided.[/bad]")
                    return None
                console.print(f"[dim]Authenticating to {tenant} (service principal)…[/dim]")
                graph_token, arm_token = self._acquire_azure_tokens(
                    "client", tenant, client_id, secret=secret)
            else:
                console.print("[bad]Choose an auth method: --username <upn> "
                              "(supplied creds), --device-code, or --client-id <id> "
                              "(service principal).[/bad]")
                return None
            if arm_token:
                console.print("[dim]Collecting Entra + AzureRM via Microsoft Graph "
                              "and ARM…[/dim]")
            else:
                console.print("[dim]Collecting Entra objects via Microsoft Graph "
                              "(AzureRM skipped — no ARM token / no Azure RBAC)…[/dim]")
            entries = collect_azure(graph_token, arm_token)
        except (AzureAuthError, AzureCollectError) as e:
            console.print(f"[bad]Azure collection failed: {e}[/bad]")
            return None
        except Exception as e:  # network/unexpected
            console.print(f"[bad]Azure collection error: {e}[/bad]")
            return None

        if not entries:
            console.print("[warn]Collection returned no Entra objects.[/warn]")
            return None

        console.print(f"[dim]Collected {len(entries)} Entra entries.[/dim]")
        return entries

    def _collect_ingest_azure(self, args: list[str]) -> None:
        """Ingest AzureHound data — either collected live (--run) or from a file.

        With --run, lazyhound authenticates to the tenant and pulls the collection
        directly via Microsoft Graph (no external azurehound binary needed). The
        collected data is also written to an azurehound-format .json. Either way
        it is merged into a loaded AD collection (hybrid) or stood up standalone.
        """
        tokens = list(args)
        nodisabled = pop_flag(tokens, "--nodisabled")
        slim = pop_flag(tokens, "--slim")
        combine_anyway = pop_flag(tokens, "--combine-anyway")
        save_json = pop_flag_or_value(tokens, "--save-json")
        if save_json is None:
            save_json = pop_option(tokens, "o", "") or None
        legacy_run = pop_flag(tokens, "--run")
        if legacy_run:
            console.print("[warn]Note: 'collect azure --run' is deprecated — use "
                          "'collect run --azure' / 'collect run hybrid' for a fresh "
                          "collection, or 'collect azure --tenant …' to add Entra to "
                          "the loaded collection. Proceeding…[/warn]")
        # Live when --run (legacy) or a --tenant is given; otherwise a file path.
        live = legacy_run or any(t in ("--tenant", "-tenant") for t in tokens)
        if live:
            entries = self._collect_azure_live(tokens)
            if not entries:
                return
        elif not tokens:
            console.print("[bad]Usage: azure <azurehound.json>   |   "
                          "azure --tenant <id|domain> (--device-code | "
                          "--username <upn> | --client-id <id>)[/bad]")
            console.print("[dim]With --tenant, adds a live Entra collection to the "
                          "loaded collection (hybrid) or stands one up standalone. "
                          "With a file path, imports an azurehound JSON. For a fresh "
                          "hybrid collection in one step, use 'collect run hybrid'.[/dim]")
            return
        else:
            path = Path(tokens[0]).expanduser()
            if not path.is_file():
                console.print(f"[bad]File not found: {path}[/bad]")
                return
            from lazyhound.finder.utils_pkg.azure_ingestor import load_azurehound_file
            try:
                entries = load_azurehound_file(path)
            except Exception as e:
                console.print(f"[bad]AzureHound ingest failed: {e}[/bad]")
                return

        self._ingest_azure_entries(entries, save_json=(save_json or None),
                                   combine_anyway=combine_anyway,
                                   nodisabled=nodisabled, slim=slim)

    def _ingest_azure_entries(self, entries, *, save_json=None,
                              combine_anyway=False, merge_into_loaded=True,
                              nodisabled=False, slim=False):
        """Ingest in-memory AzureHound entries.

        Optionally writes the raw AzureHound capture (``save_json``), then
        merges into a loaded AD collection (hybrid, gated by the match
        guardrail) or stands up a standalone Azure collection, saves it, and
        loads it. Returns the collection dict, or None on cancel/failure.
        """
        from lazyhound.finder.utils_pkg.azure_ingestor import (
            AzureHoundIngestor, classify_hybrid_match)

        ing = AzureHoundIngestor()
        try:
            ing.load_entries(entries)
        except Exception as e:
            console.print(f"[bad]AzureHound ingest failed: {e}[/bad]")
            return None

        # Optional raw AzureHound capture. save_json is a path, or True (bare
        # --save-json) meaning auto-derive a default under exports/.
        if save_json:
            if save_json is True:
                safe = (ing._tenant_domain or ing._tenant_name
                        or ing._tenant_id or "azure").replace("/", "_").replace(" ", "_")
                name = f"azurehound_{safe}.json"
                save_json = (self._default_output_path("exports", name)
                             if hasattr(self, "_default_output_path") else name)
            payload = {"meta": {"type": "azure", "count": len(entries)}, "data": entries}
            try:
                Path(save_json).expanduser().write_text(
                    json.dumps(payload, indent=2), encoding="utf-8")
                console.print(f"[dim]Raw AzureHound capture written → {save_json}[/dim]")
            except Exception as e:
                console.print(f"[warn]Could not write --save-json capture: {e}[/warn]")

        loaded = merge_into_loaded and bool(
            self._collection_data and self._collection_data.get("objects"))
        combine = True
        if loaded:
            verdict, s_count, m_count = classify_hybrid_match(ing, self._collection_data)
            if verdict == "match":
                console.print(f"[ok]Azure matches AD ({m_count} "
                              f"identit{'y' if m_count == 1 else 'ies'} bridged), "
                              f"continuing.[/ok]")
            elif verdict == "cloud_only":
                console.print("[dim]Cloud-only tenant (no synced identities) — "
                              "combining; no cross-realm links.[/dim]")
            else:  # mismatch
                combine = self._resolve_hybrid_mismatch(s_count, combine_anyway)
                if combine is None:
                    console.print("[warn]Cancelled.[/warn]")
                    return None

        if loaded and combine:
            import copy
            data = ing.merge(copy.deepcopy(self._collection_data))
            mode = "hybrid (merged into loaded collection)"
        else:
            data = ing.to_standalone()
            mode = "standalone Azure (kept separate)" if loaded else "standalone Azure"

        if nodisabled:
            from lazyhound.finder.collect.postprocess import drop_disabled
            n = drop_disabled(data)
            console.print(f"[dim]--nodisabled: dropped {n} disabled object(s).[/dim]")
        if slim:
            from lazyhound.finder.collect.postprocess import slim_objects
            n = slim_objects(data)
            console.print(f"[dim]--slim: dropped {n} unused property value(s).[/dim]")

        try:
            cid = self._finder_history.save_collection(data, log_path="")
        except Exception as e:
            console.print(f"[bad]Could not save Azure collection: {e}[/bad]")
            return None

        self._reset_collection_state()
        self._collection_data = data
        self._collection_id = cid
        self._collection_domain = data.get("meta", {}).get("domain", "azure")
        stats = data.get("meta", {}).get("azure_stats", {})
        az_obj = stats.get("azure_objects", sum(
            1 for o in data.get("objects", []) if str(o.get("object_class", "")).startswith(("aad_", "azure_"))))
        console.print(
            f"[ok]AzureHound ingested ({mode}) as collection {cid} "
            f"({self._collection_domain}) — {az_obj} Azure objects, loaded.[/ok]")
        return data

    def _resolve_hybrid_mismatch(self, s_count: int, combine_anyway: bool):
        """Decide how to handle an Entra tenant that does not match the loaded
        AD environment. Returns True (combine), False (keep separate), or None
        (cancel). Headless defaults to keep-separate unless --combine-anyway."""
        if combine_anyway:
            return True
        msg = (f"Warning: the Entra tenant does not appear to belong to this AD "
               f"environment ({s_count} synced "
               f"identit{'y' if s_count == 1 else 'ies'} resolve to a different "
               f"on-prem).")
        headless = (not getattr(self, "_interactive", True)) or \
            not getattr(self, "_stdin_is_tty", True)
        if headless:
            console.print(f"[warn]{msg} Keeping them separate — use "
                          f"--combine-anyway to override.[/warn]")
            return False
        console.print(f"[warn]{msg}[/warn]")
        try:
            choice = input("  [1] Keep separate  ·  [2] Combine anyway  ·  "
                           "[c] Cancel  [1]: ").strip() or "1"
        except (EOFError, KeyboardInterrupt):
            console.print()
            return None
        if choice == "2":
            return True
        if choice.lower() == "c":
            return None
        return False

    def _collect_delete(self, args: list[str]) -> None:
        if not args:
            console.print("[bad]Usage: delete <collection_id> | --all[/bad]")
            self._collect_list()
            return
        if args[0] == "--all":
            try:
                cols = self._finder_history.list_collections()
                if not cols:
                    console.print("[dim]No collections to delete.[/dim]")
                    return
                answer = _timed_prompt(f"Delete all {len(cols)} collections? [y]es / [n]o", default="n").lower()
                if answer not in ("y", "yes"):
                    console.print("[warn]Cancelled.[/warn]")
                    return
                count = 0
                for c in cols:
                    cid = c.collection_id if hasattr(c, 'collection_id') else c.get('collection_id', '')
                    if self._finder_history.delete_collection(cid):
                        count += 1
                console.print(f"[ok]Deleted {count} collections.[/ok]")
            except Exception as e:
                console.print(f"[bad]Delete failed: {e}[/bad]")
            return
        cid = args[0]
        try:
            deleted = self._finder_history.delete_collection(cid)
            if deleted:
                console.print(f"[ok]Collection {cid} deleted.[/ok]")
            else:
                console.print(f"[warn]Collection not found: {cid}[/warn]")
        except Exception as e:
            console.print(f"[bad]Delete failed: {e}[/bad]")

    # ------------------------------------------------------------------
    # Scan submenu (live security assessment)
    # ------------------------------------------------------------------

    def _scan_dispatch(self, cmd: str, args: list[str]) -> None:
        if cmd == "run":
            self._scan_run(args)
        elif cmd == "checks":
            self._scan_checks(args)
        elif cmd == "list":
            self._scan_list()
        elif cmd == "show":
            self._scan_show(args)
        elif cmd == "delete":
            self._scan_delete(args)
        elif cmd == "diff":
            self._scan_diff(args)
        elif cmd == "export":
            self._scan_export(args)
        elif cmd == "scoring":
            self._scan_scoring(args)
        elif cmd == "options":
            self._handle_options(args)
        elif cmd == "help":
            if args:
                show_detailed_help(args[0], _SCAN_COMMANDS, "scan")
            else:
                self._show_menu_help(_SCAN_COMMANDS, "Scan")
        else:
            console.print(f"[bad]Unknown command: {cmd}[/bad]")

    def _build_scoring_profile(self, override_name: str = ""):
        """Build the active ScoringProfile from the project's scoring config.

        A preset (strict/balanced/lenient) is the baseline; any override fields
        in the ``scoring:`` config replace the preset's values. ``override_name``
        (from ``scan run --profile``) wins over the configured profile. Invalid
        input warns and falls back — a scan is never blocked by bad config.
        """
        import copy
        from lazyhound.finder.finder_models import ScoringProfile, SCORING_PROFILES

        cfg = {}
        try:
            cfg = dict(self.config.scoring or {})
        except Exception:
            cfg = {}
        opts = getattr(self, "_options", None) or {}
        # Precedence: --profile one-off > persisted `scoring_profile` option >
        # lazyhound.yml `scoring.profile` > balanced. An invalid value at any
        # level is warned and skipped (a stale option/config never wins), so a
        # scan is never blocked by bad input.
        profile = None
        for cand in (override_name, opts.get("scoring_profile"), cfg.get("profile")):
            if not (cand and str(cand).strip()):
                continue
            name = str(cand).strip().lower()
            if name in SCORING_PROFILES:
                profile = copy.copy(SCORING_PROFILES[name])
                break
            console.print(f"[warn]Unknown scoring profile '{name}'; ignoring. "
                          f"(Available: {', '.join(SCORING_PROFILES)})[/warn]")
        if profile is None:
            profile = copy.copy(SCORING_PROFILES["balanced"])

        # Apply optional overrides on top of the preset. Each is validated so a
        # malformed field is skipped (with a warning) rather than crashing.
        def _num(v):
            return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None

        if cfg.get("curve") in ("linear", "sqrt", "log"):
            profile.curve = cfg["curve"]
        elif cfg.get("curve") is not None:
            console.print(f"[warn]scoring.curve '{cfg['curve']}' invalid; "
                          "using profile default.[/warn]")
        if _num(cfg.get("coefficient")) is not None:
            profile.coefficient = float(cfg["coefficient"])
        if _num(cfg.get("health_weight")) is not None:
            profile.health_weight = max(0.0, min(1.0, float(cfg["health_weight"])))
        if isinstance(cfg.get("grade_thresholds"), dict):
            try:
                profile.grade_thresholds = {str(k).upper(): int(v)
                                            for k, v in cfg["grade_thresholds"].items()}
            except (TypeError, ValueError):
                console.print("[warn]scoring.grade_thresholds invalid; "
                              "using profile default.[/warn]")
        if isinstance(cfg.get("severity_points"), dict):
            profile.severity_points = {str(k).lower(): v
                                       for k, v in cfg["severity_points"].items()}
        if isinstance(cfg.get("category_weights"), dict):
            profile.category_weights = {str(k).lower(): v
                                        for k, v in cfg["category_weights"].items()}
        return profile

    def _scan_scoring(self, args: list[str]) -> None:
        """Show the scoring/grading model that scans will use."""
        override = pop_option(args, "profile")
        p = self._build_scoring_profile(override)
        table = clean_table(title="Scan Scoring Profile", show_header=True, header_style="bold")
        table.add_column("Setting", width=18)
        table.add_column("Value")
        table.add_row("profile", str(p.name))
        table.add_row("curve", str(p.curve))
        table.add_row("coefficient", str(p.coefficient))
        table.add_row("health_weight", str(p.health_weight))
        gt = p.grade_thresholds or {}
        table.add_row("grade A/B/C/D",
                      "  ".join(f"{k}≥{gt.get(k, '?')}" for k in ("A", "B", "C", "D"))
                      + "   (below D = F)")
        if p.severity_points:
            table.add_row("severity_points", ", ".join(f"{k}={v}" for k, v in p.severity_points.items()))
        if p.category_weights:
            table.add_row("category_weights", ", ".join(f"{k}={v}" for k, v in p.category_weights.items()))
        console.print(table)
        console.print("[dim]  Edit the 'scoring:' section of lazyhound.yml, or use "
                      "'scan run --profile strict|balanced|lenient' for a one-off.[/dim]")

    def _collection_has_entra(self) -> bool:
        """True when the loaded collection carries Entra (aad_*/azure_*) objects."""
        data = self._collection_data
        if not data:
            return False
        return any(str(o.get("object_class", "")).startswith(("aad_", "azure_"))
                   for o in data.get("objects", []))

    def _scan_run(self, args: list[str]) -> None:
        """Run live security scan."""
        conn = self._connection_dict()
        # Entra-only: no DC configured but an Entra collection is loaded -> scan
        # cloud posture from the collection, no LDAP connection or cred prompt.
        entra_only = (not conn.get("dc")) and self._collection_has_entra()
        if not entra_only:
            if not self._ensure_credentials(operation="scan"):
                return
            conn = self._connection_dict()

        category = pop_option(args, "category")
        check_id = pop_option(args, "check")
        exclude = pop_option(args, "exclude")
        profile_override = pop_option(args, "profile")
        no_collection = pop_flag(args, "--no-collection")

        # Apply the operator's scoring/grading config (project lazyhound.yml,
        # optionally overridden by --profile) before the scan computes scores.
        from lazyhound.finder.finder_models import set_scoring_profile
        set_scoring_profile(self._build_scoring_profile(profile_override))

        # LDAP connection and auth prompts (skipped entirely in Entra-only mode)
        if entra_only:
            port = 389
            use_ssl = use_start_tls = auto_negotiate = False
            auth_method = ""
            ldap_opts = {"port": port, "use_ssl": False, "use_start_tls": False,
                         "auth_method": "", "auto_negotiate": False}
            console.print("\n[bold cyan]Starting Entra-only posture scan "
                          "(no DC configured)...[/bold cyan]")
        else:
            ldap_opts = self._prompt_ldap_connection()
            if ldap_opts is None:
                return
            port = ldap_opts["port"]
            use_ssl = ldap_opts["use_ssl"]
            use_start_tls = ldap_opts["use_start_tls"]
            auth_method = ldap_opts["auth_method"]

            auto_negotiate = ldap_opts.get("auto_negotiate", False)
            if auto_negotiate:
                mode_label = "auto-detect"
            elif use_ssl:
                mode_label = "SSL"
            elif use_start_tls:
                mode_label = "StartTLS"
            else:
                mode_label = "plaintext"
            console.print(
                f"\n[bold cyan]Starting security scan against {conn.get('dc')}:{port} "
                f"({mode_label}) auth={self._effective_auth_label(auth_method)}...[/bold cyan]"
            )

        try:
            from lazyhound.finder.scan.scanner import Scanner
            from lazyhound.finder.finder_config import AppConfig, ConnectionConfig

            # Build AppConfig from options
            conn_cfg = ConnectionConfig(
                dc=conn.get("dc", ""),
                domain=conn.get("domain", ""),
                username=conn.get("username", ""),
                password=conn.get("password", ""),
                port=port,
                use_ssl=use_ssl,
                auth_method=auth_method,
                nthash=conn.get("nthash", ""),
                ccache=conn.get("ccache", ""),
                validate_cert=self._option_bool("validate_cert", True),
                use_start_tls=use_start_tls,
                auto_negotiate=ldap_opts.get("auto_negotiate", False),
            )
            app_cfg = AppConfig(connection=conn_cfg)
            # Anchor scan logs / collection exports to the project folder so
            # the finder subsystem never writes to a stray CWD.
            app_cfg.paths.base_dir = str(self._project_base())
            app_cfg.paths.history_db = "lazyhound_finder_history.db"
            app_cfg.apply_paths()
            # Disable scanner's built-in history save — the shell saves
            # via self._finder_history to avoid "database is locked" from
            # two connections writing to the same SQLite DB.
            app_cfg.history.enabled = False

            if check_id:
                app_cfg.scan.include_checks = [c.strip() for c in check_id.split(",")]
            if exclude:
                app_cfg.scan.exclude_checks = [c.strip() for c in exclude.split(",")]
            if category:
                app_cfg.scan.categories = [c.strip() for c in category.split(",")]

            # Entra-only always uses the collection (it is the data source);
            # otherwise --no-collection disables collection-aware enrichment.
            use_collection = (self._collection_data if entra_only
                              else (None if no_collection else self._collection_data))
            scanner = Scanner(app_cfg, collection=use_collection)
            result = scanner.run()
            if use_collection:
                console.print("[dim]  (collection-aware: findings touching "
                              "Tier-Zero-reachable principals were prioritised)[/dim]")

            self._scan_results = result

            # Save to finder history DB (matching lazyhound finder format)
            try:
                scan_dict = result.to_dict() if hasattr(result, "to_dict") else {}
                self._finder_history.save(scan_dict)
                console.print("[dim]Scan saved to history DB.[/dim]")
            except Exception as e:
                # Fallback to our own DB
                try:
                    scan_id = getattr(result, "scan_id", "") or datetime.utcnow().strftime("%Y%m%d%H%M%S")
                    score = getattr(result, "risk_score", 0) or 0
                    grade = getattr(result, "grade", "") or ""
                    total_findings = sum(len(cr.findings) for cr in getattr(result, "check_results", []))
                    checks_run = len(getattr(result, "check_results", []))
                    self.history.save_scan(
                        scan_id=scan_id, domain=conn.get("domain", ""),
                        score=score, grade=grade, findings=total_findings,
                        checks_run=checks_run,
                        started_at=getattr(result, "started_at", datetime.utcnow().isoformat()),
                    )
                except Exception:
                    pass

            # The scanner already renders the full console report via
            # ConsoleReport in Scanner._emit_reports — no second summary here.

        except ImportError as e:
            console.print(f"[bad]Missing dependency: {e}[/bad]")
        except Exception as e:
            console.print(f"[bad]Scan failed: {e}[/bad]")

    def _scan_checks(self, args: list[str] | None = None) -> None:
        """List available scan checks, optionally filtered by category."""
        try:
            from lazyhound.finder.scan.checks.registry import CheckRegistry
            registry = CheckRegistry.get_instance()
            registry.discover_checks()
            checks = registry.all_checks()

            category_filter = args[0].lower() if args else None
            if category_filter:
                checks = [c for c in checks if c.category.value.lower() == category_filter]

            table = clean_table(title=f"Scan Checks ({len(checks)})", show_header=True, header_style="bold", expand=True)
            table.add_column("Check ID", width=18)
            table.add_column("Name", min_width=30)
            table.add_column("Category", width=18)

            for check in sorted(checks, key=lambda c: c.check_id):
                table.add_row(check.check_id, check.name, check.category.value)

            console.print(table)
        except Exception as e:
            console.print(f"[bad]Error loading checks: {e}[/bad]")

    def _scan_list(self) -> None:
        # Use finder history DB (matching lazyhound finder format)
        try:
            scans = self._finder_history.list_scans()
        except Exception:
            scans = []

        if not scans:
            # Fallback to our own DB
            rows = self.history.list_scans()
            if not rows:
                console.print("[dim]No past scans. Run a scan first.[/dim]")
                return
            table = clean_table(title="Past Scans", show_header=True, header_style="bold")
            table.add_column("Scan ID", width=14)
            table.add_column("Domain", width=18)
            table.add_column("Score", width=8, justify="right")
            table.add_column("Grade", width=6)
            table.add_column("Findings", width=10, justify="right")
            table.add_column("Date", width=20)
            for r in rows:
                table.add_row(
                    r["scan_id"][:14], r.get("domain", ""),
                    f"{r.get('score', 0):.0f}", r.get("grade", ""),
                    str(r.get("findings", 0)), (r.get("started_at") or "")[:19],
                )
            console.print(table)
            return

        table = clean_table(title="Past Scans", show_header=True, header_style="bold", expand=True)
        table.add_column("Scan ID", width=14)
        table.add_column("Domain", width=18)
        table.add_column("User", width=15)
        table.add_column("Score", width=8, justify="right")
        table.add_column("Grade", width=6)
        table.add_column("Findings", width=10, justify="right")
        table.add_column("Date", width=20)

        for s in scans:
            table.add_row(
                str(s.scan_id)[:14],
                s.domain,
                s.run_as_user,
                str(s.risk_score),
                s.grade,
                str(s.total_findings),
                (s.started_at or "")[:19],
            )
        console.print(table)
        console.print(f"[dim]{len(scans)} scan(s). View with: show <scan_id>[/dim]")

    def _scan_show(self, args: list[str]) -> None:
        scan_data = None

        if args:
            # Load from DB by scan_id
            scan_id = args[0]
            try:
                scan_data = self._finder_history.get_scan(scan_id)
            except Exception:
                pass
            if not scan_data:
                console.print(f"[bad]Scan not found: {scan_id}[/bad]")
                return
        elif self._scan_results:
            # Use in-memory results from last run
            scan_data = self._scan_results.to_dict() if hasattr(self._scan_results, "to_dict") else self._scan_results
        else:
            console.print("[dim]Usage: show <scan_id>[/dim]")
            return

        # Render scan summary
        domain = scan_data.get("target_domain", scan_data.get("domain", "?"))
        score = scan_data.get("risk_score", 0)
        grade = scan_data.get("grade", "?")
        total = scan_data.get("total_findings", 0)
        started = (scan_data.get("started_at") or "")[:19]

        console.print(f"\n[bold]Scan: {scan_data.get('scan_id', '?')}[/bold]")
        console.print(f"  Domain:   {domain}")
        console.print(f"  Score:    {score}  Grade: [bold]{grade}[/bold]")
        console.print(f"  Findings: {total}")
        console.print(f"  Date:     {started}\n")

        # Show findings by check
        check_results = scan_data.get("check_results", [])
        if not check_results:
            console.print("[dim]No check results in this scan.[/dim]")
            return

        table = clean_table(title="Findings", show_header=True, header_style="bold", expand=True)
        table.add_column("Check ID", width=16)
        table.add_column("Category", width=18)
        table.add_column("Severity", width=10)
        table.add_column("Finding", min_width=30)
        table.add_column("Affected", width=10, justify="right")

        for cr in check_results:
            for f in cr.get("findings", []):
                sev = f.get("severity", "?").upper()
                sev_style = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "green", "INFO": "dim"}.get(sev, "")
                table.add_row(
                    cr.get("check_id", "?"),
                    cr.get("category", "?"),
                    f"[{sev_style}]{sev}[/{sev_style}]" if sev_style else sev,
                    f.get("title", "?")[:60],
                    str(len(f.get("affected_objects", []))),
                )

        console.print(table)
        sid = scan_data.get("scan_id", "?")

    def _scan_delete(self, args: list[str]) -> None:
        if not args:
            console.print("[bad]Usage: delete <scan_id> | --all[/bad]")
            return
        if args[0] == "--all":
            try:
                scans = self._finder_history.list_scans()
                if not scans:
                    console.print("[dim]No scans to delete.[/dim]")
                    return
                answer = _timed_prompt(f"Delete all {len(scans)} scans? [y]es / [n]o", default="n").lower()
                if answer not in ("y", "yes"):
                    console.print("[warn]Cancelled.[/warn]")
                    return
                count = 0
                for s in scans:
                    sid = s.scan_id if hasattr(s, 'scan_id') else s.get('scan_id', '')
                    try:
                        if self._finder_history.delete_scan(sid):
                            count += 1
                    except Exception:
                        pass
                console.print(f"[ok]Deleted {count} scans.[/ok]")
            except Exception as e:
                console.print(f"[bad]Delete failed: {e}[/bad]")
            return
        scan_id = args[0]
        deleted = False
        try:
            deleted = self._finder_history.delete_scan(scan_id)
        except Exception:
            pass
        if not deleted:
            try:
                deleted = self.history.delete_scan(scan_id)
            except Exception:
                pass
        if deleted:
            console.print(f"[ok]Scan {scan_id} deleted.[/ok]")
        else:
            console.print(f"[warn]Scan not found: {scan_id}[/warn]")

    def _scan_diff(self, args: list[str]) -> None:
        if len(args) < 2:
            console.print("[bad]Usage: diff <old_scan_id> <new_scan_id>[/bad]")
            return
        old_id, new_id = args[0], args[1]
        try:
            result = self._finder_history.diff(old_id, new_id)
        except Exception as e:
            console.print(f"[bad]Diff failed: {e}[/bad]")
            return
        if not result:
            console.print("[bad]One or both scans not found.[/bad]")
            return

        # Score delta
        delta = result.score_delta
        delta_str = f"+{delta}" if delta > 0 else str(delta)
        delta_style = "red" if delta > 0 else "green" if delta < 0 else "dim"
        console.print(f"\n[bold]Scan Diff: {old_id} → {new_id}[/bold]")
        console.print(f"  Score delta: [{delta_style}]{delta_str}[/{delta_style}]")
        console.print(f"  Unchanged:   {result.unchanged_count}")

        # New findings
        if result.new_findings:
            console.print(f"\n[bold red]New findings ({len(result.new_findings)}):[/bold red]")
            for f in result.new_findings:
                console.print(f"  [bad]+[/bad] [{f.get('severity', '?')}] {f.get('check_id', '?')}: {f.get('title', '?')}")

        # Resolved findings
        if result.resolved_findings:
            console.print(f"\n[bold green]Resolved findings ({len(result.resolved_findings)}):[/bold green]")
            for f in result.resolved_findings:
                console.print(f"  [ok]-[/ok] [{f.get('severity', '?')}] {f.get('check_id', '?')}: {f.get('title', '?')}")

        if not result.new_findings and not result.resolved_findings:
            console.print("\n[dim]No changes between the two scans.[/dim]")

    def _pick_scan(self):
        """Pick a stored scan to export. Returns (scan_data, scan_id) or None.

        Default is the most recent scan (Enter keeps it).
        """
        try:
            scans = self._finder_history.list_scans()
        except Exception:
            scans = []

        if not scans:
            if self._scan_results:
                data = (self._scan_results.to_dict()
                        if hasattr(self._scan_results, "to_dict") else self._scan_results)
                sid = "current"
                if isinstance(data, dict):
                    sid = data.get("scan_id") or data.get("meta", {}).get("scan_id") or "current"
                return (data, sid)
            console.print("[dim]No scans available to export.[/dim]")
            return None

        table = clean_table(title="Select scan to export", show_header=True,
                      header_style="bold", expand=True)
        table.add_column("#", width=3, justify="right")
        table.add_column("Scan ID", width=16)
        table.add_column("Domain", width=18)
        table.add_column("Grade", width=6)
        table.add_column("Findings", width=10, justify="right")
        table.add_column("Date", width=20)
        for i, s in enumerate(scans, 1):
            marker = " (latest)" if i == 1 else ""
            table.add_row(
                str(i), str(s.scan_id)[:14] + marker, str(getattr(s, "domain", "")),
                str(getattr(s, "grade", "")), str(getattr(s, "total_findings", "")),
                str(getattr(s, "started_at", ""))[:19],
            )
        console.print(table)

        default = scans[0]
        if not getattr(self, "_interactive", True):
            choice = ""  # headless: take the Enter-default (latest scan)
        else:
            try:
                choice = input(
                    f"\nSelect scan to export [#/id, Enter = {str(default.scan_id)[:14]} (latest)]: "
                ).strip()
            except (EOFError, KeyboardInterrupt):
                console.print()
                return None

        chosen = default
        if choice:
            if choice.isdigit():
                idx = int(choice) - 1
                if 0 <= idx < len(scans):
                    chosen = scans[idx]
                else:
                    console.print(f"[warn]Invalid selection: {choice}[/warn]")
                    return None
            else:
                match = next((s for s in scans if str(s.scan_id).startswith(choice)), None)
                if match is None:
                    console.print(f"[warn]No scan matched: {choice}[/warn]")
                    return None
                chosen = match

        try:
            data = self._finder_history.get_scan(chosen.scan_id)
        except Exception as e:
            console.print(f"[bad]Could not load scan {chosen.scan_id}: {e}[/bad]")
            return None
        if not data:
            console.print(f"[warn]Scan not found: {chosen.scan_id}[/warn]")
            return None
        return (data, chosen.scan_id)

    def _scan_export(self, args: list[str]) -> None:
        from datetime import datetime

        tokens = list(args)
        fmt = pop_option(tokens, "format", "json")
        output = pop_option(tokens, "o", "")

        # Choose the scan: explicit id arg, else picker (default most recent).
        if tokens:
            scan_id = tokens[0]
            try:
                scan_data = self._finder_history.get_scan(scan_id)
            except Exception:
                scan_data = None
            if not scan_data:
                console.print(f"[bad]Scan not found: {scan_id}[/bad]")
                return
        else:
            picked = self._pick_scan()
            if picked is None:
                return
            scan_data, scan_id = picked

        # Default path: <base_dir>/exports/scan_results_<id>_<timestamp>.<fmt>
        if not output:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            sid = (str(scan_id) or "scan")[:14]
            output = self._default_output_path("exports", f"scan_results_{sid}_{ts}.{fmt}")

        output = self._prompt_export_path(output)
        if not output:
            return

        try:
            Path(output).write_text(
                json.dumps(scan_data, indent=2, default=str),
                encoding="utf-8",
            )
            console.print(f"[ok]Exported to: {output}[/ok]")
        except Exception as e:
            console.print(f"[bad]Export failed: {e}[/bad]")

    # ------------------------------------------------------------------
    # Query submenu (explore collected AD data)
    # ------------------------------------------------------------------

    def _query_dispatch(self, cmd: str, args: list[str]) -> None:
        if not self._collection_data and cmd not in ("back", "..", "help"):
            console.print("[bad]No collection loaded. Run 'collect run' or 'collect load <id>' first.[/bad]")
            return
        if cmd == "info":
            self._query_run("info", args)
        elif cmd == "members":
            self._query_run("members", args)
        elif cmd == "memberof":
            self._query_run("memberof", args)
        elif cmd == "acl":
            self._query_run("acl", args)
        elif cmd == "who-can":
            self._query_run("who-can", args)
        elif cmd == "custom":
            self._query_run("search", args)
        elif cmd == "graph":
            self._query_run("graph", args)
        elif cmd == "kerberoastable":
            self._query_run("kerberoastable", args)
        elif cmd == "delegation-map":
            self._query_run("delegation-map", args)
        elif cmd == "computers":
            self._query_run("computers", args)
        elif cmd == "trusts":
            self._query_run("trusts", args)
        elif cmd == "templates":
            self._query_run("templates", args)
        elif cmd == "spns":
            self._query_run("spns", args)
        elif cmd == "stats":
            # Detailed per-class breakdown (enabled/disabled, realms, OS); the
            # quick summary lives on 'collect > stats'. Bypasses _query_run, so
            # name the subcommand here for a truthful headless --json envelope.
            self._last_query_cmd = "stats"
            self._print_detailed_stats()
        elif cmd == "help":
            if args:
                show_detailed_help(args[0], _SEARCH_COMMANDS, "search")
            else:
                self._show_menu_help(_SEARCH_COMMANDS, "Search")
        else:
            console.print(f"[bad]Unknown command: {cmd}[/bad]")

    def _ensure_query_index(self):
        """Build (and cache) the CollectionIndex for the loaded collection."""
        from lazyhound.finder.collect.query import CollectionIndex
        if not getattr(self, "_query_index", None):
            self._query_index = CollectionIndex(self._collection_data)
        return self._query_index

    def _set_default_domain(self) -> None:
        """Pick the active domain: meta.domain if present, else the most-users
        domain. No-op for single/zero-domain collections (leaves it '')."""
        self._active_domain_sid = ""
        if not self._collection_data:
            return
        idx = self._ensure_query_index()
        doms = idx.domains()
        if not doms:
            return
        meta_dom = (self._collection_data.get("meta", {}).get("domain", "") or "").lower()
        chosen = next((d for d in doms if d.fqdn == meta_dom), None)
        if chosen is None:
            chosen = max(doms, key=lambda d: d.user_count)
        self._active_domain_sid = chosen.domain_sid

    def _active_domain_fqdn(self) -> str:
        """FQDN label of the active domain (for the prompt). Lazily defaults."""
        self._active_domain_sid = getattr(self, "_active_domain_sid", "")
        if not self._collection_data:
            return self._collection_domain
        idx = self._ensure_query_index()
        if not self._active_domain_sid and idx.domains():
            self._set_default_domain()
        for d in idx.domains():
            if d.domain_sid == self._active_domain_sid:
                return d.fqdn
        return self._collection_domain

    def _cmd_domain(self, args: list[str]) -> None:
        """Global 'domain' command: list domains or switch the active one."""
        self._active_domain_sid = getattr(self, "_active_domain_sid", "")
        if not self._collection_data:
            console.print("[bad]No collection loaded.[/bad]")
            return
        idx = self._ensure_query_index()
        if not self._active_domain_sid and idx.domains():
            self._set_default_domain()
        doms = idx.domains()
        if not doms:
            console.print("[dim]Collection has no AD domains.[/dim]")
            return
        if not args:
            for d in doms:
                mark = "[ok]*[/ok]" if d.domain_sid == self._active_domain_sid else " "
                console.print(f"  {mark} {d.label}  ({d.netbios or '-'})  {d.domain_sid}  "
                              f"[dim]{d.object_count} objs[/dim]")
            return
        d = idx.resolve_domain(args[0])
        if d is None:
            console.print(f"[bad]Unknown domain: {args[0]}[/bad]  "
                          f"[dim]known: {', '.join(x.label for x in doms)}[/dim]")
            return
        self._active_domain_sid = d.domain_sid
        self._collection_domain = d.fqdn
        console.print(f"[ok]Active domain: {d.fqdn}[/ok]")

    def _resolve_domain_scope(self, args: list[str]):
        """Consume --domain from args; return (domain_sid, is_all) or None on a
        bad value. 'all' is the all-domains keyword; otherwise resolve a domain,
        falling back to the active domain when omitted."""
        self._active_domain_sid = getattr(self, "_active_domain_sid", "")
        token = pop_option(args, "domain", "")
        if not getattr(self, "_collection_data", None):
            return ("", False)          # no collection -> nothing to scope
        if not self._active_domain_sid:
            self._set_default_domain()
        idx = self._ensure_query_index()
        if token.lower() == "all":
            return ("", True)
        if token:
            d = idx.resolve_domain(token)
            if d is None:
                console.print(f"[bad]Unknown domain: {token}[/bad]  "
                              f"[dim]known: {', '.join(x.label for x in idx.domains())}[/dim]")
                return None
            return (d.domain_sid, False)
        return (self._active_domain_sid, False)

    def _pathfind_scope(self, args: list[str], tokens: list[str]):
        """Realm filter for the --from/--to pathfinding commands: '' (all
        realms) unless the user passed an explicit --domain. `args` is the
        original arg list (to detect --domain); `tokens` is the working list
        `_resolve_domain_scope` consumes. Returns None only on a bad --domain."""
        had_domain = any(a in ("--domain", "-domain") for a in args)
        scope = self._resolve_domain_scope(tokens)
        if scope is None:
            return None
        if not had_domain or scope[1]:        # no --domain, or --domain all
            return ""
        return scope[0]

    def _name_in_domain(self, name: str, domain_sid: str) -> str:
        """Resolve a pathfinding NAME to a domain-scoped object SID, so a
        forest-ambiguous --from/--to picks the right domain's object. Returns the
        name unchanged when not scoping (empty domain_sid), no collection, or no
        match in that domain — callers keep `name` for display either way."""
        if not name or not domain_sid or not getattr(self, "_collection_data", None):
            return name
        obj = self._ensure_query_index().get_in_domain(name, domain_sid)
        return obj.get("object_sid") if obj else name

    def _print_forest_banner(self, findings: list) -> None:
        """For --domain all on a multi-domain collection: a one-line per-domain
        finding breakdown (by source principal) so the forest breadth is visible.
        Silent for single-domain collections."""
        idx = self._ensure_query_index()
        if len(idx.domains()) <= 1:
            return
        from lazyhound.finder.collect.query import _domain_sid_of
        counts: dict[str, int] = {}
        for f in findings:
            dsid = _domain_sid_of(getattr(f, "principal_sid", "") or "")
            counts[dsid] = counts.get(dsid, 0) + 1
        parts = []
        for dsid, n in sorted(counts.items(), key=lambda kv: -kv[1]):
            if not dsid:
                parts.append(f"cross-domain/well-known ({n})")
            else:
                d = idx.resolve_domain(dsid)
                parts.append(f"{(d.label if d else dsid).upper()} ({n})")
        ndoms = sum(1 for k in counts if k)
        total = sum(counts.values())
        console.print(f"[dim]Forest-wide: {total} findings across {ndoms} domain(s) — "
                      f"{', '.join(parts)}[/dim]")

    def _print_scope_header(self, domain_sid: str, is_all: bool, explicit: bool) -> None:
        """Header noting the active domain + which domains are filtered. Silent
        for single-domain collections and for --domain all."""
        idx = self._ensure_query_index()
        doms = idx.domains()
        if is_all or len(doms) <= 1:
            return
        active = next((d for d in doms if d.domain_sid == domain_sid), None)
        if active is None:
            return
        others = [d.label.upper() for d in doms if d.domain_sid != domain_sid]
        tag = "" if explicit else " (default)"
        console.print(f"[dim]Scope: {active.label.upper()}{tag} — filtered "
                      f"{len(others)} domain(s): {', '.join(others)}. "
                      f"Use --domain all for all.[/dim]")

    def _domain_label_for(self, obj: dict) -> str:
        """Display label of the object's domain ('?' if unknown)."""
        idx = self._ensure_query_index()
        d = idx.resolve_domain(idx.domain_of(obj))
        return d.label if d else "?"

    def _node_row(self, obj: dict) -> dict:
        """Lean, stable node representation for a --json search row."""
        return {
            "sid": obj.get("object_sid", ""),
            "name": obj.get("name", ""),
            "dn": obj.get("dn", ""),
            "object_class": obj.get("object_class", ""),
        }

    def _capture_rows(self, rows) -> None:
        """Append query rows to the headless capture sink when it is active."""
        if getattr(self, "_capture", None) is not None:
            self._capture.extend(rows)

    def _query_run(self, query_cmd: str, args: list[str]) -> None:
        """Execute a query command against the loaded collection."""
        self._last_query_cmd = query_cmd
        try:
            from lazyhound.finder.collect.query import CollectionIndex
            import lazyhound.finder.collect.query_fmt as qfmt

            if not hasattr(self, '_query_index') or self._query_index is None:
                self._query_index = CollectionIndex(self._collection_data)

            idx = self._query_index

            scope = self._resolve_domain_scope(args)   # consumes --domain from args
            if scope is None:
                return
            domain_sid, is_all = scope
            explicit_domain = domain_sid != self._active_domain_sid or is_all
            target = args[0] if args else ""
            recursive = "--recursive" in args

            if query_cmd == "info":
                from lazyhound.finder.collect.query import object_info
                if is_all:
                    matches = idx.find_all_by_name(target)
                    if not matches:
                        console.print(f"[warn]Object not found: {target}[/warn]")
                        return
                    for o in matches:
                        info = object_info(idx, o.get("object_sid") or o.get("dn"))
                        if info:
                            self._capture_rows([info])
                            qfmt.print_info_result(info)
                    return
                self._print_scope_header(domain_sid, is_all, explicit_domain)
                obj = idx.get_in_domain(target, domain_sid)
                if not obj:
                    elsewhere = {idx.domain_of(o) for o in idx.find_all_by_name(target)}
                    if elsewhere:
                        names = [d.label for d in idx.domains() if d.domain_sid in elsewhere]
                        console.print(f"[warn]'{target}' not in the active domain; "
                                      f"exists in: {', '.join(names)} (use --domain).[/warn]")
                    else:
                        console.print(f"[warn]Object not found: {target}[/warn]")
                    return
                info = object_info(idx, obj.get("object_sid") or obj.get("dn"))
                self._capture_rows([info] if info else [])
                qfmt.print_info_result(info)
            elif query_cmd == "members":
                if is_all:
                    rows = []
                    for g in idx.find_all_by_name(target):
                        if g.get("object_class") not in ("group", "aad_group"):
                            continue
                        for m in idx.members(g.get("object_sid"), recursive=recursive):
                            m = dict(m)
                            m["_domain"] = idx.domain_of(g)
                            rows.append(m)
                    self._capture_rows([self._node_row(o) for o in rows])
                    qfmt.print_object_list(rows, f"Members of {target} (all domains)",
                                           idx, domain_col=True)
                    return
                self._print_scope_header(domain_sid, is_all, explicit_domain)
                g = idx.get_in_domain(target, domain_sid)
                if not g or g.get("object_class") not in ("group", "aad_group"):
                    console.print(f"[warn]Group not found in scope: {target}[/warn]")
                    return
                results = idx.members(g.get("object_sid"), recursive=recursive)
                self._capture_rows([self._node_row(o) for o in results])
                qfmt.print_object_list(results, f"Members of {target}", idx)
            elif query_cmd == "memberof":
                if is_all:
                    matches = idx.find_all_by_name(target)
                    if not matches:
                        console.print(f"[warn]Object not found: {target}[/warn]")
                        return
                    for o in matches:
                        res = idx.memberof(o.get("object_sid"), recursive=recursive)
                        self._capture_rows([self._node_row(x) for x in res])
                        qfmt.print_object_list(
                            res, f"Groups for {target} @ {self._domain_label_for(o)}", idx)
                    return
                self._print_scope_header(domain_sid, is_all, explicit_domain)
                obj = idx.get_in_domain(target, domain_sid)
                if not obj:
                    console.print(f"[warn]Not found in scope: {target}[/warn]")
                    return
                results = idx.memberof(obj.get("object_sid"), recursive=recursive)
                self._capture_rows([self._node_row(x) for x in results])
                qfmt.print_object_list(results, f"Groups for {target}", idx)
            elif query_cmd == "acl":
                if is_all:
                    matches = idx.find_all_by_name(target)
                    if not matches:
                        console.print(f"[warn]Object not found: {target}[/warn]")
                        return
                    for o in matches:
                        aces = idx.acl(o.get("object_sid"))
                        self._capture_rows(aces)
                        qfmt.print_acl(aces,
                                       f"{target} @ {self._domain_label_for(o)}")
                    return
                self._print_scope_header(domain_sid, is_all, explicit_domain)
                obj = idx.get_in_domain(target, domain_sid)
                if not obj:
                    console.print(f"[warn]Not found in scope: {target}[/warn]")
                    return
                results = idx.acl(obj.get("object_sid"))
                self._capture_rows(results)
                qfmt.print_acl(results, target)
            elif query_cmd == "who-can":
                if len(args) >= 2:
                    if is_all:
                        matches = idx.find_all_by_name(args[1])
                        if not matches:
                            console.print(f"[warn]Object not found: {args[1]}[/warn]")
                            return
                        for o in matches:
                            res = idx.who_can(args[0], o.get("object_sid"))
                            self._capture_rows(res)
                            qfmt.print_who_can(
                                res, args[0], f"{args[1]} @ {self._domain_label_for(o)}")
                        return
                    self._print_scope_header(domain_sid, is_all, explicit_domain)
                    tobj = idx.get_in_domain(args[1], domain_sid)
                    target_id = tobj.get("object_sid") if tobj else args[1]
                    results = idx.who_can(args[0], target_id)
                    self._capture_rows(results)
                    qfmt.print_who_can(results, args[0], args[1])
                else:
                    console.print("[bad]Usage: who-can <right> <target>[/bad]")
            elif query_cmd == "search":
                if len(args) >= 1:
                    raw = args[0]
                    # Support LDAP-style filter: "(attr=value)" or "attr=value"
                    cleaned = raw.strip("()")
                    if "=" in cleaned and len(args) == 1:
                        attr, pattern = cleaned.split("=", 1)
                        pattern = pattern or "*"
                    else:
                        attr = raw
                        pattern = args[1] if len(args) > 1 else "*"
                    results = idx.search(attr, pattern)
                    if not is_all:
                        self._print_scope_header(domain_sid, is_all, explicit_domain)
                        results = idx.scope_rows(results, domain_sid)
                    self._capture_rows(results)
                    qfmt.print_search_results(results, attr, pattern)
                else:
                    console.print("[bad]Usage: search <attr> [pattern]  or  search <attr>=<value>[/bad]")
            elif query_cmd == "kerberoastable":
                results = idx.kerberoastable()
                show_col = is_all and len(idx.domains()) > 1
                if not is_all:
                    self._print_scope_header(domain_sid, is_all, explicit_domain)
                    results = idx.scope_rows(results, domain_sid)
                self._capture_rows(results)
                qfmt.print_kerberoastable(results, idx=idx, domain_col=show_col)
            elif query_cmd == "delegation-map":
                results = idx.delegation_map()
                show_col = is_all and len(idx.domains()) > 1
                if not is_all:
                    self._print_scope_header(domain_sid, is_all, explicit_domain)
                    results = idx.scope_rows(results, domain_sid)
                self._capture_rows(results)
                qfmt.print_delegation_map(results, idx=idx, domain_col=show_col)
            elif query_cmd == "computers":
                os_filter = next((a for a in args if not a.startswith("--")), None)
                results = idx.computers(os_pattern=os_filter)
                show_col = is_all and len(idx.domains()) > 1
                if not is_all:
                    self._print_scope_header(domain_sid, is_all, explicit_domain)
                    results = idx.scope_objects(results, domain_sid)
                self._capture_rows([self._node_row(o) for o in results])
                qfmt.print_object_list(results, "Computers", idx, domain_col=show_col)
            elif query_cmd == "trusts":
                results = idx.trusts()
                self._capture_rows(results)
                qfmt.print_trusts(results, idx)
            elif query_cmd == "templates":
                results = idx.certificate_templates()
                self._capture_rows(results)
                qfmt.print_templates(results)
            elif query_cmd == "spns":
                results = idx.spns()
                show_col = is_all and len(idx.domains()) > 1
                if not is_all:
                    self._print_scope_header(domain_sid, is_all, explicit_domain)
                    results = idx.scope_rows(results, domain_sid)
                self._capture_rows(results)
                qfmt.print_spns(results, idx=idx, domain_col=show_col)
            elif query_cmd == "graph":
                console.print("[dim]Use 'analyze' for attack path analysis (analyze, analyze shortest)[/dim]")
            else:
                console.print(f"[bad]Unknown query command: {query_cmd}[/bad]")

        except ImportError as e:
            console.print(f"[bad]Missing dependency: {e}[/bad]")
        except Exception as e:
            console.print(f"[bad]Query error: {e}[/bad]")

    # Friendly labels for object_class -> display name, split AD vs cloud.
    _AD_CLASS_LABELS = {
        "user": "Users", "computer": "Computers", "group": "Groups",
        "ou": "OUs", "gpo": "GPOs", "domain": "Domains",
        "trusteddomain": "Trusted Domains", "certtemplate": "Cert Templates",
        "pki": "PKI / CAs", "container": "Containers",
    }
    _CLOUD_CLASS_LABELS = {
        "aad_user": "Users", "aad_group": "Groups", "aad_sp": "Service Principals",
        "aad_app": "Applications", "aad_device": "Devices",
        "azure_tenant": "Tenants", "azure_sub": "Subscriptions",
        "azure_rg": "Resource Groups", "azure_vm": "Virtual Machines",
        "azure_kv": "Key Vaults",
    }

    def _print_collection_stats(self, s: dict) -> None:
        """Render the collection summary as organized tables instead of a dict."""

        def n(v):
            return f"{v:,}" if isinstance(v, int) else str(v)

        # -- Overview panel --
        when = str(s.get("collected_at", "") or "")
        if "T" in when:
            date, _, rest = when.partition("T")
            when = f"{date} {rest[:5]} UTC"
        lines = [f"[bold cyan]{s.get('domain', 'unknown')}[/bold cyan]"]
        dc = s.get("dc", "") or ""
        if dc and dc != "unknown":
            lines[0] += f"   [dim]·  DC:[/dim] {dc}"
        if when:
            lines.append(f"[dim]Collected:[/dim] {when}")
        method = s.get("collection_method", "") or ""
        if method and method != "unknown":
            lines.append(f"[dim]Method:[/dim] {method}")
        if s.get("tenant_name"):
            tid = str(s.get("tenant_id", "")).replace("/tenants/", "")
            lines.append(f"[dim]Tenant:[/dim] {s['tenant_name']}"
                         + (f"  [dim]{tid}[/dim]" if tid else ""))
        console.print(clean_panel("\n".join(lines), title="[bold]Collection Overview[/bold]",
                            border_style="cyan", expand=False))

        # -- Objects by class, split into AD and cloud tables. Classify by
        # prefix so unknown/future classes are still shown (never dropped), and
        # fall back to the raw class name when there's no friendly label. --
        by_class = s.get("by_class", {}) or {}

        def _is_cloud(cls):
            c = (cls or "").lower()
            return c.startswith(("aad_", "azure_", "az"))

        def _label(cls):
            return (self._CLOUD_CLASS_LABELS.get(cls)
                    or self._AD_CLASS_LABELS.get(cls) or cls)

        def _obj_table(title, cloud, style):
            rows = [(_label(c), cnt) for c, cnt in by_class.items()
                    if cnt and _is_cloud(c) == cloud]
            if not rows:
                return None
            rows.sort(key=lambda r: -r[1])
            t = clean_table(title=title, title_style=f"bold {style}", header_style="dim",
                      expand=False)
            t.add_column("Type", min_width=16)
            t.add_column("Count", justify="right")
            for label, count in rows:
                t.add_row(label, n(count))
            t.add_row("[dim]Total[/dim]", f"[bold]{n(sum(r[1] for r in rows))}[/bold]")
            return t

        ad = _obj_table("Active Directory", False, "green")
        cloud = _obj_table("Entra / Azure", True, "blue")
        # Stacked one-per-row, each bordered.
        for t in (ad, cloud):
            if t is not None:
                console.print()
                console.print(t)

        # -- Totals / relationship metrics as a compact key/value grid --
        metrics = [
            ("Total objects", s.get("total_objects", 0)),
            ("Disabled accounts", s.get("disabled_accounts", 0)),
            ("SID map entries", s.get("sid_map_entries", 0)),
            ("Sessions", s.get("sessions", 0)),
            ("Local-admin rows", s.get("local_group_members", 0)),
        ]
        if s.get("azure_objects") is not None:
            metrics += [
                ("Azure objects", s.get("azure_objects", 0)),
                ("Azure edges", s.get("azure_edges", 0)),
                ("Hybrid edges", s.get("hybrid_edges", 0)),
                ("Synced users", s.get("synced_users", 0)),
            ]
        grid = clean_table(title="Totals", title_style="bold",
                     show_header=False, expand=False)
        # two label/value pairs per row
        grid.add_column("k1", style="dim"); grid.add_column("v1", justify="right")
        grid.add_column("gap", width=4); grid.add_column("k2", style="dim")
        grid.add_column("v2", justify="right")
        for i in range(0, len(metrics), 2):
            k1, v1 = metrics[i]
            if i + 1 < len(metrics):
                k2, v2 = metrics[i + 1]
                grid.add_row(k1, n(v1), "", k2, n(v2))
            else:
                grid.add_row(k1, n(v1), "", "", "")
        console.print()
        console.print(grid)

    # ------------------------------------------------------------------
    # Analyze submenu – attack path analysis via graph engine
    # ------------------------------------------------------------------

    def _analyze_dispatch(self, cmd: str, args: list[str]) -> None:
        if not self._collection_data and cmd not in ("back", "..", "help"):
            console.print("[bad]No collection loaded. Run 'collect run' or 'collect load <id>' first.[/bad]")
            return
        if cmd == "run":
            self._analyze_run(args)
        elif cmd == "shortest":
            self._analyze_shortest(args)
        elif cmd == "trace":
            self._analyze_trace(args)
        elif cmd == "find":
            self._analyze_find(args)
        elif cmd == "paths":
            self._analyze_paths(args)
        elif cmd == "graph":
            self._analyze_graph(args)
        elif cmd == "export":
            self._analyze_export(args)
        elif cmd == "checks":
            self._analyze_checks()
        elif cmd == "help":
            if args:
                show_detailed_help(args[0], _ANALYZE_COMMANDS, "analyze")
            else:
                self._show_menu_help(_ANALYZE_COMMANDS, "Analyze – Attack Path Analysis")
        else:
            console.print(f"[bad]Unknown command: {cmd}[/bad]")

    def _implicit_run_scope(self, args: list[str]) -> list[str]:
        """Execution-scoping tokens to forward to an implicit analyze run that a
        drill-in verb triggers when no result is cached.

        Empty in interactive mode: a cold implicit run stays full so a later
        differently-scoped slice in the same session still has data (a scoped
        run would cache a partial result and silently show nothing). In headless
        (``-e``) mode each process is single-shot, so mirroring the user's
        execution-scoping flags lets the implicit run compute only the relevant
        checks. ``--severity`` is a property of produced findings, not a check
        selector, so it is display-only and never forwarded."""
        if getattr(self, "_interactive", True):
            return []
        probe = list(args)                       # peek without consuming
        out: list[str] = []
        for opt in ("category", "checks", "exclude"):
            val = pop_option(probe, opt, "")
            if val:
                out += [f"--{opt}", val]
        return out

    def _ensure_analysis(self, run_args: list[str] | None = None) -> bool:
        """Ensure a cached analysis result exists for the view subcommands.
        Computes it once (via the normal run path) if absent. ``run_args``
        (from :meth:`_implicit_run_scope`) scopes that implicit run in headless
        mode; it is ignored on a cache hit. Returns False when there is no
        collection to analyze."""
        if getattr(self, "_analysis_result", None) is not None:
            return True
        if not getattr(self, "_collection_data", None):
            console.print("[bad]No collection loaded. Run 'collect run' or "
                          "'collect load <id>' first.[/bad]")
            return False
        console.print("[dim]No analysis yet — running 'analyze' first…[/dim]")
        self._analyze_run(run_args or [])
        return getattr(self, "_analysis_result", None) is not None

    def _analyze_run(self, args: list[str]) -> None:
        """Run the full attack-path analyzer on the loaded collection."""
        from lazyhound.finder.collect.analyzer import (
            analyze, get_active_checks, set_show_tier_zero_actors,
        )
        from rich.progress import Progress, SpinnerColumn, TextColumn

        tokens = list(args)
        # Tier-Zero-actor / low-signal findings are shown by default; --notier0 hides them.
        hide_tier_zero = pop_flag(tokens, "--notier0")
        set_show_tier_zero_actors(not hide_tier_zero)
        category = pop_option(tokens, "category", "")
        checks = pop_option(tokens, "checks", "")
        exclude = pop_option(tokens, "exclude", "")
        owned_str = pop_option(tokens, "owned", "")
        # Scale controls (opt-in): --prune to the Tier-Zero-reachable subgraph,
        # --aggregate <slug,slug> to collapse per-object findings.
        prune = pop_flag(tokens, "--prune")
        noexpand = pop_flag(tokens, "--noexpand")
        # Expansion rollup cap: --expand-cap N (0 = never roll up); falls back to
        # LAZYHOUND_EXPAND_CAP; flag wins over env. Invalid -> default.
        from lazyhound.finder.collect.analyzer import _DEFAULT_EXPAND_CAP
        _cap_str = pop_option(tokens, "expand-cap", "")
        if not _cap_str:
            _cap_str = os.environ.get("LAZYHOUND_EXPAND_CAP", "")
        try:
            expand_cap = int(_cap_str) if _cap_str.strip() != "" else _DEFAULT_EXPAND_CAP
            if expand_cap < 0:
                expand_cap = _DEFAULT_EXPAND_CAP
        except (ValueError, AttributeError):
            console.print(f"[warn]Invalid --expand-cap '{_cap_str}'; using default "
                          f"{_DEFAULT_EXPAND_CAP}.[/warn]")
            expand_cap = _DEFAULT_EXPAND_CAP
        aggregate_str = pop_option(tokens, "aggregate", "")

        categories = {c.strip() for c in category.split(",") if c.strip()} or None
        check_set = {c.strip() for c in checks.split(",") if c.strip()} or None
        exclude_set = {c.strip() for c in exclude.split(",") if c.strip()} or None
        owned = [o.strip() for o in owned_str.split(",") if o.strip()] or None
        aggregate = {c.strip() for c in aggregate_str.split(",") if c.strip()} or None
        if aggregate:
            from lazyhound.finder.collect.analyzer import Category
            valid = {c.slug for c in Category}
            unknown = {s for s in aggregate if s not in valid}
            if unknown:
                console.print(f"[warn]Ignoring unknown --aggregate categor(y/ies): "
                              f"{', '.join(sorted(unknown))}[/warn]")
                aggregate = {s for s in aggregate if s in valid} or None

        console.print(f"\n[bold cyan]Running attack path analysis on {self._collection_domain}...[/bold cyan]")
        if categories:
            console.print(f"  [dim]Categories: {', '.join(sorted(categories))}[/dim]")
        if owned:
            console.print(f"  [dim]Owned principals: {', '.join(owned)}[/dim]")
        if prune:
            console.print("  [dim]Prune: keeping only Tier-Zero-reachable findings[/dim]")
        if aggregate:
            console.print(f"  [dim]Aggregate: {', '.join(sorted(aggregate))}[/dim]")
        if noexpand:
            console.print("  [dim]No-expand: skipping per-member group expansion[/dim]")

        try:
            with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
                task = progress.add_task("Analyzing…", total=None)

                def progress_cb(name: str, done: int, total: int) -> None:
                    # Show the running check so a slow/large collection reveals
                    # exactly where it's spending time (the last name = the hotspot).
                    progress.update(task, description=f"Analyzing… [{done}/{total}] {name}")

                result = analyze(
                    self._collection_data,
                    checks=check_set,
                    exclude=exclude_set,
                    owned=owned,
                    categories=categories,
                    aggregate=aggregate,
                    prune=prune,
                    expand=not noexpand,
                    expand_cap=expand_cap,
                    progress_callback=progress_cb,
                    collection_id=getattr(self, "_collection_id", ""),
                )
                progress.update(task, completed=True)

            self._analysis_result = result

            if result.expansion_rolled_up:
                console.print(
                    f"[warn]Expansion rolled up: projected ~{result.expansion_projected:,} "
                    f"effective findings exceeded cap {result.expansion_cap:,} — showing "
                    f"per-(member,right,class) counts. Raise with --expand-cap.[/warn]")

            # Compact summary by default — drill in with 'paths' / 'shortest'.
            n = len(result.actionable)
            console.print(f"\n[bold green]Analysis complete: {n} actionable findings[/bold green]")
            # --domain scopes the SUMMARY only; the full result is stored above so
            # 'paths' can re-slice without re-running.
            scope = self._resolve_domain_scope(args)
            domain_sid = "" if (scope is None or scope[1]) else scope[0]
            if scope is not None and scope[1]:           # --domain all
                self._print_forest_banner(result.actionable)
            elif scope is not None:                      # scoped to one domain
                self._print_scope_header(domain_sid, scope[1], False)
            self._analyze_summary(result, domain_sid=domain_sid)
            if getattr(result, "tier_zero_suppressed", 0):
                console.print(
                    f"[dim]  (--notier0: hiding {result.tier_zero_suppressed} low-signal findings — "
                    f"Tier-Zero actors and Exchange system objects; "
                    f"drop --notier0 to include)[/dim]")

        except Exception as e:
            console.print(f"[bad]Analysis failed: {e}[/bad]")

    def _analyze_shortest(self, args: list[str]) -> None:
        """Show shortest attack paths, re-running scoped when --from is given."""
        from lazyhound.finder.collect.analyzer import analyze, Category

        tokens = list(args)
        from_user = pop_option(tokens, "from", "")
        to_target = pop_option(tokens, "to", "")
        depth_str = pop_option(tokens, "depth", "")
        domain_sid = self._pathfind_scope(args, tokens)   # all realms unless --domain
        if domain_sid is None:
            return

        # Describe the query so the operator can see the values are used.
        scope = []
        if from_user:
            scope.append(f"from [bold]{from_user}[/bold]")
        if to_target:
            scope.append(f"to [bold]{to_target}[/bold]")
        if depth_str:
            scope.append(f"max depth {depth_str}")
        scope_str = (" " + " ".join(scope)) if scope else ""

        # Ensure a canonical FULL analysis exists — the one 'run' stores and
        # 'paths' slices. Nothing below may overwrite it.
        if self._analysis_result is None:
            console.print("[accent]Running attack path analysis...[/accent]")
            self._analysis_result = analyze(
                self._collection_data, collection_id=getattr(self, "_collection_id", ""))

        # A source principal needs its OWN owned-scoped pass (owned-scoping
        # changes the graph, it's not just a filter). That pass is EPHEMERAL —
        # used only to render this view — and must NOT replace the canonical
        # result, or a later 'paths' would show only these scoped findings
        # (repro: run → paths → shortest --from bob → paths showed 108 not 449).
        if from_user:
            console.print(f"[accent]Running shortest-path analysis{scope_str}...[/accent]")
            source = analyze(
                self._collection_data,
                checks={"shortest-path"},
                owned=[from_user],
            )
        else:
            console.print(f"[dim]Shortest attack paths{scope_str}[/dim]")
            source = self._analysis_result

        # Filter findings
        path_findings = [
            f for f in source.findings
            if f.category == Category.SHORTEST_PATH
        ]
        if from_user:
            from_lower = from_user.lower()
            path_findings = [f for f in path_findings if from_lower in f.principal_name.lower()]
        if to_target:
            to_lower = to_target.lower()
            path_findings = [f for f in path_findings if to_lower in f.target_name.lower()]
        path_findings = self._scope_findings(path_findings, domain_sid)
        if depth_str:
            try:
                max_d = int(depth_str)
                path_findings = [f for f in path_findings if f.details.get("depth", 99) <= max_d]
            except ValueError:
                console.print(f"[warn]Ignoring non-numeric --depth: {depth_str}[/warn]")

        if not path_findings:
            if from_user:
                console.print(self._no_path_from_hint(from_user))
            else:
                console.print("[dim]No attack paths to high-value targets in this collection.[/dim]")
            return

        # Render using the existing path table formatter
        from lazyhound.finder.finder_formatting import _print_path_table
        console.print(f"\n[bold]Shortest Attack Paths ({len(path_findings)})[/bold]\n")
        _print_path_table(path_findings, idx=self._ensure_query_index()
                          if getattr(self, "_collection_data", None) else None)

    def _principal_status(self, identifier: str) -> str:
        """Classify a --from identifier: 'tier_zero' | 'exists' | 'missing'."""
        from lazyhound.finder.tier_zero import is_tier_zero_object
        ident = (identifier or "").lower()
        for o in (self._collection_data or {}).get("objects", []):
            name = (o.get("name") or "").lower()
            sam = (o.get("properties", {}).get("sAMAccountName") or "").lower()
            short = name.split("@", 1)[0]
            if ident in (name, sam, short) or (name and ident in name):
                return "tier_zero" if is_tier_zero_object(o) else "exists"
        return "missing"

    def _no_path_from_hint(self, identifier: str) -> str:
        """Explain why `shortest --from <identifier>` produced nothing."""
        status = self._principal_status(identifier)
        if status == "missing":
            return f"[warn]No principal matching '{identifier}' in this collection.[/warn]"
        if status == "tier_zero":
            return (
                f"[warn]'{identifier}' is already a Tier-Zero / high-value target.[/warn]\n"
                "[dim]Shortest-path finds routes TO Tier Zero, so a Tier-Zero principal is "
                "never the start of a path.[/dim]"
            )
        return (
            f"[warn]'{identifier}' has no attack path to a high-value target in this collection.[/warn]\n"
            "[dim]Its privileges may stop at non-Tier-Zero hosts. Bridging to Tier Zero usually "
            "needs session data (collect sessions) or LAPS/RBCD edges.[/dim]"
        )

    def _analyze_find(self, args: list[str]) -> None:
        """Ad-hoc graph query: objects by attribute and/or reachability."""
        if not self._collection_data:
            console.print("[bad]No collection loaded.[/bad]")
            return
        from lazyhound.finder.collect.analyzer import query_graph

        tokens = list(args)
        reaches = pop_option(tokens, "reaches", "")
        src = pop_option(tokens, "from", "")
        preds: list[str] = []
        for t in tokens:
            preds.extend(p for p in t.split(",") if p)
        if not preds and not reaches and not src:
            console.print("[warn]Usage: find <predicates> [--reaches <target|tier0>] [--from <source>][/warn]")
            console.print("[dim]predicates: type:user|computer|group|ou|gpo, kerberoastable, "
                          "asrep, unconstrained, enabled, disabled, admincount, tier0, name:<substr>[/dim]")
            return
        try:
            rows = query_graph(self._collection_data, preds,
                               reaches=(reaches or None), reachable_from=(src or None))
        except ValueError as e:
            console.print(f"[bad]{e}[/bad]")
            return
        if not rows:
            console.print("[dim]No objects match.[/dim]")
            return
        table = clean_table(title=f"Query results ({len(rows)})", show_header=True, header_style="bold")
        table.add_column("Name")
        table.add_column("Type", width=10)
        table.add_column("Tags")
        for r in rows[:500]:
            table.add_row(r["name"], r["type"], ", ".join(r["tags"]))
        console.print(table)
        if len(rows) > 500:
            console.print(f"[dim]... {len(rows) - 500} more (refine the query)[/dim]")

    def _analyze_trace(self, args: list[str]) -> None:
        """Shortest path(s) to an arbitrary target object (any node)."""
        if not self._collection_data:
            console.print("[bad]No collection loaded.[/bad]")
            return
        from lazyhound.finder.collect.analyzer import paths_to_target

        tokens = list(args)
        to_target = pop_option(tokens, "to", "")
        from_user = pop_option(tokens, "from", "")
        domain_sid = self._pathfind_scope(args, tokens)   # all realms unless --domain
        if domain_sid is None:
            return
        # search by the domain-scoped SID; keep the names for display
        to_id = self._name_in_domain(to_target, domain_sid)
        from_id = self._name_in_domain(from_user, domain_sid)
        depth_str = pop_option(tokens, "depth", "")
        if not to_target:
            console.print("[warn]Specify a target: path --to <name|SID> [--from <source>][/warn]")
            return
        kwargs: dict = {}
        if depth_str:
            try:
                kwargs["max_depth"] = int(depth_str)
            except ValueError:
                console.print(f"[warn]Ignoring non-numeric --depth: {depth_str}[/warn]")

        findings = paths_to_target(
            self._collection_data, to_id, source=(from_id or None), **kwargs)
        if not findings:
            if self._principal_status(to_target) == "missing":
                console.print(f"[warn]No object matching '{to_target}' in this collection.[/warn]")
            elif from_user and self._principal_status(from_user) == "missing":
                console.print(f"[warn]No principal matching '{from_user}'.[/warn]")
            else:
                scope = f" from '{from_user}'" if from_user else ""
                console.print(f"[dim]No path found to '{to_target}'{scope}.[/dim]")
            return

        from lazyhound.finder.finder_formatting import _print_path_table
        scope = f" to {to_target}" + (f" from {from_user}" if from_user else "")
        console.print(f"\n[bold]Paths{scope} ({len(findings)})[/bold]\n")
        _print_path_table(findings, idx=self._ensure_query_index()
                          if getattr(self, "_collection_data", None) else None)

    _SEV_RANK = ["critical", "high", "medium", "low", "info"]
    _SEV_COLOR = {"critical": "bold red", "high": "bold orange3",
                  "medium": "yellow1", "low": "green", "info": "blue"}

    def _scope_findings(self, findings: list, domain_sid: str) -> list:
        """Filter findings to those whose SOURCE principal belongs to the realm
        `domain_sid` (AD domain or Entra tenant). Synced identities span both
        realms; well-known/BUILTIN sources (empty realm set) are always kept.
        Empty domain_sid -> no filtering."""
        if not domain_sid:
            return list(findings)
        idx = self._ensure_query_index()
        out = []
        for f in findings:
            realms = idx.realms_of_sid(getattr(f, "principal_sid", "") or "")
            if (not realms) or domain_sid in realms:
                out.append(f)
        return out

    def _analyze_summary(self, result, domain_sid: str = "") -> None:
        """Compact overview: findings-by-category + top attack paths + drill-in hint."""
        from lazyhound.finder.collect.analyzer import Category
        actionable = self._scope_findings(result.actionable, domain_sid)
        if not actionable:
            console.print("[ok]No actionable findings in scope.[/ok]")
            return

        def rank(v: str) -> int:
            return self._SEV_RANK.index(v) if v in self._SEV_RANK else len(self._SEV_RANK)

        cats: dict[Category, list] = {}
        for f in actionable:
            cats.setdefault(f.category, []).append(f)

        table = clean_table(title=f"Findings by Category ({len(actionable)} actionable)",
                      show_header=True, header_style="bold")
        table.add_column("Category", style="cyan")  # slug: copy-paste into --category
        table.add_column("Count", justify="right")
        table.add_column("Worst")
        table.add_column("Crit", justify="right")
        table.add_column("High", justify="right")
        for cat, fs in sorted(cats.items(),
                              key=lambda kv: (min(rank(x.severity.value) for x in kv[1]),
                                              -len(kv[1]))):
            worst = min((x.severity.value for x in fs), key=rank)
            crit = sum(1 for x in fs if x.severity.value == "critical")
            high = sum(1 for x in fs if x.severity.value == "high")
            wstyle = self._SEV_COLOR.get(worst, "")
            worst_cell = f"[{wstyle}]{worst.upper()}[/]" if wstyle else worst.upper()
            table.add_row(cat.slug, str(len(fs)), worst_cell,
                          str(crit) if crit else "[dim]0[/dim]",
                          str(high) if high else "[dim]0[/dim]")
        console.print(table)

        console.print("[dim]Drill in:[/dim] [bold]analyze paths --show[/bold]"
                      "   [dim](options:[/dim] [bold]analyze --help[/bold][dim])[/dim]")

    def _analyze_paths(self, args: list[str]) -> None:
        """Summary of attack paths/findings; --show / filters expand to tables."""
        if not self._ensure_analysis(self._implicit_run_scope(args)):
            return

        from lazyhound.finder.collect.analyzer import AnalysisResult
        import lazyhound.finder.finder_formatting as fmt

        tokens = list(args)
        scope = self._resolve_domain_scope(tokens)   # consumes --domain
        if scope is None:
            return
        domain_sid = "" if scope[1] else scope[0]
        if scope[1] and self._analysis_result:        # --domain all
            self._print_forest_banner(self._analysis_result.actionable)
        elif domain_sid:                               # scoped to a real domain
            explicit = domain_sid != getattr(self, "_active_domain_sid", "")
            self._print_scope_header(domain_sid, scope[1], explicit)
        # Label shown in the drill-in panel: the scoped domain, not the collection.
        scope_label = self._analysis_result.domain
        if domain_sid:
            d = self._ensure_query_index().resolve_domain(domain_sid)
            scope_label = d.label if d else self._analysis_result.domain
        # --show (alias: --all) expands the summary to the full per-category
        # finding tables; --category narrows to one or more categories.
        show = pop_flag(tokens, "--show") or pop_flag(tokens, "--all")
        show_inherited = pop_flag(tokens, "--show-inherited")
        category_filter = pop_option(tokens, "category", "")
        severity_filter = pop_option(tokens, "severity", "")
        top = pop_option(tokens, "top", "")

        # Default (no --show and no filter) → compact summary (the default view).
        if not (show or category_filter or severity_filter or top):
            self._analyze_summary(self._analysis_result, domain_sid=domain_sid)
            return

        findings = self._scope_findings(self._analysis_result.actionable, domain_sid)
        if category_filter:
            from lazyhound.finder.collect.analyzer import Category
            # --category accepts a comma-separated list (e.g. dcsync,shortest_path).
            cats: set = set()
            subs: list[str] = []
            for tok in (t.strip() for t in category_filter.split(",")):
                if not tok:
                    continue
                c = Category.from_token(tok)
                if c is not None:
                    cats.add(c)
                else:
                    subs.append(tok.lower().replace("-", "_"))

            def _match(f):
                if f.category in cats:
                    return True
                slug = f.category.slug
                val = f.category.value.lower().replace(" ", "_")
                return any(s in slug or s in val for s in subs)

            findings = [f for f in findings if _match(f)]
        if severity_filter:
            sl = severity_filter.lower()
            findings = [f for f in findings if f.severity.value == sl]
        if top:
            try:
                n = int(top)
                findings = sorted(
                    findings,
                    key=lambda f: (self._SEV_RANK.index(f.severity.value)
                                   if f.severity.value in self._SEV_RANK else 9,
                                   f.details.get("depth", 99)))[:n]
            except ValueError:
                console.print(f"[warn]Ignoring non-numeric --top: {top}[/warn]")

        if not findings:
            console.print("[dim]No attack paths matching criteria.[/dim]")
            return

        filtered = AnalysisResult(
            domain=scope_label,
            source_file=self._analysis_result.source_file,
            owned_sids=self._analysis_result.owned_sids,
            total_objects=self._analysis_result.total_objects,
        )
        filtered.findings = findings
        # If you drilled into a filter and EVERY match is an inherited ACE,
        # hiding them all would leave an empty table — show them automatically.
        auto_inh = all(getattr(f, "inherited", False) for f in findings)
        fmt.print_analysis_results(filtered, style=2, top=0,
                                   show_inherited=show_inherited or auto_inh,
                                   idx=self._ensure_query_index()
                                   if getattr(self, "_collection_data", None) else None)

    def _analyze_graph(self, args: list[str]) -> None:
        """Render an attack diagram as ASCII in the terminal."""
        if not self._ensure_analysis():
            return
        kind = (args[0] if args else "paths").lower()
        from lazyhound.finder.reports.visualize.extract import build_visual_graph, KINDS
        from lazyhound.finder.reports.visualize.ascii import render_ascii
        if kind in ("delegation", "graph"):
            console.print(
                f"[warn]'{kind}' is too dense for ASCII — "
                f"use 'export --format svg --type {kind}'.[/warn]")
            return
        if kind not in KINDS:
            console.print(f"[bad]Unknown type: {kind}. Choose from: {', '.join(KINDS)}[/bad]")
            return
        try:
            g = build_visual_graph(kind, self._analysis_result, self._collection_data)
            if not g.nodes:
                console.print(self._empty_graph_hint(kind))
                return
            console.print(render_ascii(g))
        except Exception as e:  # pragma: no cover - defensive
            console.print(f"[bad]Render failed: {e}[/bad]")

    @staticmethod
    def _empty_graph_hint(kind: str) -> str:
        """Actionable message when a diagram has nothing to draw."""
        hints = {
            "paths": (
                "[warn]No attack paths to high-value targets in the current analysis.[/warn]\n"
                "[dim]Run 'analyze run' to compute paths. If you already have, this "
                "collection has no multi-hop path to a Tier-Zero target "
                "(direct ACL/kerberoast findings can still exist — see 'paths').[/dim]"
            ),
            "blast": (
                "[warn]No blast-radius data.[/warn]\n"
                "[dim]Blast radius is computed from owned principals — run "
                "'analyze run --owned <user>[,<user>...]' first.[/dim]"
            ),
            "trusts": (
                "[warn]No domain trust relationships found in this collection.[/warn]"
            ),
        }
        return hints.get(kind, "[dim](no data to display)[/dim]")

    def _filter_findings(self, findings, category="", severity="",
                         from_user="", domain_sid=""):
        """Apply export's --category / --severity / --from / --domain filters to
        a findings list. Shared by the diagram and the json/csv data export
        paths so both honor the same flags."""
        from lazyhound.finder.collect.analyzer import Category
        out = list(findings)
        if category:
            cat = Category.from_token(category)
            if cat is not None:
                out = [f for f in out if f.category == cat]
            else:
                cl = category.lower().replace("-", "_")
                out = [f for f in out if cl in f.category.slug]
        if severity:
            sl = severity.lower()
            out = [f for f in out if f.severity.value == sl]
        if from_user:
            fl = from_user.lower()
            out = [f for f in out if fl in (f.principal_name or "").lower()]
        return self._scope_findings(out, domain_sid)

    def _analyze_export(self, args: list[str]) -> None:
        """Export analysis results."""
        if not self._ensure_analysis(self._implicit_run_scope(args)):
            return

        tokens = list(args)
        fmt = pop_option(tokens, "format", "json")
        dtype = pop_option(tokens, "type", "paths")
        from_user = pop_option(tokens, "from", "")
        to_target = pop_option(tokens, "to", "")
        category_filter = pop_option(tokens, "category", "")
        severity_filter = pop_option(tokens, "severity", "")
        export_domain_sid = self._pathfind_scope(args, tokens)   # all realms unless --domain
        if export_domain_sid is None:
            return
        # PATH mode disambiguates the --from/--to name to a domain SID (display
        # keeps the name); findings mode filters findings by domain.
        from_id = self._name_in_domain(from_user, export_domain_sid)
        to_id = self._name_in_domain(to_target, export_domain_sid)
        output = pop_option(tokens, "o", "")
        if not output:
            ext = {"ascii": "txt", "mermaid": "mmd"}.get(fmt, fmt)
            if category_filter:
                who = f"_{from_user.replace(' ', '_')}" if from_user else ""
                fname = f"findings_{category_filter}{who}.{ext}"
            elif from_user or to_target:
                who = (from_user or "all").replace(" ", "_")
                tgt = (to_target or "TierZero").replace(" ", "_")
                fname = f"path_{who}_to_{tgt}.{ext}"
            else:
                fname = f"analysis_{self._collection_domain}.{ext}"
            output = self._default_output_path("exports", fname)
        output = self._prompt_export_path(output)
        if not output:
            return

        result = self._analysis_result

        graphical = {"ascii", "mermaid", "dot", "svg", "png"}
        if fmt in graphical:
            from lazyhound.finder.reports.visualize.extract import build_visual_graph, KINDS
            if dtype not in KINDS:
                console.print(f"[bad]Unknown --type: {dtype}. Choose from: {', '.join(KINDS)}[/bad]")
                return
            theme = self._options.get("mermaid_theme", "dark") if hasattr(self, "_options") else "dark"
            try:
                # --category/--severity: render a diagram of those findings
                # directly (each becomes a principal -[right]-> target edge),
                # so single-edge findings like LAPS read / ACL abuse / ownership
                # — which aren't Tier-Zero paths — can still be exported.
                # Optional --from narrows to one principal.
                if category_filter or severity_filter:
                    from lazyhound.finder.reports.visualize.extract import (
                        build_findings_graph)
                    findings = self._filter_findings(
                        result.actionable, category_filter, severity_filter,
                        from_user, export_domain_sid)
                    if not findings:
                        console.print("[warn]No findings match those filters "
                                      "to render.[/warn]")
                        return
                    label = category_filter or severity_filter
                    g = build_findings_graph(
                        findings, self._collection_data or {"objects": []},
                        owned=getattr(result, "owned_sids", set()),
                        title=f"{findings[0].category.value} — {result.domain}"
                              if category_filter else f"{label} findings — {result.domain}",
                        subtitle=f"{len(findings)} finding(s)"
                                 + (f" · {from_user}" if from_user else ""))
                # --from/--to: scope the diagram to one account's path. With
                # --to, route to that named target; without it, route to the
                # account's NEAREST Tier-Zero target of ANY kind (DA, DC, the
                # Entra tenant via hybrid sync, an ADCS CA, …) so any principal
                # that appears on a path can be exported — even if not to DA.
                elif from_user or to_target:
                    from lazyhound.finder.collect.analyzer import (
                        paths_to_target, paths_to_tier_zero, AnalysisResult)
                    if not self._collection_data:
                        console.print("[bad]No collection loaded — needed for "
                                      "--from/--to scoping.[/bad]")
                        return
                    if to_target:
                        findings = paths_to_target(
                            self._collection_data, to_id,
                            source=(from_id or None))
                        no_path = (f"[warn]No path to '{to_target}'"
                                   + (f" from '{from_user}'" if from_user else "")
                                   + " to render.[/warn]")
                    elif from_user:
                        findings = paths_to_tier_zero(
                            self._collection_data, from_id)
                        no_path = (f"[warn]No attack path from '{from_user}' "
                                   f"to any Tier-Zero target.[/warn]")
                    else:
                        findings = []
                        no_path = "[warn]Nothing to render.[/warn]"
                    if not findings:
                        console.print(no_path)
                        return
                    scoped = AnalysisResult(domain=result.domain, source_file="")
                    scoped.findings = findings
                    scoped.owned_sids = getattr(result, "owned_sids", set())
                    g = build_visual_graph(dtype, scoped, self._collection_data)
                    # Descriptive, self-explanatory title for a single pathway.
                    src_name = (from_user or
                                (findings[0].principal_name if findings else "?"))
                    tgt_name = (findings[0].target_name if findings
                                else (to_target or "Tier Zero"))
                    hops = min((f.details.get("depth", 0) for f in findings),
                               default=0)
                    g.title = f"Elevated Access: {src_name} → {tgt_name}"
                    g.subtitle = (
                        f"Shortest privilege-escalation path "
                        f"({hops} hop{'s' if hops != 1 else ''}) "
                        f"in {result.domain or 'the domain'}")
                else:
                    g = build_visual_graph(dtype, result, self._collection_data)
                if fmt == "ascii":
                    from lazyhound.finder.reports.visualize.ascii import render_ascii
                    Path(output).write_text(render_ascii(g), encoding="utf-8")
                elif fmt == "mermaid":
                    from lazyhound.finder.reports.visualize.mermaid import render_mermaid
                    Path(output).write_text(render_mermaid(g, theme), encoding="utf-8")
                elif fmt == "dot":
                    from lazyhound.finder.reports.visualize.dot import render_dot
                    Path(output).write_text(render_dot(g, theme), encoding="utf-8")
                else:  # svg / png
                    from lazyhound.finder.reports.visualize.dot import render_image
                    output = render_image(g, fmt, output, theme)
                console.print(f"[ok]Exported to: {output}[/ok]")
            except Exception as e:
                console.print(f"[bad]Export failed: {e}[/bad]")
            return

        # json/csv/data formats dump the actionable findings — honor the same
        # --category/--severity/--from/--domain filters as the diagram modes, so
        # e.g. `export --format csv --category dcsync` writes only dcsync rows.
        rows = self._filter_findings(
            result.actionable, category_filter, severity_filter,
            from_user, export_domain_sid)
        if (category_filter or severity_filter or from_user) and not rows:
            console.print("[warn]No findings match those filters to export.[/warn]")
            return

        try:
            if fmt == "json":
                import json
                data = {
                    "domain": result.domain,
                    "total_findings": len(result.findings),
                    "actionable": len(rows),
                    "findings": [
                        {
                            "category": f.category.value,
                            "severity": f.severity.value,
                            "principal": f.principal_name,
                            "target": f.target_name,
                            "description": f.description,
                            "rights": f.rights,
                            "details": f.details,
                        }
                        for f in rows
                    ],
                }
                Path(output).write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
            elif fmt == "csv":
                import csv
                with open(output, "w", newline="", encoding="utf-8") as fh:
                    writer = csv.writer(fh)
                    writer.writerow(["Category", "Severity", "Principal", "Target", "Description", "Rights"])
                    for f in rows:
                        writer.writerow([
                            f.category.value, f.severity.value,
                            f.principal_name, f.target_name,
                            f.description, "|".join(f.rights),
                        ])
            elif fmt in ("html", "md"):
                # Use JSON export as fallback for these formats
                import json
                data = {
                    "domain": result.domain, "format": fmt,
                    "total_findings": len(result.findings),
                    "actionable": len(rows),
                    "findings": [
                        {
                            "category": f.category.value, "severity": f.severity.value,
                            "principal": f.principal_name, "target": f.target_name,
                            "description": f.description, "rights": f.rights,
                            "details": {k: v for k, v in f.details.items() if k != "path_sids"},
                        }
                        for f in rows
                    ],
                }
                Path(output).write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
            else:
                console.print(f"[bad]Unsupported format: {fmt}[/bad]")
                return
            console.print(f"[ok]Exported to: {output}[/ok] "
                          f"[dim]· {len(rows)} finding(s)[/dim]")
        except Exception as e:
            console.print(f"[bad]Export failed: {e}[/bad]")

    def _analyze_checks(self) -> None:
        """List available analysis checks."""
        from lazyhound.finder.collect.analyzer import (
            list_checks, finding_category_slug)

        checks = list_checks()
        table = clean_table(title=f"Attack Path Analysis Checks ({len(checks)})", show_header=True, header_style="bold", expand=True)
        table.add_column("Check (run --checks)", width=20)
        table.add_column("Finding Category\n(paths --category)", width=20)
        table.add_column("Description", min_width=44)

        for c in checks:
            slug = finding_category_slug(c.name) or "[dim]—[/dim]"
            table.add_row(c.name, slug, c.description)
        console.print(table)
        console.print(
            "[dim]Run one check:[/dim] analyze run --checks <check>    "
            "[dim]·[/dim]    [dim]Drill into results:[/dim] analyze paths --category <finding category>")

    # ------------------------------------------------------------------
    # Report submenu
    # ------------------------------------------------------------------

    def _report_dispatch(self, cmd: str, args: list[str]) -> None:
        if cmd == "run":
            self._cmd_report_run(args)
        elif cmd == "help":
            if args:
                show_detailed_help(args[0], _REPORT_COMMANDS, "report")
            else:
                self._show_menu_help(_REPORT_COMMANDS, "Report Menu")
        else:
            console.print(f"[bad]Unknown command: {cmd}[/bad]")

    def _analysis_for_report(self):
        """The analyze result to report on. Reuses 'analyze run' if it was run
        (self._analysis_result); otherwise offers to run it now and caches the
        result (so the report — and later 'paths'/'shortest' — reuse it instead
        of recomputing on every 'report run')."""
        if self._analysis_result is not None:
            return self._analysis_result
        if not self._collection_data:
            return None
        # Headless: a self-contained 'report run' builds the analysis itself
        # rather than prompting (which would hit the no-stdin backstop).
        if not getattr(self, "_interactive", True):
            from lazyhound.finder.collect.analyzer import analyze as _analyze
            self._analysis_result = _analyze(
                self._collection_data, collection_id=getattr(self, "_collection_id", ""))
            return self._analysis_result
        try:
            ans = input("  No analysis yet — run 'analyze run' now to build the "
                        "report? [Y/n]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            console.print()
            return None
        if ans in ("n", "no"):
            console.print("[dim]Skipped — run 'analyze run' first, then re-run the report.[/dim]")
            return None
        from lazyhound.finder.collect.analyzer import analyze
        console.print("[dim]Running attack path analysis…[/dim]")
        self._analysis_result = analyze(
            self._collection_data, collection_id=getattr(self, "_collection_id", ""))
        return self._analysis_result

    def _report_template_context(self, rtype: str, domain: str,
                                 scan, analysis) -> dict:
        """Scalar {{placeholders}} available to a report template. Best-effort:
        any value that can't be derived is left blank, never raising."""
        from lazyhound.finder.reports import report_defs as _rdefs
        _rd = _rdefs._resolve_def(rtype)
        ctx = {
            "domain": domain,
            "date": datetime.now().strftime("%Y-%m-%d"),
            "datetime": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "report_type": rtype,
            "report_title": _rd.label if _rd else "LazyHound Report",
            "operator": str((getattr(self, "_options", None) or {}).get("username", "") or ""),
            "tool": "LazyHound",
        }
        sev_keys = ("critical", "high", "medium", "low", "info")
        counts = {k: 0 for k in sev_keys}
        try:
            if rtype == "scan" and scan is not None:
                sd = scan.to_dict() if hasattr(scan, "to_dict") else (
                    scan if isinstance(scan, dict) else {})
                ctx["rating"] = str(sd.get("rating", ""))
                ctx["grade"] = str(sd.get("grade", ""))
                ctx["score"] = str(sd.get("risk_score", ""))
                ctx["finding_count"] = str(sd.get("total_findings", ""))
                for f in sd.get("findings", []) or []:
                    sev = str(f.get("severity", "")).lower()
                    if sev in counts:
                        counts[sev] += 1
            elif analysis is not None:
                actionable = getattr(analysis, "actionable", None)
                findings = actionable if actionable is not None else getattr(analysis, "findings", [])
                ctx["finding_count"] = str(len(findings))
                for f in findings:
                    sev = getattr(getattr(f, "severity", None), "value", "")
                    if sev in counts:
                        counts[sev] += 1
        except Exception:
            pass
        for k in sev_keys:
            ctx[f"{k}_count"] = str(counts[k])
        ctx.setdefault("finding_count", str(sum(counts.values())))
        return ctx

    def _cmd_report_run(self, args: list[str]) -> None:
        """Build a report from the loaded analyze OR scan data.

        report run [--type analyze|scan|heatmap|dashboard|graph|killchain|radar|target|leaderboard]
                   [--id <scan_id>] [--format html|pdf|markdown] [--style 1-5] [-o <path>]

        --type analyze  (default) the attack-path report from the analyze-run
                        findings (Findings Matrix + attack paths + offense/defense)
        --type scan     the security-scan findings (the scan's own report). By
                        default uses the last 'scan run'; pass --id <scan_id>
                        (see 'scan list') to report on a stored scan instead.
        --type heatmap  a standalone landscape MITRE ATT&CK matrix heatmap
                        (techniques colored by finding count; uses analyze data)
        --type dashboard  executive risk dashboard (gauge, KPIs, charts)
        --type graph      attack-path node-link graph (SVG)
        --type killchain  kill-chain flow diagram (SVG)
        --type radar      coverage radar of findings by category (SVG)
        --type target     Tier-Zero bullseye rings (SVG)
        --type leaderboard  top risks ranked board; all use analyze data
        """
        tokens = list(args)
        rtype = (pop_option(tokens, "type", "") or "analyze").lower()
        _TYPE_ALIASES = {"attackpaths": "analyze", "attack-paths": "analyze",
                         "paths": "analyze", "scanresults": "scan", "scan-results": "scan",
                         "heat": "heatmap", "mitre": "heatmap", "attack-heatmap": "heatmap",
                         "dash": "dashboard", "exec": "dashboard", "executive": "dashboard",
                         "attackgraph": "graph", "attack-graph": "graph", "paths-graph": "graph",
                         "kill-chain": "killchain", "flow": "killchain", "sankey": "killchain",
                         "spider": "radar", "coverage": "radar",
                         "rings": "target", "bullseye": "target",
                         "toprisks": "leaderboard", "top-risks": "leaderboard", "board": "leaderboard"}
        rtype = _TYPE_ALIASES.get(rtype, rtype)
        # Report types are discovered (built-ins + the project's reports/*.yml),
        # so a dropped-in definition is usable without a code change.
        from lazyhound.finder.reports import report_defs as _rdefs
        from lazyhound.finder.reports import engine as _engine
        from lazyhound.finder.reports import blocks as _blocks
        try:
            _rdefs.discover_report_defs(self._project_base())
        except Exception:
            pass
        if rtype not in _rdefs.available_report_types():
            avail = ", ".join(_rdefs.available_report_types())
            console.print(f"[bad]Unknown --type '{rtype}'. Available: {avail}.[/bad]")
            return
        rdef = _rdefs._resolve_def(rtype)

        # Format and style default from the definition; CLI flags override.
        raw_fmt = (pop_option(tokens, "format", "") or "").lower()
        fmt = raw_fmt or (rdef.format or "html")
        if fmt in ("md", "markdown"):
            fmt = "markdown"
        elif fmt in ("htm", "html"):
            fmt = "html"
        if fmt not in ("html", "pdf", "markdown"):
            console.print(f"[bad]Unknown format '{fmt}'. Use html, pdf, or markdown.[/bad]")
            return
        raw_style = pop_option(tokens, "style", "").strip()
        try:
            style = int(raw_style) if raw_style else (rdef.style or 1)
        except ValueError:
            style = rdef.style or 1
        if not 1 <= style <= 5:
            console.print("[warn]--style must be 1-5; using 1.[/warn]")
            style = 1

        # Optional stored-scan id: report on a past scan instead of the last
        # in-memory run. See 'scan list' for ids.
        scan_id = pop_option(tokens, "id", "").strip()

        # Load, best-effort, only the data this definition's blocks require.
        # Each block degrades on its own when its data is absent, so we bail
        # early only when NOTHING the report needs is available (and give a
        # source-specific nudge). A --id that names an unloadable stored scan is
        # an explicit request, so it still errors out.
        need = _engine.required_data(rdef)
        scan = getattr(self, "_scan_results", None)
        analysis = self._analysis_result
        if "analysis" in need and analysis is None:
            analysis = self._analysis_for_report()
        if "scan" in need and scan_id:
            try:
                scan_dict = self._finder_history.get_scan(scan_id)
            except Exception:
                scan_dict = None
            if not scan_dict:
                console.print(f"[warn]No stored scan matching '{scan_id}' "
                              f"(see 'scan list').[/warn]")
                return
            from lazyhound.finder.scan.scan_cli import _reconstruct_scan_result
            try:
                scan = _reconstruct_scan_result(scan_dict)
            except Exception as e:
                console.print(f"[bad]Could not load scan {scan_id}: {e}[/bad]")
                return
        elif scan_id and "scan" not in need:
            console.print("[warn]--id only applies to reports with a scan block; "
                          "ignoring.[/warn]")

        have = set()
        if analysis:
            have.add("analysis")
        if scan:
            have.add("scan")
        if need and not (need & have):
            if need == {"analysis"}:
                console.print("[warn]No analysis — run 'analyze run' first (or load a "
                              "collection).[/warn]")
            elif need == {"scan"}:
                console.print("[warn]No scan in memory. Run 'scan run' first, or pass "
                              "--id <scan_id> to report on a stored scan "
                              "(see 'scan list').[/warn]")
            else:
                console.print("[warn]No data loaded — run 'analyze run' and/or "
                              "'scan run' first.[/warn]")
            return
        if need - have:
            miss = ", ".join(sorted(need - have))
            console.print(f"[warn]No data for: {miss}; those sections will be "
                          f"skipped.[/warn]")

        domain = self._collection_domain or "report"
        # A scan carries its own target domain; prefer it so the report and
        # filename match the scanned realm.
        if "scan" in need and scan is not None:
            sd = scan.to_dict() if hasattr(scan, "to_dict") else (
                scan if isinstance(scan, dict) else {})
            domain = sd.get("target_domain") or sd.get("domain") or domain
        ext = {"html": "html", "pdf": "pdf", "markdown": "md"}[fmt]
        out = pop_option(tokens, "o", "") or self._default_output_path(
            "reports", f"report_{domain}_{rtype}.{ext}")
        out = self._prompt_export_path(out)
        if not out:
            return

        try:
            # The engine composes the definition's blocks and applies the
            # operator's templates/<name>.md branding (missing template → the
            # generated output is used verbatim, fully backward compatible).
            ctx = _blocks.BlockContext(analysis_result=analysis, scan_result=scan,
                                       domain=domain, style=style)
            tctx = self._report_template_context(rtype, domain, scan, analysis)
            try:
                _tdir = self._project_base() / "templates"
            except Exception:
                _tdir = None            # no project config → built-in layout
            doc = _engine.build_report(rdef, ctx, fmt, templates_dir=_tdir, context=tctx)
            if fmt == "markdown":
                Path(out).write_text(doc, encoding="utf-8")
            elif fmt == "html":
                Path(out).write_text(doc, encoding="utf-8")
            else:  # pdf
                try:
                    from weasyprint import HTML
                except ImportError:
                    console.print("[bad]PDF export needs WeasyPrint — install with "
                                  "'pip install lazyhound[reports]'.[/bad]")
                    return
                HTML(string=doc).write_pdf(out)
            extra = f", style {style}" if fmt != "markdown" else ""
            console.print(f"[ok]Report written: {out}[/ok] "
                          f"[dim]({rtype}, {fmt}{extra})[/dim]")
            if getattr(self, "_capture", None) is not None:
                self._capture.append({
                    "report_path": str(out), "format": fmt, "type": rtype,
                })
        except Exception as e:
            console.print(f"[bad]Failed to write report: {e}[/bad]")

    # ------------------------------------------------------------------
    # Utils submenu
    # ------------------------------------------------------------------

    # All known external tools, grouped by source/install method.
    _TOOLS: list[dict[str, str]] = [
        # -- Python libraries (bundled with pip install) --
        {"name": "ldap3",                "check": "python3 -c 'import ldap3; print(ldap3.__version__)'",           "pkg": "ldap3",       "method": "pip", "cat": "python"},
        {"name": "impacket",             "check": "python3 -c 'import impacket; print(impacket.version.BANNER)'", "pkg": "impacket",    "method": "pip", "cat": "python"},
        {"name": "dnspython",            "check": "python3 -c 'import dns; print(dns.version.version)'",          "pkg": "dnspython",   "method": "pip", "cat": "python"},
        {"name": "pycryptodome",         "check": "python3 -c 'from Crypto import __version__; print(__version__)'","pkg": "pycryptodome","method": "pip","cat": "python"},
        {"name": "Pillow (PIL)",         "check": "python3 -c 'from PIL import Image; print(Image.__version__)'", "pkg": "Pillow",      "method": "pip", "cat": "python"},
        {"name": "rich",                 "check": "python3 -c 'import rich; print(rich.__version__)'",            "pkg": "rich",        "method": "pip", "cat": "python"},
        {"name": "click",                "check": "python3 -c 'import click; print(click.__version__)'",          "pkg": "click",       "method": "pip", "cat": "python"},
        {"name": "PyYAML",               "check": "python3 -c 'import yaml; print(yaml.__version__)'",            "pkg": "pyyaml",      "method": "pip", "cat": "python"},
        {"name": "python-docx",          "check": "python3 -c 'import docx; print(docx.__version__)'",            "pkg": "python-docx", "method": "pip", "cat": "python"},
        {"name": "weasyprint",           "check": "python3 -c 'import weasyprint; print(weasyprint.__version__)'","pkg": "weasyprint",  "method": "pip", "cat": "python"},
        {"name": "markdown",             "check": "python3 -c 'import markdown; print(markdown.__version__)'",    "pkg": "markdown",    "method": "pip", "cat": "python"},
        # -- Impacket CLI tools (installed with impacket) --
        {"name": "impacket-GetUserSPNs", "check": "impacket-GetUserSPNs -h",   "pkg": "impacket", "method": "pip", "cat": "impacket"},
        {"name": "impacket-GetNPUsers",  "check": "impacket-GetNPUsers -h",    "pkg": "impacket", "method": "pip", "cat": "impacket"},
        {"name": "impacket-secretsdump", "check": "impacket-secretsdump -h",   "pkg": "impacket", "method": "pip", "cat": "impacket"},
        {"name": "impacket-findDelegation", "check": "impacket-findDelegation -h", "pkg": "impacket", "method": "pip", "cat": "impacket"},
        {"name": "impacket-getST",       "check": "impacket-getST -h",         "pkg": "impacket", "method": "pip", "cat": "impacket"},
        {"name": "impacket-addcomputer", "check": "impacket-addcomputer -h",   "pkg": "impacket", "method": "pip", "cat": "impacket"},
        {"name": "impacket-rbcd",        "check": "impacket-rbcd -h",          "pkg": "impacket", "method": "pip", "cat": "impacket"},
        {"name": "impacket-rpcdump",     "check": "impacket-rpcdump -h",       "pkg": "impacket", "method": "pip", "cat": "impacket"},
        {"name": "impacket-dacledit",    "check": "impacket-dacledit -h",      "pkg": "impacket", "method": "pip", "cat": "impacket"},
        {"name": "impacket-owneredit",   "check": "impacket-owneredit -h",     "pkg": "impacket", "method": "pip", "cat": "impacket"},
        {"name": "impacket-Get-GPPPassword", "check": "impacket-Get-GPPPassword -h", "pkg": "impacket", "method": "pip", "cat": "impacket"},
        # -- External offensive tools (installed separately) --
        {"name": "certipy",              "check": "certipy -h",                "pkg": "certipy-ad", "method": "pip",  "cat": "external"},
        {"name": "nxc",                  "check": "nxc --version",             "pkg": "netexec",    "method": "pip",  "cat": "external"},
        {"name": "coercer",              "check": "coercer --help",            "pkg": "coercer",    "method": "pip",  "cat": "external"},
        {"name": "bloodhound-python",    "check": "bloodhound-python --help",  "pkg": "bloodhound", "method": "pip",  "cat": "external"},
        {"name": "ldapdomaindump",       "check": "ldapdomaindump --help",     "pkg": "ldapdomaindump", "method": "pip", "cat": "external"},
        {"name": "adidnsdump",           "check": "adidnsdump --help",         "pkg": "adidnsdump", "method": "pip",  "cat": "external"},
        {"name": "pywhisker",            "check": "python3 -c 'import pywhisker'", "pkg": "pywhisker", "method": "pip", "cat": "external"},
        {"name": "enum4linux-ng",        "check": "enum4linux-ng --help",      "pkg": "git+https://github.com/cddmp/enum4linux-ng", "method": "pip", "cat": "external"},
        {"name": "kerbrute",             "check": "kerbrute --help",           "pkg": "kerbrute",   "method": "go",   "cat": "external"},
        {"name": "evil-winrm",           "check": "evil-winrm --help",         "pkg": "evil-winrm", "method": "gem",  "cat": "external"},
        # -- System tools (apt / brew) --
        {"name": "rpcclient",            "check": "rpcclient --version",       "pkg": "smbclient",  "method": "apt",  "cat": "system"},
        {"name": "smbclient",            "check": "smbclient --version",       "pkg": "smbclient",  "method": "apt",  "cat": "system"},
        {"name": "ldapsearch",           "check": "ldapsearch -VV",            "pkg": "ldap-utils", "method": "apt",  "cat": "system"},
        {"name": "dig",                  "check": "dig -v",                    "pkg": "dnsutils",   "method": "apt",  "cat": "system"},
        {"name": "curl",                 "check": "curl --version",            "pkg": "curl",       "method": "apt",  "cat": "system"},
        {"name": "john",                 "check": "john --help",               "pkg": "john",       "method": "apt",  "cat": "system"},
        {"name": "hashcat",              "check": "hashcat --version",         "pkg": "hashcat",    "method": "apt",  "cat": "system"},
        {"name": "xfreerdp",             "check": "xfreerdp --version",        "pkg": "freerdp3-x11","method": "apt", "cat": "system"},
        {"name": "proxychains",          "check": "proxychains4 --help",       "pkg": "proxychains4","method": "apt", "cat": "system"},
    ]

    # ------------------------------------------------------------------
    # Options management
    # ------------------------------------------------------------------

    def _options_defaults(self) -> dict[str, Any]:
        """Shipped connection defaults, the baseline for 'is this set?'."""
        return Config().connection

    def _option_is_set(self, key: str) -> bool:
        """True if *key* has an explicit, non-default value."""
        cur = self._options.get(key, "")
        if cur in (None, ""):
            return False
        return str(cur) != str(self._options_defaults().get(key, ""))

    @staticmethod
    def _mask_option(key: str, val: Any) -> Any:
        if key in ("password", "nthash", "azure_secret") and val not in (None, ""):
            return "********"
        return val

    def _show_options(self, full: bool = False) -> None:
        """Render the options view. Default = only explicitly-set keys; the
        full view shows every settable key with its current/default value."""
        defaults = self._options_defaults()

        if full:
            table = clean_table(title="All Options", show_header=True, header_style="bold")
            table.add_column("Key", width=18)
            table.add_column("Value", min_width=18)
            table.add_column("", style="dim", width=8)
            for group, keys in (("Connection", _CORE_OPTION_KEYS),
                                ("Transport", _TRANSPORT_OPTION_KEYS),
                                ("Entra / Azure", _AZURE_OPTION_KEYS)):
                table.add_row(f"[bold cyan]{group}[/bold cyan]", "", "")
                for key in keys:
                    cur = self._options.get(key, defaults.get(key, ""))
                    marker = "" if self._option_is_set(key) else "default"
                    table.add_row(f"  {key}", str(self._mask_option(key, cur)), marker)
            # Preferences are persisted but aren't connection state (and survive
            # `options clear`); show them so `options all` is a complete view.
            table.add_row("[bold cyan]Preferences[/bold cyan]", "", "")
            theme_val = self._options.get("theme") or _theming.active_theme()
            table.add_row("  theme", str(theme_val),
                          "" if self._options.get("theme") else "default")
            sp_val = self._options.get("scoring_profile") or "balanced"
            table.add_row("  scoring_profile", str(sp_val),
                          "" if self._options.get("scoring_profile") else "default")
            console.print(table)
            console.print("[dim]  options <key>=<value>  set · options <key>=  clear one · "
                          "options clear  reset connection[/dim]")
            return

        # Concise: only explicitly-set connection keys (on-prem then Azure).
        rows = [(k, self._mask_option(k, self._options.get(k)))
                for k in _CORE_OPTION_KEYS + _AZURE_OPTION_KEYS
                if self._option_is_set(k)]
        if not rows:
            console.print("[dim]No options set — all at defaults.  "
                          "'options <key>=<value>' to set · 'options all' to view every setting.[/dim]")
            return
        table = clean_table(title="Options (set)", show_header=True, header_style="bold")
        table.add_column("Key", width=16)
        table.add_column("Value", min_width=18)
        for k, v in rows:
            table.add_row(k, str(v))
        console.print(table)
        hidden = sum(1 for k in (_CORE_OPTION_KEYS + _TRANSPORT_OPTION_KEYS
                                 + _AZURE_OPTION_KEYS)
                     if not self._option_is_set(k))
        console.print(f"[dim]  {hidden} more at defaults · 'options all' to show them · "
                      "'options --help' for every settable key[/dim]")

    def _handle_options(self, args: list[str]) -> None:
        if not args:
            self._show_options(full=False)
            return
        if len(args) == 1 and args[0].lower() in ("all", "advanced", "-a", "--all"):
            self._show_options(full=True)
            return

        # Handle 'options clear'
        if len(args) == 1 and args[0].lower() == "clear":
            # Reset connection keys to their defaults. Identity/credential keys
            # default to empty; transport keys (auth_method, port, ...) reset to
            # their shipped defaults so, e.g., auth_method stays 'ntlm' rather
            # than becoming empty (which would fall back to a SIMPLE bind).
            # dc_fqdn is derived from dc+domain, so it clears too.
            defaults = self._options_defaults()
            conn_keys = (list(_CORE_OPTION_KEYS) + list(_TRANSPORT_OPTION_KEYS)
                         + list(_AZURE_OPTION_KEYS) + ["dc_fqdn"])
            cleared = []
            for key in conn_keys:
                default = defaults.get(key, "")
                if str(self._options.get(key, "")) not in ("", str(default)):
                    cleared.append(key)
                self._options[key] = default
            if cleared:
                console.print(f"[ok]Cleared: {', '.join(sorted(cleared))}[/ok]")
            else:
                console.print("[dim]No connection options to clear.[/dim]")
            self.history.save_options(self._options)
            return

        # Validate every arg up front — if any token is malformed (e.g. a stray
        # 'set'), apply NOTHING. A partial apply that also errors is confusing.
        bad = [a for a in args if "=" not in a]
        if bad:
            console.print(
                f"[bad]Invalid format: {' '.join(bad)} — use key=value "
                f"(e.g. dc=10.0.0.1). No changes made.[/bad]")
            return
        # azure_auth is constrained to the sign-in methods — reject a typo up
        # front so a bad value applies NOTHING (same all-or-nothing contract as
        # the format check) rather than silently falling through to "choose a
        # method" at collection time.
        bad_auth = [a for a in args
                    if a.partition("=")[0].strip().lower() == "azure_auth"
                    and a.partition("=")[2].strip()
                    and a.partition("=")[2].strip().lower() not in _AZURE_AUTH_VALUES]
        if bad_auth:
            console.print(
                f"[bad]azure_auth must be one of: "
                f"{', '.join(_AZURE_AUTH_VALUES)}. No changes made.[/bad]")
            return
        # theme is validated against the known themes up front — a typo applies
        # NOTHING (same all-or-nothing contract) rather than persisting a name
        # that resolves to no theme.
        bad_theme = [a for a in args
                     if a.partition("=")[0].strip().lower() == "theme"
                     and a.partition("=")[2].strip()
                     and a.partition("=")[2].strip() not in _theming.available_themes()]
        if bad_theme:
            console.print(
                f"[bad]theme must be one of: "
                f"{', '.join(_theming.available_themes())}. No changes made.[/bad]")
            return
        # scoring_profile is validated against the known presets up front — a
        # typo applies NOTHING (same all-or-nothing contract) rather than
        # persisting a name that resolves to no profile.
        from lazyhound.finder.finder_models import SCORING_PROFILES
        bad_profile = [a for a in args
                       if a.partition("=")[0].strip().lower() == "scoring_profile"
                       and a.partition("=")[2].strip()
                       and a.partition("=")[2].strip().lower() not in SCORING_PROFILES]
        if bad_profile:
            console.print(
                f"[bad]scoring_profile must be one of: "
                f"{', '.join(SCORING_PROFILES)}. No changes made.[/bad]")
            return

        for arg in args:
            key, _, value = arg.partition("=")
            key = key.strip().lower()
            value = value.strip()
            if key == "azure_auth" and value:
                value = value.lower()

            # Empty value = clear the key
            if not value:
                old = self._options.get(key, "")
                self._options[key] = ""
                # dc_fqdn is derived from dc+domain — invalidate the cache so
                # it re-derives instead of lingering as a stale realm.
                if key in ("dc", "domain"):
                    self._options["dc_fqdn"] = ""
                # Clearing the theme preference reverts the live theme to the
                # default, so the display matches the stored (empty) value.
                if key == "theme":
                    _theming.set_active_theme("classic")
                if old:
                    console.print(f"[ok]{key} cleared[/ok]")
                else:
                    console.print(f"[dim]{key} already empty[/dim]")
                continue

            # Type coercion
            if value.lower() in ("true", "yes"):
                value = True
            elif value.lower() in ("false", "no"):
                value = False
            elif value.isdigit():
                value = int(value)
            self._options[key] = value
            # Changing dc/domain invalidates the derived dc_fqdn cache.
            if key in ("dc", "domain"):
                self._options["dc_fqdn"] = ""
            # theme applies immediately (value was validated above).
            if key == "theme" and value:
                _theming.set_active_theme(value)
            # password, nthash, and ccache are mutually exclusive credentials —
            # only one auth method applies at a time, so setting one clears the
            # other two (matches manual entry).
            _cred_keys = {"password", "nthash", "ccache"}
            if key in _cred_keys:
                others = [k for k in _cred_keys
                          if k != key and self._options.get(k)]
                for k in others:
                    self._options[k] = ""
                if others:
                    labels = {"password": "password", "nthash": "NT hash",
                              "ccache": "ccache"}
                    cleared = ", ".join(labels[k] for k in others)
                    console.print(f"[dim]  ({cleared} cleared — "
                                  f"{labels[key]} takes over)[/dim]")
            # ccache is a file path, not a secret — show it; mask the rest.
            display = ("********" if key in ("password", "nthash", "azure_secret")
                       else value)
            console.print(f"[ok]{key} = {display}[/ok]")
        # Auto-persist options after any change
        self.history.save_options(self._options)

    def _cmd_theme(self, args: list[str]) -> None:
        """Switch or preview the output colour theme.

        theme                 show the active theme and the available ones
        theme <name>          switch to <name> and persist the preference
        theme preview [name]  render a sample in <name> without switching
        """
        # Re-scan themes/ so a file dropped in mid-session is listed/selectable
        # without a restart.
        try:
            _theming.discover_custom_themes(self._project_base())
        except Exception:
            pass
        available = _theming.available_themes()
        if not args:
            active = _theming.active_theme()
            console.print(f"[accent]Active theme:[/accent] {active}")
            console.print("Available: " + ", ".join(
                f"[ok]{n}[/ok]" if n == active else n for n in available))
            console.print("[dim]Switch with  theme <name>  ·  preview with  "
                          "theme preview <name>[/dim]")
            return

        if args[0].lower() == "preview":
            name = args[1] if len(args) > 1 else _theming.active_theme()
            if name not in available:
                console.print(f"[bad]Unknown theme {name!r}. Available: "
                              f"{', '.join(available)}[/bad]")
                return
            self._theme_preview(name)
            return

        name = args[0]
        if not _theming.set_active_theme(name):
            console.print(f"[bad]Unknown theme {name!r}. Available: "
                          f"{', '.join(available)}[/bad]")
            return
        self._options["theme"] = name
        self.history.save_options(self._options)
        console.print(f"[ok]Theme set to {name}.[/ok]")

    def _theme_preview(self, name: str) -> None:
        """Render a labelled sample in *name* without changing the active theme."""
        previous = _theming.active_theme()
        _theming.set_active_theme(name)
        try:
            console.print(f"[accent]Preview — {name}[/accent]")
            console.print("  [sev.critical]CRITICAL[/]  [sev.high]HIGH[/]  "
                          "[sev.medium]MEDIUM[/]  [sev.info]INFO[/]")
            console.print("  [bad]bad[/]  [warn]warn[/]  [ok]ok[/]  "
                          "[accent]accent[/]  [muted]muted[/]")
        finally:
            _theming.set_active_theme(previous)

    def _ask(self, prompt: str, default: str = "", *, flag: str | None = None) -> str:
        """Readline-friendly prompt, with a headless guard.

        rich's ``Prompt.ask`` pre-prints the prompt and then calls a bare
        ``input()``; with GNU readline active (as it is in the shell) the first
        line edit — e.g. a backspace — redraws from column 0 and erases that
        pre-printed prompt. Passing the prompt straight to ``input()`` lets
        readline own it, so it survives editing. Returns *default* on empty
        input; EOFError/KeyboardInterrupt propagate to the caller.

        Headless: never blocks — raises ``HeadlessPromptError`` naming *flag*
        (when the caller supplied one) so a script/agent gets an actionable
        "pass --X" instead of a hang.
        """
        if not getattr(self, "_interactive", True):
            raise HeadlessPromptError(flag=flag)
        suffix = f" [{default}]" if default else ""
        return input(f"{prompt}{suffix}: ").strip() or default

    def _ensure_credentials(self, operation: str = "validate") -> bool:
        """Ensure credentials are available. Prompts operator if not.

        Args:
            operation: What the creds are for — "collect", "scan", "validate",
                       "smb", "ldap", etc. Used to filter compatible identities.

        Returns True if credentials are ready, False if cancelled.
        """
        conn = self._connection_dict()
        has_dc = bool(conn.get("dc"))
        has_domain = bool(conn.get("domain"))
        has_creds = bool(
            conn.get("ccache")
            or (conn.get("username") and (conn.get("password") or conn.get("nthash")))
        )

        # Headless: no operator to prompt. Pull a missing secret from the
        # environment (never argv) before deciding creds are unavailable. A
        # secret already in options wins — env is a fallback, not an override.
        if not has_creds and not getattr(self, "_interactive", True):
            env_pw = os.environ.get("LAZYHOUND_PASSWORD")
            env_hash = os.environ.get("LAZYHOUND_NTHASH")
            if env_pw:
                self._options["password"] = env_pw
                self._options["nthash"] = ""
            elif env_hash:
                self._options["nthash"] = env_hash
                self._options["password"] = ""
            if env_pw or env_hash:
                conn = self._connection_dict()
                has_creds = bool(
                    conn.get("ccache")
                    or (conn.get("username")
                        and (conn.get("password") or conn.get("nthash")))
                )

            # Still no secret, but a human is at the keyboard: prompt for it
            # (hidden). getpass reads /dev/tty directly, so the headless stdin
            # guard does not interfere. A piped/non-tty caller skips this and
            # falls through to the exit-3 below, so automation never hangs. Only
            # the secret is prompted — DC/domain/username belong on the CLI.
            if (not has_creds and getattr(self, "_stdin_is_tty", False)
                    and has_dc and has_domain and conn.get("username")):
                import getpass
                try:
                    pw = getpass.getpass(
                        f"Password for {conn.get('username')}@"
                        f"{conn.get('domain')} (leave blank to cancel): ")
                except (EOFError, KeyboardInterrupt):
                    pw = ""
                if pw:
                    self._options["password"], self._options["nthash"] = pw, ""
                    has_creds = True

        if has_dc and has_domain and has_creds:
            return True

        # Headless: surface what's missing as a clean exit-3 prompt_required,
        # rather than falling through to the interactive credential menu.
        if not getattr(self, "_interactive", True):
            missing = []
            if not has_dc:
                missing.append("set DC (--dc or options dc=…)")
            if not has_domain:
                missing.append("set domain (--domain or options domain=…)")
            if not has_creds:
                missing.append("set $LAZYHOUND_PASSWORD (or $LAZYHOUND_NTHASH, "
                               "or options password=…)")
            raise HeadlessPromptError(
                env="LAZYHOUND_PASSWORD",
                message="credentials required: " + "; ".join(missing))

        console.print("\n[bold yellow]Credentials required for this check.[/bold yellow]\n")

        # Show what's missing
        if not has_dc:
            console.print("  [bad]Missing: DC IP/hostname[/bad]")
        if not has_domain:
            console.print("  [bad]Missing: Domain FQDN[/bad]")
        if not has_creds:
            console.print("  [bad]Missing: Username + password or NT hash[/bad]")
        console.print()

        # Build options list
        options = []
        options.append(("manual", "Enter options manually"))
        options.append(("cancel", "Cancel"))

        for i, (key, desc) in enumerate(options, 1):
            console.print(f"  [bold][{i}][/bold] {desc}")

        console.print()
        choice = self._ask("  Choose", default="1")

        try:
            choice_idx = int(choice) - 1
        except ValueError:
            choice_idx = -1

        if 0 <= choice_idx < len(options):
            chosen_key = options[choice_idx][0]
        else:
            chosen_key = "cancel"

        # -- Manual entry ---------------------------------------------------
        if chosen_key == "manual":
            return self._enter_credentials_manually()

        # -- Cancel ---------------------------------------------------------
        return False

    def _enter_credentials_manually(self) -> bool:
        """Prompt operator for credentials inline."""
        dc = self._ask("  DC IP/hostname", default=str(self._options.get("dc", "")))
        if not dc:
            return False
        self._options["dc"] = dc

        # Domain prompt with '.' autodetect support
        current_domain = str(self._options.get("domain", ""))
        domain = self._prompt_domain(dc, current_domain)
        if not domain:
            console.print("[bad]  Domain is required.[/bad]")
            return False
        self._options["domain"] = domain

        username = self._ask("  Username", default=str(self._options.get("username", "")))
        if not username:
            return False
        self._options["username"] = username

        # If a credential is already set, Enter keeps it; only require entry when
        # none exists. This lets 'manual' fill in just the missing DC/domain
        # without forcing the operator to re-type a credential.
        existing_pw = str(self._options.get("password", ""))
        existing_hash = str(self._options.get("nthash", ""))
        existing_ccache = str(self._options.get("ccache", ""))
        has_existing_cred = bool(existing_pw or existing_hash or existing_ccache)
        cred_prompt = "  Password, NT hash, or Kerberos ccache path"
        if has_existing_cred:
            kind = ("Kerberos ccache" if existing_ccache
                    else "NT hash" if existing_hash else "password")
            cred_prompt += f" (Enter to keep current {kind})"
        cred = self._ask(cred_prompt)

        if not cred:
            if has_existing_cred:
                # Keep the existing credential as-is.
                self.history.save_options(self._options)
                console.print(f"[ok]Credentials set: {username}@{domain}[/ok]")
                return True
            return False

        # Classify the entry: an existing file path is a Kerberos ccache; a
        # 32-hex value (or LM:NT pair) is an NT hash; anything else a password.
        import os as _os
        parts = cred.split(":")
        is_hash = len(parts) in (1, 2) and all(
            len(p) == 32 and all(c in "0123456789abcdefABCDEF" for c in p)
            for p in parts)
        is_ccache = not is_hash and _os.path.isfile(_os.path.expanduser(cred))
        if is_ccache:
            self._options["ccache"] = _os.path.expanduser(cred)
            self._options["nthash"] = ""
            self._options["password"] = ""
        elif is_hash:
            self._options["nthash"] = cred
            self._options["password"] = ""
            self._options["ccache"] = ""
        else:
            self._options["password"] = cred
            self._options["nthash"] = ""
            self._options["ccache"] = ""

        # Save identity for future use (ccache is a file ref, not stored here).
        self.history.save_identity(
            domain=domain,
            username=username,
            password="" if (is_hash or is_ccache) else cred,
            nthash=cred if is_hash else "",
            source="manual",
        )

        self.history.save_options(self._options)
        console.print(f"[ok]Credentials set: {username}@{domain}[/ok]")
        return True

    def _show_connection_settings(self) -> None:
        """Display current connection settings from options."""
        dc = self._options.get("dc", "?")
        domain = self._options.get("domain", "?")
        username = self._options.get("username", "?")
        ccache = str(self._options.get("ccache", "") or "")
        has_hash = bool(self._options.get("nthash"))
        has_pw = bool(self._options.get("password"))
        # A ccache forces Kerberos; an NT hash forces NTLM (pass-the-hash);
        # otherwise fall back to the configured auth_method.
        auth_method = str(self._options.get("auth_method", "") or "").lower()
        if ccache:
            auth = "kerberos (ccache)"
        elif has_hash:
            auth = "ntlm (pass-the-hash)"
        else:
            auth = auth_method or "ntlm"
        if ccache:
            import os as _os
            secret = f"[accent]{_os.path.basename(ccache)} (Kerberos ccache)[/accent]"
        elif has_hash:
            secret = "[accent]******** (NT hash)[/accent]"
        elif has_pw:
            secret = "[accent]******** (password)[/accent]"
        else:
            secret = "[warn]not set[/warn]"
        # Always show auto-detect as the method — the actual negotiation
        # handles the protocol selection silently
        method = "Auto-detect (LDAPS → StartTLS → plaintext)"

        identity = f"{username}@{domain} [dim](from options)[/dim]"

        console.print(
            f"\n[bold]Connection Settings:[/bold]\n"
            f"  Identity: [accent]{identity}[/accent]\n"
            f"  DC:       [accent]{dc}[/accent]\n"
            f"  Domain:   [accent]{domain}[/accent]\n"
            f"  Auth:     [accent]{auth}[/accent]\n"
            f"  Method:   [accent]{method}[/accent]\n"
            f"  Secret:   {secret}"
        )

    def _prompt_ldap_connection(self) -> dict[str, Any] | None:
        """Show connection settings, then prompt: Enter=run, e=edit, Ctrl+C=cancel.

        Returns the LDAP opts dict to proceed, or None if cancelled.
        """
        # Headless: there is no operator to review settings or press Enter.
        # Proceed with the current options, equivalent to the interactive Enter
        # branch (accept settings, auto-negotiate the transport).
        if not getattr(self, "_interactive", True):
            self._show_connection_settings()
            try:
                port = int(self._options.get("port", 389) or 389)
            except (ValueError, TypeError):
                port = 389
            return {
                "port": port,
                "use_ssl": False,
                "use_start_tls": False,
                "auth_method": str(self._options.get("auth_method", "simple")).lower(),
                "auto_negotiate": True,
            }

        while True:
            self._show_connection_settings()

            current_auth = str(self._options.get("auth_method", "simple")).lower()
            try:
                current_port = int(self._options.get("port", 389) or 389)
            except (ValueError, TypeError):
                current_port = 389

            console.print(
                "\n  [bold][Enter][/bold] run  ·  [bold]e[/bold] edit  ·  "
                "[bold]Ctrl+C[/bold] cancel"
            )
            try:
                choice = input("  > ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                console.print("\n[warn]Cancelled.[/warn]")
                return None

            if choice in ("e", "edit"):
                console.print(
                    "\n[bold]Edit settings:[/bold] [dim]type key=value to set · "
                    "'done' or Enter to finish · Ctrl+C to cancel[/dim]"
                )
                self._handle_options([])  # show current options table
                console.print()
                while True:
                    try:
                        line = input("  options (Enter = done)> ").strip()
                    except (EOFError, KeyboardInterrupt):
                        console.print()
                        break
                    if not line or line.lower() in ("done", "back", "b", "exit", "q"):
                        break
                    self._handle_options(line.split())
                self.history.save_options(self._options)
                console.print("[dim]  Settings saved.[/dim]")
                continue  # re-show settings + prompt

            if choice == "":
                return {
                    "port": current_port,
                    "use_ssl": False,
                    "use_start_tls": False,
                    "auth_method": current_auth,
                    "auto_negotiate": True,
                }

            console.print(
                f"  [dim]Unrecognized: {choice!r} — Enter to run, e to edit, "
                f"Ctrl+C to cancel[/dim]"
            )

    def _auto_detect_domain(self, dc: str) -> str:
        """Try to auto-detect domain FQDN from DC via LDAP RootDSE query."""
        try:
            import ldap3
            server = ldap3.Server(dc, get_info=ldap3.DSA)
            conn = ldap3.Connection(server, auto_bind=True)
            if server.info and server.info.other:
                default_nc = server.info.other.get("defaultNamingContext", [None])[0]
                # Convert DN to FQDN: DC=corp,DC=local → corp.local
                if default_nc:
                    parts = [p.split("=")[1] for p in default_nc.split(",") if p.startswith("DC=")]
                    if parts:
                        return ".".join(parts)
            conn.unbind()
        except Exception:
            pass
        return ""

    def _prompt_domain(self, dc: str, current_domain: str) -> str:
        """Interactive domain prompt with autodetect support.

        Shows current value (if any), allows '.' for autodetect, Enter to
        accept, or typing a new value — loops until confirmed.
        """
        domain = current_domain
        while True:
            if domain:
                hint = f"  Domain (Enter to accept '{domain}', '.' to auto-detect, or type new)"
            else:
                hint = "  Domain (enter '.' to auto-detect from DC, or type domain)"
            try:
                answer = self._ask(hint)
            except (EOFError, KeyboardInterrupt):
                console.print()
                return domain or ""

            if answer == "":
                # Accept current value
                if domain:
                    return domain
                # Nothing set yet — nudge
                console.print("  [warn]No domain set. Enter a domain or '.' to auto-detect.[/warn]")
                continue
            elif answer == ".":
                if not dc:
                    console.print("  [bad]Cannot auto-detect: no DC host set. Set with: options dc=<host>[/bad]")
                    continue
                console.print(f"  [dim]Auto-detecting domain from {dc}...[/dim]")
                detected = self._auto_detect_domain(dc)
                if detected:
                    domain = detected
                    console.print(f"  [ok]Detected: {domain}[/ok]")
                    # Auto-accept the discovered domain — no confirm re-prompt.
                    return domain
                else:
                    console.print("  [bad]Auto-detection failed. Enter the domain manually.[/bad]")
                    continue
            else:
                domain = answer
                return domain

    def _default_output_path(self, subdir: str, filename: str) -> str:
        """Default output location for reports/exports: <base_dir>/<subdir>/<file>.

        Reports default to ./reports and exports to ./exports (relative to the
        project base_dir, or the cwd when no config is loaded). Creates the
        directory. Used only when the operator did not pass an explicit -o path.
        """
        base_dir = "."
        cfg = getattr(self, "config", None)
        if cfg is not None:
            try:
                base_dir = cfg.paths.get("base_dir", ".") or "."
            except Exception:
                base_dir = "."
        base = Path(base_dir).expanduser()
        # A relative base_dir must be pinned to a fixed location, otherwise it
        # tracks whatever directory the process happens to be in.
        if not base.is_absolute():
            base = base.resolve()
        d = base / subdir
        try:
            d.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass
        return str(d / filename)

    def _prompt_export_path(self, default_path: str) -> str | None:
        """Prompt the user to confirm or change an export file path.

        Shows the default path and lets the operator press Enter to accept
        or type a new path.  Returns the chosen path, or None if cancelled.
        """
        resolved = str(Path(default_path).resolve())
        # Headless: accept the (already-resolved, possibly -o supplied) default
        # without prompting.
        if not getattr(self, "_interactive", True):
            return resolved
        try:
            answer = input(
                f"\n  Export to: {resolved}\n"
                f"  Press Enter to confirm, type a new path, or 'c' to cancel: "
            ).strip()
        except (EOFError, KeyboardInterrupt):
            console.print()
            return None
        if answer.lower() in ("c", "cancel"):
            console.print("[warn]Export cancelled.[/warn]")
            return None
        # Return the resolved absolute path so callers' "Exported to: …" shows
        # the full path + filename (matching the prompt above).
        if answer:
            return str(Path(answer).resolve())
        return resolved

    def _option_bool(self, key: str, default: bool) -> bool:
        """Read a boolean shell option, robustly.

        The option setter coerces ``true``/``false`` to real bools, but a
        persisted-options round-trip can hand the value back as a string
        (``"false"`` is truthy), so coerce defensively rather than trust the
        stored type. An absent key returns *default*.
        """
        v = (getattr(self, "_options", None) or {}).get(key, default)
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() not in ("false", "no", "0", "off", "")
        return bool(v)

    def _connection_dict(self) -> dict[str, str]:
        """Build a string-valued connection dict for template interpolation.

        Adds shell-safe password quoting for command templates.
        """
        import shlex
        d = {k: str(v) for k, v in self._options.items() if v}
        # The `if v` filter above drops falsy values (unset/empty), but a
        # transport flag explicitly set to False (e.g. validate_cert=False) is
        # a meaningful choice, not "unset". Re-add those as lowercase strings so
        # the incremental collectors (sccm/mssql/adcs) that consume this dict
        # honor them exactly as the main collect-run path does.
        for k in _TRANSPORT_OPTION_KEYS:
            if self._options.get(k) is False:
                d[k] = "false"
        # Auto-derive base_dn from domain if not explicitly set
        if not d.get("base_dn") and d.get("domain"):
            d["base_dn"] = ",".join(f"DC={p}" for p in d["domain"].split("."))
        # Default target_host to dc if not set
        if not d.get("target_host") and d.get("dc"):
            d["target_host"] = d["dc"]
        # Auto-derive dc_fqdn from dc + domain if not explicitly set
        if not d.get("dc_fqdn") and d.get("dc") and d.get("domain"):
            d["dc_fqdn"] = self._resolve_dc_fqdn(d["dc"], d["domain"])
        # Kerberos SPNs are host-based (ldap/<fqdn>, cifs/<fqdn>), so a ccache
        # bind must target the DC by FQDN, not IP. Prefer the resolved FQDN, and
        # make sure krb5 can locate the KDC for the realm.
        if d.get("ccache"):
            kdc = d.get("dc")  # raw DC IP/host, before the FQDN override below
            if d.get("dc_fqdn"):
                d["dc"] = d["dc_fqdn"]
            elif d.get("dc"):
                console.print(
                    "[warn]Kerberos needs the DC FQDN (for the SPN); could not "
                    "resolve one from "
                    f"{d['dc']}. Set 'options dc=<dc-fqdn>'.[/warn]")
            if d.get("domain") and kdc:
                self._ensure_krb5_config(d["domain"], kdc)
        return d

    def _effective_auth_label(self, auth_method: str) -> str:
        """Human label for the auth actually used: a ccache means Kerberos and
        an nthash means pass-the-hash, regardless of the stored auth_method."""
        if self._options.get("ccache"):
            return "kerberos"
        if self._options.get("nthash"):
            return "ntlm (pass-the-hash)"
        return auth_method or "ntlm"

    def _ensure_krb5_config(self, realm: str, kdc: str) -> None:
        """Point krb5 at the target realm's KDC when using a ccache.

        GSSAPI needs to reach the KDC to obtain a service ticket for the LDAP
        SPN — a valid TGT alone is not enough. When the operator has not set
        KRB5_CONFIG themselves, generate a minimal config in the project folder
        mapping the realm to the DC and export KRB5_CONFIG (this overrides
        /etc/krb5.conf without touching system files). Idempotent per session.
        """
        if os.environ.get("KRB5_CONFIG") and not getattr(self, "_krb5_generated", False):
            return  # respect an explicit operator-provided KRB5_CONFIG
        realm_up = realm.upper()
        realm_lo = realm.lower()
        content = (
            "[libdefaults]\n"
            f"    default_realm = {realm_up}\n"
            "    dns_lookup_kdc = false\n"
            "    dns_lookup_realm = false\n"
            "    rdns = false\n\n"
            "[realms]\n"
            f"    {realm_up} = {{\n"
            f"        kdc = {kdc}\n"
            f"        admin_server = {kdc}\n"
            "    }\n\n"
            "[domain_realm]\n"
            f"    .{realm_lo} = {realm_up}\n"
            f"    {realm_lo} = {realm_up}\n"
        )
        try:
            path = self._project_base() / "krb5.conf"
            if not (path.exists() and path.read_text() == content):
                path.write_text(content)
                console.print(f"[dim]  Generated krb5.conf for {realm_up} "
                              f"(kdc {kdc}) → {path}[/dim]")
            os.environ["KRB5_CONFIG"] = str(path)
            self._krb5_generated = True
        except OSError as exc:
            console.print(f"[warn]Could not write krb5.conf: {exc}. "
                          f"Set KRB5_CONFIG or /etc/krb5.conf manually.[/warn]")

    def _resolve_dc_fqdn(self, dc_ip: str, domain: str) -> str:
        """Resolve the DC IP to an FQDN, prompting the operator if needed.

        1. Try reverse DNS on the DC IP.
        2. If that fails, try common DC names (DC01.<domain>, etc.).
        3. If nothing resolves, prompt the operator for the FQDN.
        4. If the chosen FQDN doesn't resolve, offer to add a /etc/hosts entry.

        The result is cached in self._options['dc_fqdn'] so this only runs once.
        """
        import socket
        import subprocess

        # Already cached?
        cached = str(self._options.get("dc_fqdn", "")).strip()
        if cached:
            return cached

        fqdn = ""

        # 1. Try reverse DNS
        try:
            hostname, _, _ = socket.gethostbyaddr(dc_ip)
            if "." in hostname:
                fqdn = hostname
            elif domain:
                fqdn = f"{hostname}.{domain}"
        except (socket.herror, socket.gaierror):
            pass

        # 2. Try common DC naming conventions
        if not fqdn:
            for prefix in ["DC01", "DC1", "DC", "WIN-DC", "AD01", "AD1"]:
                candidate = f"{prefix}.{domain}"
                try:
                    socket.gethostbyname(candidate)
                    fqdn = candidate
                    break
                except socket.gaierror:
                    continue

        # 3. Prompt operator (interactive only — headless never blocks on stdin)
        if fqdn:
            console.print(f"  [dim]DC FQDN resolved: {fqdn}[/dim]")
            if getattr(self, "_interactive", True):
                answer = _timed_prompt(f"DC FQDN [{fqdn}]", default=fqdn)
                fqdn = answer or fqdn
        elif getattr(self, "_interactive", True):
            console.print(f"  [warn]Could not resolve FQDN for DC {dc_ip}[/warn]")
            try:
                fqdn = input(f"  Enter DC FQDN (e.g. DC01.{domain}): ").strip()
            except (EOFError, KeyboardInterrupt):
                fqdn = f"DC01.{domain}"
            if not fqdn:
                fqdn = f"DC01.{domain}"
        # Headless with nothing auto-resolved: leave fqdn empty. Only a Kerberos
        # (ccache) bind needs the FQDN for its SPN, and _connection_dict already
        # warns in that case; NTLM/simple binds connect to the DC host directly.

        # 4. Check if the FQDN resolves — if not, offer to add hosts entry
        # (interactive only — the /etc/hosts prompt must not block a script).
        if getattr(self, "_interactive", True) and fqdn:
            try:
                socket.gethostbyname(fqdn)
            except socket.gaierror:
                console.print(f"  [warn]{fqdn} does not resolve in DNS.[/warn]")
                add_hosts = _timed_prompt(
                    f"Add '{dc_ip} {fqdn}' to /etc/hosts? [y]es / [n]o",
                    default="y",
                ).lower()
                if add_hosts in ("y", "yes", ""):
                    try:
                        # Check if entry already exists
                        with open("/etc/hosts", "r") as f:
                            hosts_content = f.read()
                        if fqdn not in hosts_content:
                            entry = f"{dc_ip} {fqdn}\n"
                            console.print(f"  [dim]Adding: {dc_ip} {fqdn}[/dim]")
                            subprocess.run(
                                ["sudo", "tee", "-a", "/etc/hosts"],
                                input=entry.encode(),
                                stdout=subprocess.DEVNULL,
                                check=True,
                            )
                            console.print(f"  [ok]Added {fqdn} → {dc_ip} to /etc/hosts[/ok]")
                        else:
                            console.print(f"  [dim]{fqdn} already in /etc/hosts[/dim]")
                    except Exception as e:
                        console.print(f"  [bad]Failed to update /etc/hosts: {e}[/bad]")

        # Cache it
        self._options["dc_fqdn"] = fqdn
        return fqdn

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _show_menu_help(self, commands: list[tuple[str, str, str]], title: str,
                        groups: list[tuple[str, list[str]]] | None = None,
                        show_args: bool = True, hint: str | None = None,
                        subtrees: dict[str, list[tuple[str, str, str]]] | None = None
                        ) -> None:
        from rich.console import Group

        # A real table keeps columns aligned no matter how long an arg-hint is:
        # an over-long hint wraps *within* its column instead of shoving the
        # description column out of line. Cells are Text() so bracketed hints
        # (e.g. "[key=value ...]") render literally, not as Rich markup.
        table = clean_table(show_header=False, expand=False)
        table.add_column("cmd", style="bold", no_wrap=True)
        if show_args:
            table.add_column("args", overflow="fold", max_width=40)
        table.add_column("desc", overflow="fold")

        def _name_cell(name: str, indent: int = 2) -> Text:
            return Text(f"{' ' * indent}{name}", style="bold")

        def _add(entry: tuple[str, str, str], indent: int = 2) -> None:
            name, args_hint, desc = entry
            if show_args:
                table.add_row(_name_cell(name, indent), Text(args_hint), Text(desc))
            else:
                table.add_row(_name_cell(name, indent), Text(desc))

        def _add_subtree(name: str) -> None:
            for sn, _sa, sd in (subtrees.get(name) if subtrees else None) or []:
                # subtrees are only used by the no-args (main) view
                table.add_row(_name_cell(sn, indent=6), Text(sd))

        def _header(text: str) -> None:
            cell = Text.from_markup(f"[bold cyan]{text}[/bold cyan]")
            table.add_row(cell, Text(""), Text("")) if show_args else \
                table.add_row(cell, Text(""))

        def _spacer() -> None:
            table.add_row("", "", "") if show_args else table.add_row("", "")

        if groups:
            by_name = {c[0]: c for c in commands}
            used: set[str] = set()
            for i, (header, names) in enumerate(groups):
                if i:
                    _spacer()
                _header(header)
                for n in names:
                    if n in by_name:
                        _add(by_name[n])
                        _add_subtree(n)
                        used.add(n)
            leftover = [c for c in commands if c[0] not in used]
            if leftover:
                _spacer()
                _header("General")
                for c in leftover:
                    _add(c)
                    _add_subtree(c[0])
        else:
            for c in commands:
                _add(c)
                _add_subtree(c[0])

        body: list = []
        if hint:
            body.append(Text(hint, style="dim"))
            body.append(Text(""))
        body.append(table)

        console.print(clean_panel(
            Group(*body),
            title=f"[bold cyan]{title}[/bold cyan]",
            border_style="cyan",
        ))

    def _init_readline(self) -> None:
        try:
            if self._history_path.exists():
                readline.read_history_file(str(self._history_path))
        except Exception:
            pass
        readline.set_history_length(5000)
        readline.set_completer(self._completer)
        readline.set_completer_delims(" \t\n")
        self._saved_termios = None
        # Support both GNU readline and libedit (macOS). The flat menu has no
        # submenu navigation, so the old Ctrl+B/Ctrl+S shortcuts are gone.
        if "libedit" in (readline.__doc__ or ""):
            readline.parse_and_bind("bind ^I rl_complete")
        else:
            readline.parse_and_bind("tab: complete")

    def _save_readline(self) -> None:
        # Restore terminal flow-control settings changed in _init_readline.
        if getattr(self, "_saved_termios", None) is not None:
            try:
                import termios
                termios.tcsetattr(sys.stdin.fileno(), termios.TCSANOW,
                                  self._saved_termios)
            except Exception:
                pass
        try:
            readline.write_history_file(str(self._history_path))
        except Exception:
            pass

    def _completer(self, text: str, state: int) -> str | None:
        try:
            if state == 0:
                line = readline.get_line_buffer().lstrip()
                parts = line.split()
                first_word = len(parts) <= 1 and not line.endswith(" ")
                if first_word:
                    pool = sorted(WORKFLOW_VERBS | GLOBAL_CMDS)
                    self._completion_matches = [c for c in pool if c.startswith(text)]
                else:
                    verb, _ = _resolve_prefix(parts[0].lower(), WORKFLOW_VERBS)
                    on_second = ((len(parts) == 1 and line.endswith(" ")) or
                                 (len(parts) == 2 and not line.endswith(" ")))
                    if verb and on_second and VERB_SUBCOMMANDS.get(verb):
                        subs = sorted(VERB_SUBCOMMANDS[verb])
                        self._completion_matches = [s for s in subs if s.startswith(text)]
                    elif verb:
                        sub = parts[1].lower() if len(parts) >= 2 else ""
                        self._completion_matches = self._complete_arguments(verb, sub, text)
                    else:
                        self._completion_matches = []
            return self._completion_matches[state] if state < len(self._completion_matches) else None
        except Exception:
            return None

    def _complete_arguments(self, verb: str, sub: str, text: str) -> list[str]:
        """Complete flag values / IDs for a verb's arguments. ``sub`` is the
        subcommand token (or a flag/empty when the bare verb runs)."""
        completions: list[str] = []
        line = readline.get_line_buffer().lstrip()
        parts = line.split()
        is_run = sub == "run"                        # 'run' flag completion
        prev = (parts[-1] if parts else "") if line.endswith(" ") else (
            parts[-2] if len(parts) >= 2 else "")

        if verb == "report":
            if prev == "--type":
                completions = ["analyze", "scan"]
            elif prev == "--format":
                completions = ["html", "pdf", "markdown"]
            elif prev == "--style":
                completions = ["1", "2", "3", "4", "5"]
            elif text.startswith("-"):
                completions = ["--type", "--format", "--style", "-o"]

        elif verb == "collect":
            if sub in ("load", "delete"):
                try:
                    ids = [c.collection_id for c in self._finder_history.list_collections()]
                    completions = [i for i in ids if i.startswith(text)]
                except Exception:
                    pass
            elif sub in ("import", "azure"):
                completions = self._complete_filepath(text)

        elif verb == "scan":
            if sub in ("show", "delete", "export", "diff"):
                try:
                    ids = [s.scan_id for s in self._finder_history.list_scans()]
                    main_scans = self.history.list_scans()
                    ids.extend(s.get("scan_id", "") for s in main_scans if s.get("scan_id"))
                    completions = [i for i in ids if i.startswith(text)]
                except Exception:
                    pass
            elif is_run:
                flags = ["--category", "--check", "--exclude", "--no-collection"]
                completions = [f for f in flags if f.startswith(text)]

        elif verb == "search":
            if self._collection_data and sub in (
                "info", "members", "memberof", "acl", "who-can", "spns",
            ):
                try:
                    if not getattr(self, "_query_index", None):
                        from lazyhound.finder.collect.analyzer import CollectionIndex
                        self._query_index = CollectionIndex(self._collection_data)
                    idx = self._query_index
                    names = sorted(idx._by_name.keys()) if hasattr(idx, "_by_name") else []
                    completions = [n for n in names if n.lower().startswith(text.lower())][:20]
                except Exception:
                    pass

        elif verb == "analyze":
            if sub == "paths":
                if prev == "--category":
                    from lazyhound.finder.collect.analyzer import Category
                    completions = [c.slug for c in Category if c.slug.startswith(text.lower())]
                elif prev == "--severity":
                    completions = [s for s in ["critical", "high", "medium", "low", "info"]
                                   if s.startswith(text.lower())]
                elif text.startswith("-") or text == "":
                    flags = ["--category", "--severity", "--top", "--show", "--show-inherited"]
                    completions = [f for f in flags if f.startswith(text)]
            elif sub == "export":
                if prev == "--format":
                    completions = [f for f in ["json", "csv", "ascii", "mermaid", "dot", "svg", "png"]
                                   if f.startswith(text.lower())]
                elif prev == "--type":
                    from lazyhound.finder.reports.visualize.extract import KINDS
                    completions = [k for k in KINDS if k.startswith(text.lower())]
                elif prev == "-o":
                    completions = self._complete_filepath(text)
                elif text.startswith("-") or text == "":
                    completions = [f for f in ["--format", "--type", "--from", "--to", "-o"]
                                   if f.startswith(text)]
            elif is_run:
                if prev == "--category":
                    from lazyhound.finder.collect.analyzer import _CHECK_CATEGORIES
                    tags = sorted(set(_CHECK_CATEGORIES.values()))
                    completions = [t for t in tags if t.startswith(text.lower())]
                elif text.startswith("-") or text == "":
                    flags = ["--category", "--checks", "--exclude", "--owned", "--notier0",
                             "--prune", "--aggregate", "--noexpand", "--expand-cap"]
                    completions = [f for f in flags if f.startswith(text)]

        if not completions and text.startswith("-"):
            completions = [f for f in ["--help"] if f.startswith(text)]
        return completions

    @staticmethod
    def _complete_filepath(text: str) -> list[str]:
        """Basic file path completion."""
        import glob
        if not text:
            text = "./"
        pattern = text + "*"
        matches = glob.glob(pattern)
        result = []
        for m in matches:
            if os.path.isdir(m):
                result.append(m + "/")
            else:
                result.append(m)
        return result
