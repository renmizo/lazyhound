"""Headless (non-interactive) execution of LazyHound workflow commands.

A single :func:`run_headless` entry point builds the interactive shell in
non-interactive mode, performs the REPL's setup minus the input loop, resolves
and loads the target collection, feeds one command line to the shell's existing
``_dispatch`` router, and returns a documented exit code. No command logic is
reimplemented.

Exit codes:
    0  success
    1  usage / argument error (produced by the Click layer)
    2  runtime error (connection failed, collection missing, parse error)
    3  a prompt was required but unavailable in non-interactive mode
    4  --fail-on threshold met (implemented in a later task)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from lazyhound.config import Config
from lazyhound.headless_errors import HeadlessPromptError

# Verbs whose handler needs a loaded collection to do anything useful.
_NEEDS_COLLECTION = {"analyze", "scan", "report", "search"}

# Verbs that emit a structured --json result in this release.
_SUPPORTS_JSON = {"analyze", "scan", "report", "search", "collect"}

_SECRET_FLAGS = ("--password", "--nthash")


def _redact_secret_tokens(tokens: list[str]) -> list[str]:
    """Mask the value of any ``--password``/``--nthash`` token for display.

    Handles both the ``--password x`` (space) and ``--password=x`` forms. Used
    only to build the human/JSON ``command`` label — never the dispatched argv.
    """
    out: list[str] = []
    mask_next = False
    for tok in tokens:
        if mask_next:
            out.append("***")
            mask_next = False
            continue
        head = tok.split("=", 1)[0]
        if head in _SECRET_FLAGS:
            if "=" in tok:
                out.append(f"{head}=***")
            else:
                out.append(tok)
                mask_next = True   # the following token is the secret value
        else:
            out.append(tok)
    return out


def _json_data_for(verb: str, shell) -> dict:
    """Build the ``data`` object for a --json result from the shell's state."""
    if verb == "scan":
        res = getattr(shell, "_scan_results", None)
        if res is None:
            return {"findings": []}
        return res.to_dict() if hasattr(res, "to_dict") else dict(res)
    if verb == "analyze":
        res = getattr(shell, "_analysis_result", None)
        findings = res.actionable if res is not None else []  # property, not a method
        return {"findings": [f.to_dict() for f in findings]}
    if verb == "report":
        cap = getattr(shell, "_capture", None) or []
        return cap[0] if cap else {}
    if verb == "search":
        return {"subcommand": getattr(shell, "_last_query_cmd", None),
                "rows": list(getattr(shell, "_capture", None) or [])}
    if verb == "collect":
        # Manifest of the active collection — what a collect command leaves
        # loaded (run/import/azure/load all end here), so an agent can confirm
        # what happened and grab the id for the next --collection call.
        data = getattr(shell, "_collection_data", None) or {}
        objects = data.get("objects", [])
        meta = data.get("meta", {})
        counts: dict[str, int] = {}
        for o in objects:
            oc = o.get("object_class", "unknown")
            counts[oc] = counts.get(oc, 0) + 1
        return {
            "collection_id": getattr(shell, "_collection_id", None),
            "method": meta.get("collection_method"),
            "domain": meta.get("domain") or getattr(shell, "_collection_domain", None),
            "total": meta.get("object_count", len(objects)),
            "counts_by_type": counts,
        }
    return {}


def _emit(obj: dict, stream) -> None:
    """Write one JSON object to the machine channel (the real stdout)."""
    print(json.dumps(obj, default=str), file=stream)


def _fail_on_tripped(verb: str, shell, fail_on: str | None) -> bool:
    """True if a finding at or above the *fail_on* severity was produced.

    Severity ordering: ``Severity.sort_order`` is 0 (critical) .. 4 (info), so a
    finding is "at least as severe" as the threshold when its sort_order is <=
    the threshold's. Only scan/analyze produce gradable findings.
    """
    if not fail_on or verb not in ("scan", "analyze"):
        return False

    from lazyhound.finder.finder_models import Severity

    orders: list[int] = []
    if verb == "analyze":
        res = getattr(shell, "_analysis_result", None)
        if res is not None:
            # Analyze findings carry the analyzer module's own Severity enum
            # (no sort_order); normalize through finder_models.Severity by value.
            orders = [Severity(f.severity.value).sort_order for f in res.actionable]
    else:  # scan
        res = getattr(shell, "_scan_results", None)
        if res is not None:
            d = res.to_dict() if hasattr(res, "to_dict") else dict(res)
            for cr in d.get("check_results", []):
                for f in cr.get("findings", []):
                    try:
                        orders.append(Severity(f["severity"]).sort_order)
                    except (KeyError, ValueError):
                        continue

    if not orders:
        return False
    return min(orders) <= Severity(fail_on).sort_order


def _resolve_collection(shell, collection: str | None) -> str | None:
    """Target collection id (see :func:`_resolve_collection_verbose`)."""
    return _resolve_collection_verbose(shell, collection)[0]


def _resolve_collection_verbose(shell, collection: str | None) -> tuple[str | None, str]:
    """Target collection id plus a short reason for how it was chosen.

    Resolution order: explicit flag > a *valid* active pointer > the most
    recently collected collection (preferring the configured domain) > None.

    The active-collection pointer goes stale easily — it survives collection
    deletes and domain switches — so it is honoured only when the collection it
    names still exists and, when a domain is configured, belongs to that domain.
    Otherwise the resolver falls back to the newest collection for the
    configured domain, then the newest overall, so a bare command never
    silently operates on a stale or wrong-realm collection.

    The reason string makes headless provenance explicit: one of
    ``"explicit --collection"``, ``"active-collection pointer"``,
    ``"newest for domain <d>"``, or ``"newest collection"``. When nothing
    resolves the reason is empty.
    """
    if collection:
        return collection, "explicit --collection"

    finder = getattr(shell, "_finder_history", None)
    opts = getattr(shell, "_options", None)
    configured = (opts.get("domain") or "").strip() if isinstance(opts, dict) else ""

    pointer = ""
    if getattr(shell, "history", None) is not None:
        pointer = shell.history.get_state("active_collection", "") or ""

    if finder is None:
        return (pointer, "active-collection pointer") if pointer else (None, "")

    def _domain_eq(a: str, b: str) -> bool:
        return (a or "").strip().lower() == (b or "").strip().lower()

    # Honour the pointer only when it still resolves and either no domain is
    # configured (original contract) or its domain matches the configured one.
    if pointer:
        summary = next(
            (c for c in finder.list_collections(limit=100000)
             if c.collection_id == pointer),
            None,
        )
        if summary is not None and (not configured
                                    or _domain_eq(summary.domain, configured)):
            return pointer, "active-collection pointer"

    # Fall back: newest for the configured domain, else newest overall.
    if configured:
        dom_recent = finder.list_collections(domain=configured, limit=1)
        if dom_recent:
            return dom_recent[0].collection_id, f"newest for domain {configured}"
    recent = finder.list_collections(limit=1)  # newest first (collected_at DESC)
    if recent:
        return recent[0].collection_id, "newest collection"
    return (pointer, "active-collection pointer") if pointer else (None, "")


def _build_shell(project: str | None, config: str | None, theme: str | None = None):
    """Load config from the project/config path and build a headless shell.

    *theme* (from --theme) is applied as an override during _restore_state, so
    it wins over the persisted preference instead of being clobbered by it.
    """
    from lazyhound.shell import InteractiveShell

    cfg_path: str | Path | None = config
    if cfg_path is None and project:
        cfg_path = Path(project) / "lazyhound.yml"
    cfg = Config.load(path=cfg_path)
    shell = InteractiveShell(config=cfg, interactive=False)
    # Same setup run() performs, minus banner / readline / the REPL loop.
    shell._ensure_project()
    shell._open_storage()
    # Set the override before restore so a valid --theme survives, and custom
    # themes resolve against the now-known project dir.
    shell._theme_override = theme
    shell._restore_state()
    return shell


def run_headless(
    verb: str,
    argv: list[str],
    *,
    project: str | None = None,
    config: str | None = None,
    collection: str | None = None,
    json_out: bool = False,
    fail_on: str | None = None,
    quiet: bool = False,
    theme: str | None = None,
) -> int:
    """Run one workflow command non-interactively and return an exit code."""
    # cmd_label is echoed back on every emitted object (incl. --json stdout), so
    # mask any secret a caller put on argv before it reaches a captured channel.
    # The real command dispatched below uses the unredacted argv, not cmd_label.
    # A bare top-level help flag is a request for the main menu.
    if verb in ("--help", "-h", "-?") and not argv:
        verb, argv = "help", []
    cmd_label = " ".join(_redact_secret_tokens([verb, *argv]))
    # The real stdout (captured before any redirect) is the machine channel.
    out_stream = sys.stdout

    # --json is only meaningful for the commands that serialize a result.
    if json_out and verb not in _SUPPORTS_JSON:
        _emit({"status": "error", "command": cmd_label,
               "error": {"code": "json_unsupported",
                         "message": f"--json is not supported for '{verb}' in this release"}},
              out_stream)
        return 1

    def _fail(code: str, message: str, rc: int) -> int:
        if json_out:
            _emit({"status": "error", "command": cmd_label,
                   "error": {"code": code, "message": message}}, out_stream)
        else:
            print(message, file=sys.stderr)
        return rc

    # Validate the command resolves to something runnable before doing any work.
    # Runnable headless: a workflow subcommand (kind "sub"); any help request
    # (kind "help" — help, ?, ??, <verb> --help); and the state-setting globals
    # options/domain/version. Everything else — an unknown/ambiguous command or
    # an interactive-only global like exit/quit — is a usage error (not a false
    # success), so a script or agent that typos gets a non-zero code.
    from lazyhound.shell import parse_command
    _HEADLESS_GLOBALS = {"options", "domain", "version"}
    parsed = parse_command(cmd_label)
    # parse_command collapses a bare verb, an unknown subcommand, AND an explicit
    # '<verb> --help' all into kind "help" (it drops the trailing tokens). So a
    # help request counts as runnable only when the raw argv actually asks for
    # help — top-level help/?/??  (verb is None), '<verb> --help/-h', or
    # '<verb> help'. A bare verb or typo'd subcommand stays a usage error.
    explicit_help = parsed.kind == "help" and (
        parsed.verb is None
        or "--help" in argv or "-h" in argv
        or (bool(argv) and argv[0].lower() in ("help", "?")))
    runnable = parsed.kind == "sub" or explicit_help or (
        parsed.kind == "global" and parsed.verb in _HEADLESS_GLOBALS)
    if not runnable:
        if parsed.kind == "global" and parsed.verb in ("exit", "quit"):
            msg = f"'{parsed.verb}' is interactive-only"
        elif parsed.message:
            msg = parsed.message
        elif argv:
            msg = f"Unknown {verb} subcommand: {' '.join(argv)}"
        else:
            msg = f"'{verb}' needs a subcommand — run 'lazyhound commands' to list them"
        return _fail("usage", msg, 1)

    shell = None
    # In --json mode, redirect ALL human output (every Rich console, whatever
    # module owns it, plus bare print()) to stderr so stdout stays JSON-only.
    stdout_redirected = False
    if json_out:
        sys.stdout = sys.stderr
        stdout_redirected = True
    try:
        shell = _build_shell(project, config, theme)
        # A --theme that didn't resolve (unknown name or bad custom file) leaves
        # the active theme unchanged — report it as a hard error (strict).
        if theme:
            from lazyhound import theming
            if theming.active_theme() != theme:
                return _fail(
                    "unknown_theme",
                    f"unknown theme {theme!r}; choose one of: "
                    f"{', '.join(theming.available_themes())}", 1)

        # Resolve + load the collection the command needs. Help requests (incl.
        # '<verb> <sub> --help'), globals, and non-sub kinds need no data — so a
        # bare 'help' or 'analyze paths --help' prints instantly without loading
        # a collection (and never fails for lack of one).
        wants_help = "--help" in argv or "-h" in argv
        needs_data = parsed.kind == "sub" and not wants_help
        collection_source = ""
        if needs_data:
            cid, collection_source = _resolve_collection_verbose(shell, collection)
        else:
            cid = None
        if cid:
            # An explicit --collection may be a unique id prefix. Resolve it to
            # an exact id here so an ambiguous prefix is reported as such (a
            # usage error) instead of _collect_load printing the match list and
            # headless then emitting a misleading "No such collection". A
            # fallback-resolved cid is already an exact id, so this is a no-op
            # for it; a prefix matching nothing falls through unchanged and
            # still surfaces below as "No such collection".
            if collection:
                finder = getattr(shell, "_finder_history", None)
                try:
                    matches = finder.match_collection_ids(cid) if finder else []
                except Exception:
                    matches = []
                if len(matches) == 1:
                    cid = matches[0]
                elif len(matches) > 1:
                    preview = ", ".join(matches[:8])
                    more = "" if len(matches) <= 8 else \
                        f" (+{len(matches) - 8} more)"
                    return _fail(
                        "ambiguous_collection",
                        f"Ambiguous collection id '{collection}' matches "
                        f"{len(matches)} collections: {preview}{more}", 1)
            shell._collect_load([cid])
            if not shell._collection_data:
                return _fail("no_collection", f"No such collection: {cid}", 2)
            # State which collection was used and why, on stderr so the --json
            # stdout channel stays a single clean object. --quiet suppresses it.
            if not quiet:
                print(f"Using collection {cid} ({collection_source})",
                      file=sys.stderr)
        elif needs_data and verb in _NEEDS_COLLECTION:
            return _fail("no_collection",
                         "No active collection; run collect or pass --collection", 2)

        # Enable the capture sink for commands whose success we verify or
        # serialize (report writes one entry on a successful write; search
        # rows are serialized in --json).
        if json_out or verb in ("report", "search"):
            shell._capture = []

        line = " ".join([verb, *argv])
        with shell._guard_stdin():
            shell._dispatch(line)

        # Persist the active-collection pointer when collect changed it.
        if verb == "collect" and shell._collection_id:
            shell.history.save_state("active_collection", shell._collection_id)

        # A report handler catches its own write/dependency failures and only
        # prints — so an empty capture means nothing was written. Surface that
        # as a runtime error instead of a false ok (must precede the ok emit so
        # we never write two JSON objects to stdout).
        if verb == "report" and not getattr(shell, "_capture", None):
            return _fail("runtime", "Report was not generated (no output written)", 2)

        if json_out:
            _emit({"status": "ok", "command": cmd_label,
                   "collection": shell._collection_id or cid,
                   "collection_source": collection_source,
                   "data": _json_data_for(verb, shell)}, out_stream)

        # --fail-on gate: output is already produced; only the code changes.
        if _fail_on_tripped(verb, shell, fail_on):
            return 4
        return 0

    except HeadlessPromptError as e:
        return _fail("prompt_required", str(e), 3)
    except SystemExit as e:  # a prompt helper may abort with SystemExit(130)
        if e.code in (130, None):
            return _fail("prompt_required", "Interactive input required", 3)
        return _fail("runtime", f"Exited with code {e.code}", 2)
    except Exception as e:  # noqa: BLE001 — headless boundary: never leak a traceback
        return _fail("runtime", f"Error: {e}", 2)
    finally:
        if stdout_redirected:
            sys.stdout = out_stream
        if shell is not None:
            # Do NOT call shell._persist_state() here: it would save_options()
            # on every headless run, persisting Shape B's ephemeral connection
            # flags. Persistence is the 'options' command's own job (it saves
            # inline), so Shape A still persists and Shape B stays ephemeral.
            for store in (getattr(shell, "history", None),
                          getattr(shell, "_finder_history", None)):
                try:
                    if store is not None:
                        store.close()
                except Exception:
                    pass
