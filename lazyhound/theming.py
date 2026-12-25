"""Output theming — the single source of terminal styling.

A *theme* is a map from a fixed set of semantic **roles** (``bad``, ``ok``,
``accent``, severities, …) to Rich style strings. All LazyHound output prints
through the one shared :data:`console` defined here, so switching the active
theme reskins the whole UI at once. ``classic`` reproduces the look LazyHound
shipped before themes existed and is the default, so users who never pick a
theme see no change.

Built-in themes live in code (so they exist even with no project folder, e.g.
first run / headless). Custom themes are drop-in ``themes/*.yml`` files, loaded
by :func:`discover_custom_themes` (Task 2). This module imports nothing heavy —
severity styling is resolved from the enum's *name*, not by importing it — so it
is safe to import very early (the banner path uses it).
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml
from rich.console import Console
from rich.style import Style
from rich.theme import Theme

# The role contract. Every theme (built-in or custom) supplies a Rich style
# string for each. Dotted names are valid Rich theme keys (Rich uses them too).
ROLES: tuple[str, ...] = (
    "banner",        # ASCII splash (static path)
    "title",         # bold section / category headings
    "header",        # table column headers
    "accent",        # keys / highlights / emphasis
    "ok",            # success / safe / enforced
    "warn",          # warning / non-fatal
    "bad",           # error / dangerous / not-enforced
    "info",          # informational
    "muted",         # secondary / de-emphasis
    "sev.critical",
    "sev.high",
    "sev.medium",
    "sev.info",
)

BUILTIN_THEMES: dict[str, dict[str, str]] = {
    # Classic — the look LazyHound shipped before themes. Pinned byte-for-byte to
    # today's literals so the default appearance never changes.
    "classic": {
        "banner": "bold cyan",
        "title": "bold bright_white",
        "header": "grey62",
        "accent": "cyan",
        "ok": "green",
        "warn": "yellow",
        "bad": "red",
        "info": "blue",
        "muted": "dim",
        "sev.critical": "bold red",
        "sev.high": "bold orange3",
        "sev.medium": "yellow1",
        "sev.info": "blue",
    },
    # Synthwave — neon on dark.
    "synthwave": {
        "banner": "bold magenta",
        "title": "bold bright_magenta",
        "header": "magenta",
        "accent": "bright_cyan",
        "ok": "spring_green2",
        "warn": "gold1",
        "bad": "bright_red",
        "info": "bright_cyan",
        "muted": "grey50",
        "sev.critical": "bold magenta",
        "sev.high": "bold orange1",
        "sev.medium": "gold1",
        "sev.info": "bright_cyan",
    },
    # Matrix — phosphor-green monochrome; severity by intensity + bold (the text
    # label is the real cue here, by design).
    "matrix": {
        "banner": "bold green",
        "title": "bold bright_green",
        "header": "green",
        "accent": "bright_green",
        "ok": "green",
        "warn": "bright_green",
        "bad": "bold bright_green",
        "info": "green3",
        "muted": "dark_green",
        "sev.critical": "bold bright_green",
        "sev.high": "bright_green",
        "sev.medium": "green",
        "sev.info": "dark_green",
    },
    # Daybreak — tuned for a light terminal background.
    "daybreak": {
        "banner": "bold blue",
        "title": "bold black",
        "header": "grey37",
        "accent": "blue",
        "ok": "green4",
        "warn": "dark_orange3",
        "bad": "red3",
        "info": "blue3",
        "muted": "grey42",
        "sev.critical": "bold red3",
        "sev.high": "dark_orange3",
        "sev.medium": "yellow4",
        "sev.info": "blue3",
    },
}

_DEFAULT_THEME = "classic"

# Custom themes discovered from a project's themes/ folder (Task 2). A custom
# name shadows a built-in of the same name.
_custom_themes: dict[str, dict[str, str]] = {}

_active_name = _DEFAULT_THEME
_active_map: dict[str, str] = dict(BUILTIN_THEMES[_DEFAULT_THEME])


def _compile_theme(role_map: dict[str, str]) -> Theme:
    """Compile a role map into a Rich Theme (only the known ROLES are used)."""
    return Theme({role: role_map.get(role, "") for role in ROLES})


# The one shared console the whole app prints through.
console = Console(theme=_compile_theme(_active_map))
_theme_pushed = False


def _resolve_map(name: str) -> dict[str, str] | None:
    """Return the full role map for *name* (custom shadows built-in), or None."""
    if name in _custom_themes:
        return _custom_themes[name]
    if name in BUILTIN_THEMES:
        return dict(BUILTIN_THEMES[name])
    return None


def set_active_theme(name: str) -> bool:
    """Activate the named theme on the shared console. Returns False and changes
    nothing if the name is unknown."""
    global _active_name, _active_map, _theme_pushed
    role_map = _resolve_map(name)
    if role_map is None:
        return False
    _active_name = name
    _active_map = role_map
    if _theme_pushed:
        console.pop_theme()
    console.push_theme(_compile_theme(role_map))
    _theme_pushed = True
    return True


def active_theme() -> str:
    """Name of the currently active theme."""
    return _active_name


def available_themes() -> list[str]:
    """Built-in theme names plus any discovered custom themes (no duplicates)."""
    names = list(BUILTIN_THEMES)
    for name in _custom_themes:
        if name not in names:
            names.append(name)
    return names


def role_style(role: str) -> str:
    """Rich style string for a semantic role in the active theme ('' if none)."""
    return _active_map.get(role, "")


def severity_style(sev) -> str:
    """Rich style string for a Severity enum member in the active theme.

    Resolved from the member's name (``CRITICAL`` -> ``sev.critical``) so this
    module needn't import the Severity enum.
    """
    return role_style(f"sev.{sev.name.lower()}")


# ---------------------------------------------------------------------------
# Custom themes — drop-in themes/*.yml, loaded from a project folder.
# ---------------------------------------------------------------------------

def _warn(msg: str) -> None:
    """One-line, non-fatal warning to stderr (never raises into the REPL)."""
    print(f"[theme] {msg}", file=sys.stderr)


def _load_custom_map(path: Path) -> dict[str, str] | None:
    """Parse one themes/*.yml into a full role map merged onto Classic.

    Returns None (and warns) if the file isn't a usable role->style mapping.
    Unknown role keys are dropped with a warning; a role whose value isn't a
    valid Rich style keeps Classic's value, with a warning. Never raises.
    """
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:  # malformed YAML
        _warn(f"skipping {path.name}: not valid YAML ({exc.__class__.__name__})")
        return None
    if not isinstance(raw, dict):
        _warn(f"skipping {path.name}: expected a role->style mapping")
        return None
    merged = dict(BUILTIN_THEMES["classic"])
    for key, value in raw.items():
        if key not in ROLES:
            _warn(f"{path.name}: ignoring unknown role {key!r}")
            continue
        try:
            Style.parse(str(value))
        except Exception:
            _warn(f"{path.name}: role {key!r} has invalid style "
                  f"{value!r}; using default")
            continue
        merged[key] = str(value)
    return merged


def discover_custom_themes(project_dir) -> list[str]:
    """(Re)scan ``<project_dir>/themes/*.yml`` and register each as a theme.

    Replaces any previously discovered set (so a deleted file drops out). A
    custom theme named like a built-in shadows it. Returns the names found.
    """
    _custom_themes.clear()
    themes_dir = Path(project_dir).expanduser() / "themes"
    if not themes_dir.is_dir():
        return []
    found: list[str] = []
    for path in sorted(themes_dir.glob("*.yml")):
        role_map = _load_custom_map(path)
        if role_map is None:
            continue
        _custom_themes[path.stem] = role_map
        found.append(path.stem)
    return found


_EXAMPLE_THEME = """\
# Custom LazyHound theme — rename this file and run:  options theme=<filename>
# Maps semantic roles to Rich style strings. Omit any role to inherit the
# default (Classic) value; unknown roles are ignored.
# Roles: banner title header accent ok warn bad info muted
#        sev.critical sev.high sev.medium sev.info
accent: bright_cyan
bad: bright_red
warn: gold1
ok: spring_green2
"""


def scaffold_themes(themes_dir) -> list[Path]:
    """Create the project's ``themes/`` folder and drop a sample theme.

    Mirrors ``scaffold_templates``. Returns the files written (empty if the
    sample already exists).
    """
    themes_dir = Path(themes_dir)
    themes_dir.mkdir(parents=True, exist_ok=True)
    example = themes_dir / "example.yml"
    written: list[Path] = []
    if not example.exists():
        example.write_text(_EXAMPLE_THEME, encoding="utf-8")
        written.append(example)
    return written
