"""Declarative report definitions: drop-in ``reports/*.yml`` composed of blocks.

Mirrors ``theming.py``'s custom-theme discovery: built-ins ship packaged; a
project file named like a built-in shadows it; malformed files are skipped with
a warning and never raise. A definition lists ordered ``sections`` (each a block
name plus optional title/options); the engine (``engine.py``) renders them.

The built-in section lists here are filled in Task 5; Task 3 keys every built-in
so discovery, resolution, validation and scaffolding are exercisable.
"""
from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class ReportDef:
    name: str
    label: str
    description: str = ""
    format: str | None = None
    style: int | None = None
    sections: list[dict] = field(default_factory=list)


BUILTIN_REPORT_DEFS: dict[str, ReportDef] = {
    "analyze": ReportDef("analyze", "Active Directory Attack-Path Assessment",
                         sections=[{"block": "analyze"}]),
    "scan": ReportDef("scan", "Active Directory Security Assessment",
                      sections=[{"block": "scan_report"}]),
    "heatmap": ReportDef("heatmap", "MITRE ATT&CK Coverage Heatmap",
                         sections=[{"block": "heatmap"}]),
    "dashboard": ReportDef("dashboard", "Executive Risk Dashboard",
                           sections=[{"block": "dashboard"}]),
    "graph": ReportDef("graph", "Attack-Path Graph",
                       sections=[{"block": "graph"}]),
    "killchain": ReportDef("killchain", "Kill-Chain Analysis",
                           sections=[{"block": "killchain"}]),
    "radar": ReportDef("radar", "Findings Coverage Radar",
                       sections=[{"block": "radar"}]),
    "target": ReportDef("target", "Tier-Zero Exposure Rings",
                        sections=[{"block": "tier_zero_exposure"}]),
    "leaderboard": ReportDef("leaderboard", "Top Risks Leaderboard",
                             sections=[{"block": "leaderboard"}]),
}

# Discovered project definitions, keyed by name. Shadows built-ins.
_custom_defs: dict[str, ReportDef] = {}


def _warn(msg: str) -> None:
    print(f"[reports] {msg}", file=sys.stderr)


def _load_def(path: Path) -> "ReportDef | None":
    """Parse one ``reports/*.yml``; warn+None if unusable. Never raises."""
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:  # malformed YAML
        _warn(f"skipping {path.name}: not valid YAML ({exc.__class__.__name__})")
        return None
    if not isinstance(raw, dict):
        _warn(f"skipping {path.name}: expected a mapping")
        return None
    sections = raw.get("sections", [])
    if not isinstance(sections, list):
        _warn(f"skipping {path.name}: 'sections' must be a list")
        return None
    norm: list[dict] = []
    for sec in sections:
        if isinstance(sec, str):
            norm.append({"block": sec})
        elif isinstance(sec, dict) and sec.get("block"):
            norm.append(dict(sec))
        else:
            _warn(f"{path.name}: skipping malformed section {sec!r}")

    style = raw.get("style")
    try:
        style = int(style) if style is not None else None
    except (TypeError, ValueError):
        _warn(f"{path.name}: bad style {style!r}, ignoring")
        style = None
    fmt = raw.get("format")
    fmt = str(fmt).lower() if fmt else None

    name = path.stem
    return ReportDef(
        name=name,
        label=str(raw.get("label") or name),
        description=str(raw.get("description") or ""),
        format=fmt,
        style=style,
        sections=norm,
    )


def discover_report_defs(project_dir) -> list[str]:
    """(Re)scan ``<project_dir>/reports/*.yml`` and register each definition.

    Replaces any previously discovered set (a deleted file drops out). A project
    definition named like a built-in shadows it. Returns the names found.
    """
    _custom_defs.clear()
    reports_dir = Path(project_dir).expanduser() / "reports"
    if not reports_dir.is_dir():
        return []
    found: list[str] = []
    for path in sorted(reports_dir.glob("*.yml")):
        rdef = _load_def(path)
        if rdef is None:
            continue
        _custom_defs[rdef.name] = rdef
        found.append(rdef.name)
    return found


def _resolve_def(name: str) -> "ReportDef | None":
    """A discovered project definition shadows the built-in of the same name."""
    return _custom_defs.get(name) or BUILTIN_REPORT_DEFS.get(name)


def available_report_types() -> list[str]:
    """Built-ins (in order) then any project-only types — the single source
    for ``--type`` validation, the report menu and help."""
    names = list(BUILTIN_REPORT_DEFS)
    for n in _custom_defs:
        if n not in names:
            names.append(n)
    return names


_SCAFFOLD_HEADER = (
    "# LazyHound report definition — edit freely; a project copy shadows the "
    "built-in.\n"
    "# A report is an ordered list of blocks. Set its look with 'style' here or\n"
    "# the matching templates/<name>.md branding; the terminal theme never\n"
    "# affects reports.\n"
    "# Blocks: prose summary severity_chart findings_matrix findings_table\n"
    "#         attack_paths heatmap radar tier_zero_exposure killchain graph\n"
    "#         leaderboard scan_report\n\n"
)


def _def_to_yaml(rdef: ReportDef) -> str:
    data: dict = {"label": rdef.label}
    if rdef.description:
        data["description"] = rdef.description
    if rdef.format:
        data["format"] = rdef.format
    if rdef.style is not None:
        data["style"] = rdef.style
    data["sections"] = rdef.sections
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)


def scaffold_report_defs(reports_dir) -> list[Path]:
    """Create ``reports/`` and drop one file per built-in (skip existing).

    Mirrors ``theming.scaffold_themes``. Returns the files written.
    """
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name, rdef in BUILTIN_REPORT_DEFS.items():
        path = reports_dir / f"{name}.yml"
        if not path.exists():
            path.write_text(_SCAFFOLD_HEADER + _def_to_yaml(rdef), encoding="utf-8")
            written.append(path)
    return written
