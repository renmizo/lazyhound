"""Report block registry: composable fragment renderers for report definitions.

A block renderer takes a :class:`BlockContext` and a validated ``params`` dict
and returns an HTML or Markdown *fragment* — never a whole ``<html>`` document,
because the engine owns the page scaffold. Each block declares the data it
requires (``{"analysis"}``, ``{"scan"}`` or neither) so the engine loads only
what a definition needs and degrades (never crashes) when the data is absent.

Blocks reuse the existing AnalysisResult-based builders' helpers rather than
duplicate their logic; the builder modules stay unmodified.
"""
from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Any, Callable

from lazyhound.finder.reports.html_unified_report import _SEV_COLOR, _SEV_ORDER, _e
from lazyhound.finder.reports import svg
from lazyhound.finder.reports.findings_report import generate_findings_report
from lazyhound.finder.collect.analyzer import Category
from lazyhound.finder.reports.attackpaths_report import (
    _collect, _severity_dist_html, _severity_matrix, _TTPS, _MATRIX_SEV,
    _sev, _rank, _labeled_chain_html,
    build_attackpaths_html, build_attackpaths_markdown)
from lazyhound.finder.reports.heatmap_report import (
    build_heatmap_html, build_heatmap_markdown)
from lazyhound.finder.reports.radar_report import (
    build_radar_html, build_radar_markdown)
from lazyhound.finder.reports.target_report import (
    build_target_html, build_target_markdown)
from lazyhound.finder.reports.killchain_report import (
    build_killchain_html, build_killchain_markdown)
from lazyhound.finder.reports.graph_report import (
    build_graph_html, build_graph_markdown)
from lazyhound.finder.reports.leaderboard_report import (
    build_leaderboard_html, build_leaderboard_markdown)
from lazyhound.finder.reports.html_report import HTMLReport
from lazyhound.finder.reports.markdown_report import MarkdownReport


@dataclass
class BlockContext:
    """Every data source a block might need, loaded once by the engine."""
    analysis_result: Any = None
    scan_result: Any = None
    domain: str = ""
    style: int = 1


RenderFn = Callable[["BlockContext", dict, str], str]


@dataclass
class Block:
    name: str
    requires: frozenset  # subset of {"analysis", "scan"}
    render: RenderFn
    # A self-contained block renders a whole report document (its own
    # <html>/header/footer). The engine passes a single such section through
    # verbatim rather than wrapping it in the shared scaffold.
    self_contained: bool = False


BLOCKS: dict[str, Block] = {}


def register(name: str, requires, self_contained: bool = False
             ) -> Callable[[RenderFn], RenderFn]:
    def deco(fn: RenderFn) -> RenderFn:
        BLOCKS[name] = Block(name=name, requires=frozenset(requires),
                             render=fn, self_contained=self_contained)
        return fn
    return deco


def get_block(name: str) -> "Block | None":
    return BLOCKS.get(name)


def _warn(msg: str) -> None:
    print(f"[reports] {msg}", file=sys.stderr)


def _nothing(fmt: str, label: str) -> str:
    _warn(f"no data for block '{label}'")
    if fmt == "markdown":
        return f"_{label}: nothing to show_"
    return f"<p class='muted'>{_e(label)}: nothing to show.</p>"


def _full_builder(ctx: "BlockContext", fmt: str, label: str,
                  html_fn, md_fn) -> str:
    """Render a whole-report builder verbatim (self-contained document)."""
    r = ctx.analysis_result
    if r is None:
        return _nothing(fmt, label)
    if fmt == "markdown":
        return md_fn(r, ctx.domain)
    return html_fn(r, ctx.domain, ctx.style)


# --- prose -----------------------------------------------------------------

@register("prose", frozenset())
def _prose(ctx: BlockContext, params: dict, fmt: str) -> str:
    text = str(params.get("text", "") or "")
    if not text:
        return ""
    if fmt == "markdown":
        return text
    return f"<div class='prose'><p>{_e(text)}</p></div>"


# --- summary tiles ---------------------------------------------------------

def _kpis(rep: dict) -> list[tuple[str, int]]:
    sev = rep["severity_breakdown"]
    paths = rep.get("attack_paths", [])
    return [("Attack paths to Tier Zero", len(paths)),
            ("Critical findings", sev.get("critical", 0)),
            ("ATT&CK Techniques", len(rep.get("category_breakdown", {}))),
            ("Principals reaching Tier Zero", len({p["from"] for p in paths}))]


@register("summary", {"analysis"})
def _summary(ctx: BlockContext, params: dict, fmt: str) -> str:
    r = ctx.analysis_result
    if r is None:
        return _nothing(fmt, "summary")
    rep = generate_findings_report(r)
    kpis = _kpis(rep)
    if fmt == "markdown":
        lines = [f"**Grade: {rep['grade']}** · {rep['total_actionable']} actionable "
                 "findings", "", "| KPI | Value |", "|---|---|"]
        lines += [f"| {lbl} | {n} |" for lbl, n in kpis]
        return "\n".join(lines)
    o = ["<div class='kpis'>"]
    for lbl, n in kpis:
        o.append(f"<div class='kpi'><div class='num'>{n}</div>"
                 f"<div class='lbl'>{_e(lbl)}</div></div>")
    o.append("</div>")
    return "".join(o)


# --- severity chart --------------------------------------------------------

@register("severity_chart", {"analysis"})
def _severity_chart(ctx: BlockContext, params: dict, fmt: str) -> str:
    r = ctx.analysis_result
    if r is None:
        return _nothing(fmt, "severity chart")
    rep = generate_findings_report(r)
    sev = rep["severity_breakdown"]
    if fmt == "markdown":
        lines = ["| Severity | Count |", "|---|---|"]
        for s in _SEV_ORDER:
            if sev.get(s):
                lines.append(f"| {s.capitalize()} | {sev[s]} |")
        return "\n".join(lines)
    if str(params.get("style", "bar")) == "donut":
        segs = [(sev.get(s, 0), _SEV_COLOR.get(s, "#888"), s)
                for s in ("critical", "high", "medium", "info")]
        return ("<div class='viz'><h3>Severity distribution</h3>"
                f"{svg.donut(segs, center_label=str(rep['total_actionable']))}</div>")
    return _severity_dist_html(list(r.actionable or []))


# --- findings matrix -------------------------------------------------------

def _ordered_tech(tech: dict) -> list:
    return sorted(tech, key=lambda c: (min(_rank(_sev(f)) for f in tech[c]),
                                        -len(tech[c])))


@register("findings_matrix", {"analysis"})
def _findings_matrix(ctx: BlockContext, params: dict, fmt: str) -> str:
    r = ctx.analysis_result
    if r is None:
        return _nothing(fmt, "findings matrix")
    _findings, _paths, tech = _collect(r)
    ordered = _ordered_tech(tech)
    mat = _severity_matrix(tech)
    if fmt == "markdown":
        if not ordered:
            return "_No technique-mapped findings._"
        head = ["Finding Type", "TTP"] + [s.capitalize() for s in _MATRIX_SEV] + ["Total"]
        lines = ["| " + " | ".join(head) + " |",
                 "|" + "---|" * len(head)]
        for cat in ordered:
            row = mat[cat]
            cells = [cat.value, _TTPS[cat].tid] + [str(row[s]) for s in _MATRIX_SEV] \
                + [str(len(tech[cat]))]
            lines.append("| " + " | ".join(cells) + " |")
        return "\n".join(lines)
    if not ordered:
        return "<h2>Findings Matrix</h2><p class='muted'>No technique-mapped findings.</p>"
    o = ["<h2>Findings Matrix</h2><table><thead><tr><th>Finding Type</th><th>TTP</th>",
         "".join(f"<th class='n'>{s.capitalize()}</th>" for s in _MATRIX_SEV),
         "<th class='n'>Total</th></tr></thead><tbody>"]
    for cat in ordered:
        t = _TTPS[cat]
        row = mat[cat]
        cells = []
        for s in _MATRIX_SEV:
            if row[s]:
                cells.append(f"<td class='n'><span class='pill' style='background:"
                             f"{_SEV_COLOR.get(s, '#8b93a7')}'>{row[s]}</span></td>")
            else:
                cells.append("<td class='n muted'>·</td>")
        o.append(f"<tr><td>{_e(cat.value)}</td>"
                 f"<td><a class='ttp-badge' href='{t.url}'>{_e(t.tid)}</a></td>"
                 f"{''.join(cells)}<td class='n'>{len(tech[cat])}</td></tr>")
    o.append("</tbody></table>")
    return "".join(o)


# --- findings table (filterable) -------------------------------------------

@register("findings_table", {"analysis"})
def _findings_table(ctx: BlockContext, params: dict, fmt: str) -> str:
    r = ctx.analysis_result
    if r is None:
        return _nothing(fmt, "findings table")
    findings = list(r.actionable or [])

    sev_min = params.get("severity")
    if sev_min:
        key = str(sev_min).lower()
        if key in _SEV_ORDER:
            cutoff = _SEV_ORDER.index(key)
            findings = [f for f in findings
                        if _sev(f) in _SEV_ORDER and _SEV_ORDER.index(_sev(f)) <= cutoff]
        else:
            _warn(f"findings_table: unknown severity '{sev_min}', ignoring")

    cat = params.get("category")
    if cat:
        key = str(cat).lower()
        findings = [f for f in findings
                    if f.category.value.lower() == key or f.category.name.lower() == key]

    try:
        limit = int(params.get("limit", 0) or 0)
    except (TypeError, ValueError):
        limit = 0
        _warn(f"findings_table: bad limit '{params.get('limit')}', ignoring")
    if limit > 0:
        findings = findings[:limit]

    if fmt == "markdown":
        if not findings:
            return "_No findings match._"
        lines = ["| Severity | Principal | Target | Finding |", "|---|---|---|---|"]
        for f in findings:
            lines.append(f"| {_sev(f)} | {f.principal_name} | {f.target_name} "
                         f"| {f.category.value} |")
        return "\n".join(lines)
    if not findings:
        return "<p class='muted'>No findings match.</p>"
    o = ["<table class='findings'><thead><tr><th>Severity</th><th>Principal</th>"
         "<th>Target</th><th>Finding</th></tr></thead><tbody>"]
    for f in findings:
        o.append(f"<tr><td><span class='badge' style='background:"
                 f"{_SEV_COLOR.get(_sev(f), '#8b93a7')}'>{_e(_sev(f))}</span></td>"
                 f"<td>{_e(f.principal_name)}</td><td>{_e(f.target_name)}</td>"
                 f"<td>{_e(f.category.value)}</td></tr>")
    o.append("</tbody></table>")
    return "".join(o)


# --- attack paths (sub-section) --------------------------------------------

@register("attack_paths", {"analysis"})
def _attack_paths(ctx: BlockContext, params: dict, fmt: str) -> str:
    r = ctx.analysis_result
    if r is None:
        return _nothing(fmt, "attack paths")
    paths = [f for f in (r.actionable or []) if f.category == Category.SHORTEST_PATH]
    try:
        limit = int(params.get("limit", 100) or 100)
    except (TypeError, ValueError):
        limit = 100
        _warn(f"attack_paths: bad limit '{params.get('limit')}', ignoring")
    paths = sorted(paths, key=lambda x: x.details.get("depth", 99))[:limit]
    if fmt == "markdown":
        if not paths:
            return "_No shortest paths to Tier Zero found._"
        lines = ["### Attack Paths to Tier Zero", ""]
        for p in paths:
            names = p.details.get("path_names", []) or [p.principal_name, p.target_name]
            lines.append("- " + " → ".join(names))
        return "\n".join(lines)
    if not paths:
        return ("<h2>Attack Paths to Tier Zero</h2>"
                "<p class='muted'>No shortest paths to Tier Zero found.</p>")
    o = ["<h2>Attack Paths to Tier Zero</h2>"]
    for p in paths:
        names = p.details.get("path_names", []) or [p.principal_name, p.target_name]
        edges = p.details.get("path_edges", [])
        chain = _labeled_chain_html(names, edges)
        o.append(f"<div class='pathcard'><div class='chain'>{chain}</div>"
                 f"<div class='muted' style='font-size:.8rem'>"
                 f"{_e(p.details.get('depth', ''))} hop(s) → {_e(p.target_name)}</div></div>")
    return "".join(o)


# --- whole-report blocks (self-contained; one builder each) ----------------
# These render a complete report document and are meant to be used as a
# definition's sole section (the built-ins). The engine passes a single
# self-contained section through verbatim, so built-in output is unchanged.

@register("analyze", {"analysis"}, self_contained=True)
def _analyze(ctx: BlockContext, params: dict, fmt: str) -> str:
    return _full_builder(ctx, fmt, "attack-path report",
                         build_attackpaths_html, build_attackpaths_markdown)


@register("dashboard", {"analysis"}, self_contained=True)
def _dashboard(ctx: BlockContext, params: dict, fmt: str) -> str:
    from lazyhound.finder.reports.dashboard_report import (
        build_dashboard_html, build_dashboard_markdown)
    return _full_builder(ctx, fmt, "dashboard",
                         build_dashboard_html, build_dashboard_markdown)


@register("heatmap", {"analysis"}, self_contained=True)
def _heatmap(ctx: BlockContext, params: dict, fmt: str) -> str:
    return _full_builder(ctx, fmt, "heatmap", build_heatmap_html, build_heatmap_markdown)


@register("radar", {"analysis"}, self_contained=True)
def _radar(ctx: BlockContext, params: dict, fmt: str) -> str:
    return _full_builder(ctx, fmt, "radar", build_radar_html, build_radar_markdown)


@register("tier_zero_exposure", {"analysis"}, self_contained=True)
def _tier_zero(ctx: BlockContext, params: dict, fmt: str) -> str:
    return _full_builder(ctx, fmt, "tier-zero exposure",
                         build_target_html, build_target_markdown)


@register("killchain", {"analysis"}, self_contained=True)
def _killchain(ctx: BlockContext, params: dict, fmt: str) -> str:
    return _full_builder(ctx, fmt, "kill-chain",
                         build_killchain_html, build_killchain_markdown)


@register("graph", {"analysis"}, self_contained=True)
def _graph(ctx: BlockContext, params: dict, fmt: str) -> str:
    return _full_builder(ctx, fmt, "graph", build_graph_html, build_graph_markdown)


@register("leaderboard", {"analysis"}, self_contained=True)
def _leaderboard(ctx: BlockContext, params: dict, fmt: str) -> str:
    return _full_builder(ctx, fmt, "leaderboard",
                         build_leaderboard_html, build_leaderboard_markdown)


@register("scan_report", {"scan"}, self_contained=True)
def _scan_report(ctx: BlockContext, params: dict, fmt: str) -> str:
    s = ctx.scan_result
    if s is None:
        return _nothing(fmt, "scan report")
    if fmt == "markdown":
        return MarkdownReport.to_string(s)
    return HTMLReport.to_string(s)
