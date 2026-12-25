"""Ingest ConfigManBearPig (SpecterOps) OpenGraph output into LazyHound's
shared SCCM plane, and delegate the embedded MSSQL block to the MSSQL plane.

ConfigManBearPig emits a BloodHound OpenGraph as a **multi-file** zip
(``ad_nodes/edges``, ``mssql_nodes/edges``, ``sccm_nodes/edges``), UTF-8 with
BOM. Nodes and edges live in separate entries, and — critically — ``SCCM_*``
edges are spread across the ``sccm_edges`` AND ``ad_edges`` files, so this
module **routes every node/edge by its ``kind`` prefix, never by filename**.

- ``SCCM_*`` nodes/edges populate the first-class ``sccm_site/collection/
  security_role/admin_user/client_device`` objects and the normalized
  ``{edge_type, source_id, target_id, properties}`` edges the native SCCM
  collector also produces (ids collide by construction).
- ``MSSQL_*`` nodes/edges (the SCCM site database) are merged into one
  ``{nodes, edges}`` graph and handed to ``mssql_ingestor.parse_opengraph``,
  so the SCCM↔MSSQL keystone (site DB → site takeover) composes through the
  already-built MSSQL plane. CMBP's ``MSSQL_``-prefixed coerce/relay kind is
  normalized to the bare kind the MSSQL ingestor expects.
- Endpoint ids are canonicalized with the MSSQL ingestor's ``_canon_id``
  (SCCM node ids — site code, ``<id>@<site>``, ``GUID:...`` — are kept
  verbatim; bare and ``DOMAIN-``-prefixed AD SIDs collapse to the bare SID).
- Offline only (no DNS); tolerant of missing nodes/edges/fields/odd kinds.
"""
from __future__ import annotations

import io
import json
import zipfile

from . import mssql_ingestor
from .mssql_ingestor import _canon_id, _endpoint

_SCCM_NODE_CLASS = {
    "SCCM_Site": "sccm_site",
    "SCCM_Collection": "sccm_collection",
    "SCCM_SecurityRole": "sccm_security_role",
    "SCCM_AdminUser": "sccm_admin_user",
    "SCCM_ClientDevice": "sccm_client_device",
}

# AD-PathFinder anchored SCCM edges: takeover + coerce/relay + the structural
# edges needed so a takeover path composes to SYSTEM-on-client / the AD computer.
_SCCM_ANCHORED_EDGES = {
    "SCCM_AssignAllPermissions",
    "SCCM_AllPermissions",
    "SCCM_FullAdministrator",
    "SCCM_IsMappedTo",
    "SCCM_AdminsReplicatedTo",
    "SCCM_CoerceAndRelayToSMB",
    "SCCM_CoerceAndRelayToAdminService",
    "SCCM_Contains",
    "SCCM_HasClient",
    "SCCM_SameHostAs",
}

# CMBP prefixes the coerce/relay kind; the MSSQL ingestor expects it bare.
_MSSQL_KIND_RENAME = {"MSSQL_CoerceAndRelayToMSSQL": "CoerceAndRelayToMSSQL"}


def parse_cmbp(graph: dict, computer_sids: set[str]) -> tuple[
        list[dict], list[dict], list[dict], list[dict], dict]:
    """Normalize a merged OpenGraph ``{nodes, edges}`` into
    ``(sccm_objects, sccm_edges, mssql_objects, mssql_edges, stats)``.
    ``computer_sids`` feeds only the MSSQL offline HostFor fallback.
    """
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []

    # --- SCCM nodes -----------------------------------------------------
    sccm_objects: list[dict] = []
    seen_obj: set[str] = set()
    sites: set[str] = set()
    for n in nodes:
        nid = n.get("id") or ""
        kinds = n.get("kinds") or []
        cls = next((_SCCM_NODE_CLASS[k] for k in kinds
                    if k in _SCCM_NODE_CLASS), None)
        if not cls or not nid or nid in seen_obj:
            continue
        seen_obj.add(nid)
        props = n.get("properties") or {}
        sccm_objects.append({"object_sid": nid, "object_class": cls,
                             "name": props.get("name", nid),
                             "properties": props})
        if cls == "sccm_site":
            sites.add(nid)

    # --- SCCM edges (routed by kind across every file) ------------------
    sccm_edges: list[dict] = []
    seen_edge: set[tuple[str, str, str]] = set()
    for e in edges:
        kind = e.get("kind") or ""
        if kind not in _SCCM_ANCHORED_EDGES:
            continue
        src = _canon_id(_endpoint(e, "start"))
        dst = _canon_id(_endpoint(e, "end"))
        if not (src and dst) or src == dst:
            continue
        key = (kind, src, dst)
        if key in seen_edge:
            continue
        seen_edge.add(key)
        props = dict(e.get("properties") or {})
        props.setdefault("traversable", True)
        sccm_edges.append({"edge_type": kind, "source_id": src,
                           "target_id": dst, "properties": props})

    # --- MSSQL block -> delegate to the MSSQL plane ---------------------
    mssql_nodes = [n for n in nodes
                   if any((k or "").startswith("MSSQL_")
                          for k in (n.get("kinds") or []))]
    mssql_raw_edges = []
    for e in edges:
        kind = e.get("kind") or ""
        if kind.startswith("MSSQL_") or kind == "CoerceAndRelayToMSSQL":
            if kind in _MSSQL_KIND_RENAME:
                e = {**e, "kind": _MSSQL_KIND_RENAME[kind]}
            mssql_raw_edges.append(e)
    mssql_objects, mssql_edges, _mstats = mssql_ingestor.parse_opengraph(
        {"nodes": mssql_nodes, "edges": mssql_raw_edges}, computer_sids,
        include_db_chain=True)

    stats = {
        "sccm_nodes": len(sccm_objects), "sccm_edges": len(sccm_edges),
        "sites": len(sites),
        "mssql_nodes": len(mssql_objects), "mssql_edges": len(mssql_edges),
    }
    return sccm_objects, sccm_edges, mssql_objects, mssql_edges, stats


def _load_graph(path: str) -> dict:
    """Read a CMBP OpenGraph zip (multi-file) or a single json, merging every
    ``*_nodes-*.json`` and ``*_edges-*.json`` entry into one ``{nodes, edges}``.
    """
    nodes: list[dict] = []
    edges: list[dict] = []
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            for name in z.namelist():
                if not name.endswith(".json"):
                    continue
                data = json.loads(
                    io.BytesIO(z.read(name)).read().decode("utf-8-sig"))
                g = data.get("graph") or data
                nodes += g.get("nodes") or []
                edges += g.get("edges") or []
    else:
        with open(path, "rb") as fh:
            data = json.loads(fh.read().decode("utf-8-sig"))
        g = data.get("graph") or data
        nodes += g.get("nodes") or []
        edges += g.get("edges") or []
    return {"nodes": nodes, "edges": edges}


def ingest_zip(path: str, loaded_objects: list[dict] | None = None) -> tuple[
        list[dict], list[dict], list[dict], list[dict], dict]:
    """Ingest a ConfigManBearPig zip/json at ``path`` against the loaded AD
    collection; return
    ``(sccm_objects, sccm_edges, mssql_objects, mssql_edges, stats)``.
    """
    graph = _load_graph(path)
    computer_sids = {
        o.get("object_sid") for o in (loaded_objects or [])
        if o.get("object_sid") and (o.get("object_class") or "") == "computer"
    }
    computer_sids.discard(None)
    return parse_cmbp(graph, computer_sids)
