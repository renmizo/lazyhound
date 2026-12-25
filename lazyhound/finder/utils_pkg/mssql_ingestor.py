"""Ingest MSSQLHound (SpecterOps) OpenGraph output into LazyHound's shared
MSSQL plane.

MSSQLHound emits a BloodHound OpenGraph JSON (optionally zipped) with
``graph.nodes`` and ``graph.edges``. This module normalizes that into the
same first-class ``mssql_server/login/database`` objects and
``{edge_type, source_id, target_id, properties}`` edges the native TDS
collector produces, so a node from either source lands on the same graph
vertex.

Normalization rules (pinned against the official sample):
- The file is UTF-8 **with BOM** — read as ``utf-8-sig``.
- Server ids are already ``<computer_sid>:<port>``; login ids
  ``<name>@<server>`` — the native canonical scheme, used verbatim.
- AD-principal endpoint ids are prefixed ``<DOMAIN|fqdn>-<SID>``; strip to
  the bare SID so they collide with collected AD principals.
- Only the AD-PathFinder anchored edge kinds are carried.
- HostFor is taken from the graph when present; otherwise, if the server's
  embedded computer SID matches a loaded AD computer, it is synthesized
  offline (no DNS) along with its inverse ExecuteOnHost.
- CoerceAndRelayToMSSQL is mapped as MSSQLHound emits it (EPA-derived); it is
  never invented, so an EPA-enforced server with no such edge yields none.
"""
from __future__ import annotations

import io
import json
import zipfile

_NODE_CLASS = {
    "MSSQL_Server": "mssql_server",
    "MSSQL_Login": "mssql_login",
    "MSSQL_Database": "mssql_database",
}

# Database-level node classes, materialized only with ``include_db_chain`` (the
# SCCM keystone path). Kept out of the default so a plain MSSQLHound import is
# byte-identical to before this plane existed.
_DB_NODE_CLASS = {
    "MSSQL_DatabaseUser": "mssql_database_user",
    "MSSQL_DatabaseRole": "mssql_database_role",
}

_ANCHORED_EDGE_KINDS = {
    "MSSQL_HostFor",
    "MSSQL_ExecuteOnHost",
    "MSSQL_HasLogin",
    "MSSQL_ControlServer",
    "MSSQL_ExecuteAs",
    "MSSQL_ImpersonateAnyLogin",
    "MSSQL_LinkedAsAdmin",
    "MSSQL_LinkedTo",
    "CoerceAndRelayToMSSQL",
}

# Database-level chain so a login/sysadmin reaches the database node (the SCCM
# keystone: DB -AssignAllPermissions-> site). Opt-in via ``include_db_chain``.
_DB_CHAIN_EDGE_KINDS = {
    "MSSQL_IsMappedTo",   # login -> database user
    "MSSQL_ControlDB",    # database role -> database
    "MSSQL_Contains",     # database -> database role (structural)
}


def _canon_id(value: str) -> str:
    """Canonicalize an edge endpoint id.

    Server (``...:port``) and login (``name@server``) ids are already
    canonical. A prefixed AD-principal id (``DOMAIN-S-1-5-...``) is stripped
    to its bare SID so it collides with the collected AD principal.
    """
    if not value:
        return ""
    if "@" in value or ":" in value:
        return value
    i = value.find("S-1-")
    if i >= 0:
        return value[i:]
    return value


def _endpoint(edge: dict, which: str) -> str:
    v = edge.get(which)
    if isinstance(v, dict):
        return str(v.get("value") or v.get("objectid") or "")
    return str(v or "")


def parse_opengraph(graph: dict, computer_sids: set[str],
                    include_db_chain: bool = False
                    ) -> tuple[list[dict], list[dict], dict]:
    """Normalize an OpenGraph ``{nodes, edges}`` mapping into
    ``(mssql_objects, mssql_edges, stats)``. ``computer_sids`` is the set of
    AD computer ``object_sid`` values in the loaded collection, used only for
    the offline HostFor fallback.

    ``include_db_chain`` opts into database-level reachability (DatabaseUser/
    DatabaseRole nodes and the IsMappedTo/MemberOf-to-DB-role/ControlDB/Contains
    edges) so a login/sysadmin can reach the database node — the SCCM keystone.
    It is OFF by default so a plain MSSQLHound import stays byte-identical to
    before this plane existed; the ConfigManBearPig ingestor turns it on.
    """
    nodes = graph.get("nodes") or []
    raw_edges = graph.get("edges") or []
    node_class = dict(_NODE_CLASS)
    anchored = set(_ANCHORED_EDGE_KINDS)
    if include_db_chain:
        node_class.update(_DB_NODE_CLASS)
        anchored |= _DB_CHAIN_EDGE_KINDS

    mssql_objects: list[dict] = []
    seen_obj: set[str] = set()
    servers: dict[str, dict] = {}
    node_kind: dict[str, str] = {}
    for n in nodes:
        nid = n.get("id") or ""
        kinds = n.get("kinds") or []
        if nid and kinds:
            node_kind[nid] = kinds[0]
        cls = next((node_class[k] for k in kinds if k in node_class), None)
        if not cls or not nid or nid in seen_obj:
            continue
        seen_obj.add(nid)
        props = n.get("properties") or {}
        mssql_objects.append({"object_sid": nid, "object_class": cls,
                              "name": props.get("name", nid),
                              "properties": props})
        if cls == "mssql_server":
            servers[nid] = props

    # MSSQLHound expresses server control through role membership:
    # login -MSSQL_MemberOf-> <role> -MSSQL_ControlServer-> server. The native
    # collector emits ControlServer straight from the login, so to keep the two
    # sources structurally identical (and keep the AD principal -> host chain
    # traversable), collapse role-sourced ControlServer/ImpersonateAnyLogin onto
    # the role's login members. Role nodes are not materialized as objects.
    members_map: dict[str, set[str]] = {}
    for e in raw_edges:
        if e.get("kind") == "MSSQL_MemberOf":
            child = _canon_id(_endpoint(e, "start"))
            parent = _canon_id(_endpoint(e, "end"))
            if child and parent:
                members_map.setdefault(parent, set()).add(child)

    def _login_members(role_id: str) -> set[str]:
        out: set[str] = set()
        seen: set[str] = set()
        stack = list(members_map.get(role_id, ()))
        while stack:
            m = stack.pop()
            if m in seen:
                continue
            seen.add(m)
            if node_kind.get(m) == "MSSQL_Login":
                out.add(m)
            stack.extend(members_map.get(m, ()))  # nested roles
        return out

    mssql_edges: list[dict] = []
    seen_edge: set[tuple[str, str, str]] = set()
    anchored_servers: set[str] = set()

    def add_edge(etype, src, dst, props=None):
        if src and dst and src != dst and (etype, src, dst) not in seen_edge:
            seen_edge.add((etype, src, dst))
            mssql_edges.append({"edge_type": etype, "source_id": src,
                                "target_id": dst, "properties": props or {}})

    for e in raw_edges:
        kind = e.get("kind") or ""
        # Database-role membership (db user -> db role) is traversable so the
        # login -> db-user -> db-role -> database chain composes. Server-role
        # membership stays collapse-only (handled above), never an edge.
        if kind == "MSSQL_MemberOf":
            if include_db_chain:
                src = _canon_id(_endpoint(e, "start"))
                dst = _canon_id(_endpoint(e, "end"))
                if node_kind.get(dst) == "MSSQL_DatabaseRole":
                    add_edge(kind, src, dst, e.get("properties") or {})
            continue
        if kind not in anchored:
            continue
        src = _canon_id(_endpoint(e, "start"))
        dst = _canon_id(_endpoint(e, "end"))
        props = e.get("properties") or {}
        # Collapse role-sourced server control onto the role's login members so
        # the chain composes from an AD principal (via HasLogin) like native.
        if (kind in ("MSSQL_ControlServer", "MSSQL_ImpersonateAnyLogin")
                and node_kind.get(src) == "MSSQL_ServerRole"):
            for login in _login_members(src):
                add_edge(kind, login, dst, props)
            continue
        add_edge(kind, src, dst, props)
        if kind == "MSSQL_HostFor":
            anchored_servers.add(dst)
        elif kind == "MSSQL_ExecuteOnHost":
            anchored_servers.add(src)

    # Offline HostFor fallback: a server with no HostFor edge whose embedded
    # computer SID matches a loaded AD computer gets synthesized anchoring.
    synthesized = 0
    for sid in servers:
        if sid in anchored_servers:
            continue
        comp = sid.rsplit(":", 1)[0]
        if comp in computer_sids:
            add_edge("MSSQL_HostFor", comp, sid)
            add_edge("MSSQL_ExecuteOnHost", sid, comp)
            synthesized += 1

    stats = {"nodes": len(mssql_objects), "edges": len(mssql_edges),
             "servers": len(servers), "hostfor_synthesized": synthesized}
    return mssql_objects, mssql_edges, stats


def _load_graph(path: str) -> dict:
    """Load the OpenGraph JSON from a zip or a bare .json (UTF-8 BOM aware)."""
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            names = [n for n in zf.namelist() if n.lower().endswith(".json")]
            if not names:
                raise ValueError("no .json entry in MSSQLHound zip")
            raw = zf.read(names[0])
        text = io.BytesIO(raw).read().decode("utf-8-sig")
    else:
        with open(path, "rb") as fh:
            text = fh.read().decode("utf-8-sig")
    return json.loads(text)


def ingest_zip(path: str, loaded_objects: list[dict] | None = None
               ) -> tuple[list[dict], list[dict], dict]:
    """Ingest an MSSQLHound zip/json at ``path`` against the loaded AD
    collection; return ``(mssql_objects, mssql_edges, stats)``.
    """
    data = _load_graph(path)
    graph = data.get("graph") or data
    computer_sids = {
        o.get("object_sid") for o in (loaded_objects or [])
        if o.get("object_sid") and (o.get("object_class") or "") == "computer"
    }
    computer_sids.discard(None)
    return parse_opengraph(graph, computer_sids)
