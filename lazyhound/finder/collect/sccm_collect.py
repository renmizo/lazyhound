"""Passive SCCM topology collection (LDAP-only).

Reads the AD *System Management* container and the ``mSSMS*`` objects SCCM
publishes when "Publish to AD" is enabled — site servers (via the container
DACL), management points, and sites. No active protocols. Gated behind
``collect sccm`` / ``run --sccm``; an absent container or an unextended SCCM
schema yields a clean no-op (no objects, no error).

Mirrors the ``adcs_enrich`` module shape: a thin LDAP collection function plus a
pure merge function that stamps a structured ``sccm_stats`` meta marker.
"""

from __future__ import annotations

import os
import ssl as _ssl
from datetime import datetime, timezone

import ldap3

from .collection_meta import compose_collection_method
from .collector import _serialize_entry

# (object_class, LDAP filter, requested attributes). The container's
# nTSecurityDescriptor is what reveals the publishing site server(s).
_SCCM_SEARCHES = (
    (
        "sccm_container",
        "(&(objectClass=container)(cn=System Management))",
        ["distinguishedName", "name", "objectSid", "nTSecurityDescriptor",
         "whenCreated"],
    ),
    (
        "sccm_management_point",
        "(objectClass=mSSMSManagementPoint)",
        ["distinguishedName", "name", "dNSHostName", "mSSMSMPName",
         "mSSMSSiteCode", "mSSMSDefaultMP", "mSSMSCapabilities", "whenCreated"],
    ),
    (
        "sccm_site",
        "(objectClass=mSSMSSite)",
        ["distinguishedName", "name", "mSSMSSiteCode", "mSSMSAssignmentSiteCode",
         "mSSMSMPName", "mSSMSSourceForest", "whenCreated"],
    ),
)


def _bind_params(conn: dict) -> dict:
    """Resolve LDAP bind parameters from a shell connection dict.

    Mirrors ``collector.collect``'s auth resolution exactly: a SIMPLE bind uses
    the UPN form (``username@domain`` — the OpenSSL-3 workaround for disabled
    legacy hashes), NTLM uses ``domain\\username`` with the hash-or-password
    secret, and a Kerberos ccache forces GSSAPI with ``KRB5CCNAME`` exported.
    Returns ``{auth_method, bind_user, bind_password, auth_type, sasl_mech}``.
    """
    from .collector import _ntlm_bind_secret

    domain = conn.get("domain", "")
    username = conn.get("username", "")
    password = conn.get("password", "")
    nthash = conn.get("nthash") or ""
    ccache = conn.get("ccache", "")
    auth_method = (conn.get("auth_method") or "").lower()
    if ccache:
        auth_method = "kerberos"
    elif nthash and auth_method not in ("ntlm", "kerberos"):
        auth_method = "ntlm"

    if auth_method == "ntlm":
        return {"auth_method": "ntlm", "bind_user": f"{domain}\\{username}",
                "bind_password": _ntlm_bind_secret(password, nthash),
                "auth_type": ldap3.NTLM, "sasl_mech": None}
    if auth_method == "kerberos":
        if ccache:
            os.environ["KRB5CCNAME"] = ccache
        return {"auth_method": "kerberos", "bind_user": None,
                "bind_password": None, "auth_type": ldap3.SASL,
                "sasl_mech": ldap3.GSSAPI}
    # SIMPLE — UPN avoids the MD4/NTLM issue on OpenSSL 3.0+.
    return {"auth_method": "simple", "bind_user": f"{username}@{domain}",
            "bind_password": password, "auth_type": ldap3.SIMPLE,
            "sasl_mech": None}


def connect_ldap(conn: dict):
    """Bind to the DC from a shell connection dict; return ``(connection,
    base_dn)``.

    SCCM makes its own LDAP bind from the stored credentials — exactly as the
    MSSQL collector makes its own TDS connections — so the incremental
    ``collect sccm`` verb reuses no live bind. Mirrors the base collector's
    transport behavior: honor an explicit LDAPS/port, else auto-negotiate
    LDAPS → STARTTLS → plaintext, so a signing/integrity-enforcing DC (which
    refuses a plaintext SIMPLE bind, the modern default) still binds. Raises
    the last bind error on total failure (the caller reports it).
    """
    dc = conn.get("dc_fqdn") or conn.get("dc") or conn.get("target_host") or ""
    domain = conn.get("domain", "")
    base_dn = conn.get("base_dn") or ",".join(
        f"DC={p}" for p in domain.split(".") if p)
    params = _bind_params(conn)
    validate_cert = str(conn.get("validate_cert", "true")).lower() not in (
        "0", "false", "no", "off")
    explicit_ssl = str(conn.get("use_ssl", "")).lower() in (
        "1", "true", "yes", "on")
    explicit_port = conn.get("port")

    tls = ldap3.Tls(
        validate=_ssl.CERT_REQUIRED if validate_cert else _ssl.CERT_NONE)

    # (port, use_ssl, start_tls) attempts, in order.
    if explicit_ssl:
        attempts = [(int(explicit_port or 636), True, False)]
    elif explicit_port:
        attempts = [(int(explicit_port), False, True),
                    (int(explicit_port), False, False)]
    else:
        attempts = [(636, True, False), (389, False, True), (389, False, False)]

    last_exc: Exception | None = None
    for port, use_ssl, start_tls in attempts:
        needs_tls = use_ssl or start_tls
        server = ldap3.Server(dc, port=port, use_ssl=use_ssl,
                              get_info=ldap3.ALL,
                              tls=tls if needs_tls else None)
        auto_bind = (ldap3.AUTO_BIND_TLS_BEFORE_BIND if start_tls else True)
        try:
            connection = ldap3.Connection(
                server, user=params["bind_user"],
                password=params["bind_password"],
                authentication=params["auth_type"],
                sasl_mechanism=params["sasl_mech"], auto_bind=auto_bind)
            return connection, base_dn
        except (ldap3.core.exceptions.LDAPException, OSError) as exc:
            last_exc = exc
    raise last_exc or RuntimeError("LDAP bind failed")


def _schema_supports_sccm(conn) -> bool | None:
    """True/False if the SCCM schema extension is present/absent; None if the
    schema can't be read (then we attempt the search and let it come back
    empty). Mirrors ``collector._schema_supports_dmsa``."""
    try:
        schema = conn.server.schema
    except Exception:
        return None
    if not schema:
        return None
    try:
        classes = schema.object_classes or {}
        return "mSSMSManagementPoint" in classes
    except Exception:
        return None


def collect_sccm_objects(conn, base_dn: str, stealth=None) -> list[dict]:
    """Return serialized SCCM objects (container + MPs + sites).

    Returns ``[]`` when the SCCM schema extension is absent (clean no-op) or
    when nothing is published. SCCM object counts are tiny, so a single
    unpaged SUBTREE search per class suffices.
    """
    if _schema_supports_sccm(conn) is False:
        return []
    objects: list[dict] = []
    for object_class, filt, attrs in _SCCM_SEARCHES:
        try:
            conn.search(
                search_base=base_dn,
                search_filter=filt,
                search_scope=ldap3.SUBTREE,
                attributes=attrs,
            )
        except Exception:
            # An unextended schema can surface as an invalid-attribute error on
            # the mSSMS* searches instead of a missing class — skip cleanly.
            continue
        for entry in (conn.entries or []):
            obj = _serialize_entry(entry, object_class)
            if obj:
                objects.append(obj)
    return objects


# Rights on the System Management container that let a principal tamper with
# published SCCM client policy (poison → client/domain takeover).
_SCCM_TAMPER_RIGHTS = frozenset(
    {"GenericAll", "GenericWrite", "WriteDACL", "WriteOwner", "WriteProperty"}
)


def container_writers(objects: list[dict]) -> dict[str, set[str]]:
    """Map trustee SID (upper) → set of tamper rights held on the System
    Management container(s).

    Allow ACEs only — a DENY ACE grants nothing, so counting its rights would
    flag a principal for access it is explicitly denied. A ``WriteProperty``
    scoped to a single attribute/property-set (object ACE with ``object_type``
    set) can't create or rewrite the published child policy objects, so it only
    counts when unscoped; the broad-control rights (GenericAll/GenericWrite/
    WriteDACL/WriteOwner) count regardless of scope.
    """
    writers: dict[str, set[str]] = {}
    for o in objects:
        if o.get("object_class") != "sccm_container":
            continue
        for ace in o.get("dacl") or []:
            if "ALLOWED" not in ace.get("ace_type", ""):
                continue  # DENY (or unknown) — grants nothing
            trustee = ace.get("trustee_sid")
            scoped = bool(ace.get("object_type"))
            got = {
                r for r in (ace.get("rights") or [])
                if r in _SCCM_TAMPER_RIGHTS
                and not (scoped and r == "WriteProperty")
            }
            if trustee and got:
                writers.setdefault(trustee.upper(), set()).update(got)
    return writers


def _published_host_names(objects: list[dict]) -> set[str]:
    """Lowercased dNSHostNames published as SCCM management points / sites."""
    names: set[str] = set()
    for o in objects:
        if o.get("object_class") not in ("sccm_management_point", "sccm_site"):
            continue
        props = o.get("properties") or {}
        for v in (props.get("dNSHostName"), props.get("mSSMSMPName"),
                  o.get("dNSHostName")):
            if v:
                names.add(str(v).lower())
    return names


def tag_sccm_site_servers(objects: list[dict]) -> list[dict]:
    """Tag computer objects that both hold container-write AND are corroborated
    by a published MP/site host name, with
    ``properties["sccm_role"]="primary_site_server"`` (D1). Returns the tagged
    computers. A write-capable computer with no published SCCM role is left
    untagged (it surfaces via the F2 finding instead)."""
    writers = container_writers(objects)
    if not writers:
        return []
    host_names = _published_host_names(objects)
    host_shorts = {h.split(".")[0] for h in host_names}
    tagged: list[dict] = []
    for o in objects:
        if o.get("object_class") != "computer":
            continue
        sid = (o.get("object_sid") or "").upper()
        if sid not in writers:
            continue
        props = o.get("properties")
        if not isinstance(props, dict):
            props = {}
            o["properties"] = props
        dnsname = str(props.get("dNSHostName") or o.get("dNSHostName") or "").lower()
        if not dnsname:
            continue
        if dnsname in host_names or dnsname.split(".")[0] in host_shorts:
            props["sccm_role"] = "primary_site_server"
            tagged.append(o)
    return tagged


def _rekey_sites_by_code(objects: list[dict]) -> list[dict]:
    """Re-key each ``sccm_site`` object's ``object_sid`` to its site code
    (``mSSMSSiteCode``) so native sites collide with the ConfigManBearPig
    ingestor's ``SCCM_Site`` nodes (whose id is the site code). Returns the
    re-keyed site objects. No-op for a site with no code.
    """
    rekeyed: list[dict] = []
    for o in objects:
        if o.get("object_class") != "sccm_site":
            continue
        code = (o.get("properties") or {}).get("mSSMSSiteCode")
        if code:
            o["object_sid"] = str(code)
            rekeyed.append(o)
    return rekeyed


def native_sccm_edges(objects: list[dict]) -> tuple[
        list[dict], list[dict], list[dict]]:
    """Build the native SCCM-plane edges (LDAP-passive) from collected objects.

    Returns ``(sccm_edges, mssql_objects, mssql_edges)``:
    - ``sccm_edges``: each non-Tier-Zero, non-site-server container writer gets
      a traversable ``SCCM_AssignAllPermissions`` edge to each published site
      code, so the container-write (also an F2 finding) composes as a BFS path
      from a low-priv principal to site takeover.
    - the MSSQL cross-link: if a corroborated primary site server carries an
      ``MSSQLSvc`` SPN, anchor its SQL instance as an ``mssql_server`` node with
      ``MSSQL_HostFor``/``MSSQL_ExecuteOnHost`` edges (same canonical
      ``<computer_sid>:<port>`` scheme as ``collect mssql``), so the site
      database server joins the MSSQL plane and — since the site server is Tier
      Zero — a SQL foothold on it reaches Tier Zero (the keystone, no creds).
    """
    from .analyzer import is_tier_zero_sid, is_tier_zero_object
    from ..connectors.mssql import discover_instances

    _rekey_sites_by_code(objects)
    by_sid = {(o.get("object_sid") or "").upper(): o
              for o in objects if o.get("object_sid")}
    site_codes = [o.get("object_sid") for o in objects
                  if o.get("object_class") == "sccm_site" and o.get("object_sid")]
    site_server_sids = {
        (o.get("object_sid") or "").upper() for o in objects
        if o.get("object_class") == "computer"
        and (o.get("properties") or {}).get("sccm_role") == "primary_site_server"
    }

    sccm_edges: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for sid_u, _rights in container_writers(objects).items():
        obj = by_sid.get(sid_u)
        if sid_u in site_server_sids:
            continue  # the site server itself (expected publisher)
        if is_tier_zero_sid(sid_u) or (obj is not None and is_tier_zero_object(obj)):
            continue  # already Tier Zero — expected
        for code in site_codes:
            if (sid_u, code) in seen:
                continue
            seen.add((sid_u, code))
            sccm_edges.append({
                "edge_type": "SCCM_AssignAllPermissions",
                "source_id": obj.get("object_sid") if obj else sid_u,
                "target_id": code,
                "properties": {"traversable": True, "source": "native"},
            })

    # Cross-link the site database server into the MSSQL plane (structural
    # anchoring only; no TDS/creds).
    mssql_objects: list[dict] = []
    mssql_edges: list[dict] = []
    seen_srv: set[str] = set()
    for inst in discover_instances(objects):
        comp = inst.computer_sid
        if not comp or comp.upper() not in site_server_sids:
            continue
        server_id = f"{comp}:{inst.port}"
        if server_id in seen_srv:
            continue
        seen_srv.add(server_id)
        mssql_objects.append({"object_sid": server_id,
                              "object_class": "mssql_server",
                              "name": inst.host,
                              "properties": {"source": "sccm_crosslink"}})
        mssql_edges.append({"edge_type": "MSSQL_HostFor", "source_id": comp,
                            "target_id": server_id, "properties": {}})
        mssql_edges.append({"edge_type": "MSSQL_ExecuteOnHost",
                            "source_id": server_id, "target_id": comp,
                            "properties": {}})
    return sccm_edges, mssql_objects, mssql_edges


def merge_sccm_into_collection(data: dict, objects: list[dict]) -> dict:
    """Append SCCM objects to *data* and stamp the ``sccm_stats`` marker.

    No-op when *objects* is empty, so a collection with no SCCM presence keeps a
    clean method tag.
    """
    if not objects:
        return data
    data.setdefault("objects", []).extend(objects)
    # Re-key native site nodes to their site code so they collide with the CMBP
    # ingestor's SCCM_Site nodes.
    _rekey_sites_by_code(data["objects"])
    # Tag the corroborated site server(s) now so the sccm_role property persists
    # in the collection and every consumer (pathfinding, export, visualize,
    # findings) sees Tier Zero without re-tagging.
    tag_sccm_site_servers(data["objects"])
    # Emit the native SCCM-plane edges (container-write path) and the MSSQL
    # site-DB cross-link, deduped into the shared plane lists.
    s_edges, m_objs, m_edges = native_sccm_edges(data["objects"])
    if s_edges:
        existing = data.setdefault("sccm_edges", [])
        have = {(e.get("edge_type"), e.get("source_id"), e.get("target_id"))
                for e in existing}
        for e in s_edges:
            key = (e.get("edge_type"), e.get("source_id"), e.get("target_id"))
            if key not in have:
                existing.append(e)
                have.add(key)
    if m_objs:
        have_o = {o.get("object_sid") for o in data["objects"]
                  if o.get("object_sid")}
        for o in m_objs:
            if o.get("object_sid") not in have_o:
                data["objects"].append(o)
                have_o.add(o.get("object_sid"))
    if m_edges:
        existing = data.setdefault("mssql_edges", [])
        have = {(e.get("edge_type"), e.get("source_id"), e.get("target_id"))
                for e in existing}
        for e in m_edges:
            key = (e.get("edge_type"), e.get("source_id"), e.get("target_id"))
            if key not in have:
                existing.append(e)
                have.add(key)
    mps = sum(1 for o in objects if o["object_class"] == "sccm_management_point")
    sites = sum(1 for o in objects if o["object_class"] == "sccm_site")
    meta = data.setdefault("meta", {})
    meta.setdefault("base_method", "DCOnly")
    meta["sccm_stats"] = {
        "collected": True,
        "management_points": mps,
        "sites": sites,
        "objects": len(objects),
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    meta["collection_method"] = compose_collection_method(meta)
    data["meta"] = meta
    return data
