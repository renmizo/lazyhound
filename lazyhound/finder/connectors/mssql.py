"""MSSQL (TDS) connector for SQLAdmin enumeration.

Discovers MSSQL instances from ``MSSQLSvc`` SPNs collected via LDAP, then
authenticates to each instance with the collection's AD identity (integrated
NTLM / Kerberos / pass-the-hash) and enumerates server-level ``sysadmin`` role
membership. Each Windows principal that is a sysadmin yields a BloodHound
``SQLAdmin`` edge to the host computer (code execution as the SQL service
account via ``xp_cmdshell``).

Enumeration only — this never executes ``xp_cmdshell`` or modifies the server.
Uses ``impacket.tds`` (already a dependency). Per-instance failures are
reported, not raised, so one unreachable server never aborts the collection.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field

from .smb import _split_nt_hash
from ..finder_utils import resolve_ip

logger = logging.getLogger(__name__)

# Server-level sysadmin membership, resolving each member to its SID.
_SYSADMIN_QUERY = (
    "SELECT sp.name AS name, sp.type AS type, sp.sid AS sid "
    "FROM sys.server_role_members rm "
    "JOIN sys.server_principals r ON rm.role_principal_id = r.principal_id "
    "JOIN sys.server_principals sp ON rm.member_principal_id = sp.principal_id "
    "WHERE r.name = 'sysadmin'"
)

# Explicit IMPERSONATE grants on a server principal: grantee -> target login.
_IMPERSONATE_QUERY = (
    "SELECT grantee.name AS grantee, grantee.sid AS grantee_sid, "
    "target.name AS target, target.sid AS target_sid "
    "FROM sys.server_permissions pe "
    "JOIN sys.server_principals grantee "
    "ON pe.grantee_principal_id = grantee.principal_id "
    "JOIN sys.server_principals target ON pe.major_id = target.principal_id "
    "WHERE pe.permission_name = 'IMPERSONATE' "
    "AND pe.class_desc = 'SERVER_PRINCIPAL'"
)

# Linked servers (and the remote login mapping). Remote admin determination
# (LinkedAsAdmin) needs OPENQUERY against the remote and is left to the
# MSSQLHound ingestor; the native collector emits the LinkedTo link it can see.
_LINKED_SERVERS_QUERY = (
    "SELECT s.name AS linked_name, s.data_source AS data_source, "
    "s.is_linked AS is_linked, ll.remote_name AS remote_login, "
    "ll.uses_self_credential AS uses_self "
    "FROM sys.servers s "
    "LEFT JOIN sys.linked_logins ll ON s.server_id = ll.server_id "
    "WHERE s.is_linked = 1"
)

# Databases marked TRUSTWORTHY (EXECUTE AS OWNER escalation surface).
_TRUSTWORTHY_QUERY = (
    "SELECT name, is_trustworthy_on AS is_trustworthy, owner_sid "
    "FROM sys.databases WHERE is_trustworthy_on = 1"
)


def _as_str(v: object) -> str:
    """Decode an impacket column (bytes or str) to a plain string."""
    if v is None:
        return ""
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).decode("latin-1", "ignore")
    return str(v)


@dataclass
class Instance:
    host: str
    port: int
    computer_sid: str


@dataclass
class InstanceResult:
    instance: Instance
    reachable: bool = False
    sysadmins: list[dict] = field(default_factory=list)
    impersonations: list[dict] = field(default_factory=list)
    linked_servers: list[dict] = field(default_factory=list)
    databases: list[dict] = field(default_factory=list)
    error: str | None = None


def _sid_bytes_to_str(raw: object) -> str:
    """Format a Windows SID (binary, or ``0x``-hex string) as ``S-1-5-…``.

    Returns "" for empty / NULL / malformed input (e.g. a SQL-auth login whose
    ``sys.server_principals.sid`` is not a Windows SID).
    """
    if not raw:
        return ""
    # impacket returns the varbinary ``sid`` column as bytes holding the ASCII
    # hex text (b'010500...'), not raw binary. Such bytes are entirely ASCII
    # hex digits; a genuine binary SID begins with the revision byte 0x01, which
    # is not an ASCII hex character — so an all-hex-ASCII bytestring of even
    # length is the hex-text form and is decoded via the str path below.
    if (isinstance(raw, (bytes, bytearray)) and len(raw) % 2 == 0
            and all(c in b"0123456789abcdefABCDEF" for c in raw)):
        raw = bytes(raw).decode("ascii")
    if isinstance(raw, str):
        s = raw[2:] if raw.lower().startswith("0x") else raw
        try:
            raw = bytes.fromhex(s)
        except ValueError:
            return ""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 8:
        return ""
    revision = raw[0]
    subauth_count = raw[1]
    if len(raw) < 8 + 4 * subauth_count:
        return ""
    authority = int.from_bytes(raw[2:8], "big")
    subs = [int.from_bytes(raw[8 + 4 * i:12 + 4 * i], "little")
            for i in range(subauth_count)]
    return "S-" + "-".join([str(revision), str(authority), *map(str, subs)])


def _host_to_sid(objects: list[dict]) -> dict[str, str]:
    """Map a host identifier (dNSHostName / name, lowercased) to computer SID."""
    out: dict[str, str] = {}
    for o in objects:
        if o.get("object_class") != "computer":
            continue
        sid = o.get("object_sid")
        if not sid:
            continue
        props = o.get("properties", {}) or {}
        for key in ("dNSHostName", "name"):
            val = props.get(key) or (o.get("name") if key == "name" else "")
            if val:
                out[str(val).lower()] = sid
    return out


def discover_instances(objects: list[dict]) -> list[Instance]:
    """Discover MSSQL instances from ``MSSQLSvc`` SPNs on collected objects."""
    host_sid = _host_to_sid(objects)
    seen: set[tuple[str, int]] = set()
    instances: list[Instance] = []
    for o in objects:
        spns = (o.get("properties", {}) or {}).get("servicePrincipalName", [])
        if isinstance(spns, str):
            spns = [spns]
        for spn in spns:
            if not spn.upper().startswith("MSSQLSVC/"):
                continue
            rest = spn.split("/", 1)[1]
            host, _, port_s = rest.partition(":")
            host = host.lower()
            try:
                port = int(port_s) if port_s else 1433
            except ValueError:
                port = 1433
            if (host, port) in seen:
                continue
            seen.add((host, port))
            instances.append(Instance(host=host, port=port,
                                      computer_sid=host_sid.get(host, "")))
    return instances


def _default_client_factory(host: str, port: int):
    from impacket.tds import MSSQL
    return MSSQL(host, port)


def enumerate_sysadmins(
    instance: Instance, creds: dict, *, timeout: int, query_timeout: int,
    client_factory=_default_client_factory,
) -> InstanceResult:
    """Authenticate to one instance (AD identity) and read sysadmin members."""
    res = InstanceResult(instance=instance)
    # Resolve the SPN host via the nameserver option first (like collect crawl):
    # on an engagement box whose resolv.conf can't answer for the AD domain, the
    # system resolver fails for every instance not in /etc/hosts. resolve_ip
    # returns the hostname unchanged when it can't resolve, so this is a no-op
    # for hosts that already resolve.
    target = resolve_ip(instance.host, logger,
                        (creds.get("nameserver") or None))
    client = client_factory(target, instance.port)
    try:
        client.connect()
        username = creds.get("username", "")
        domain = creds.get("domain", "")
        ccache = creds.get("ccache", "")
        nthash = creds.get("nthash", "")
        # Auth mode mirrors the SMB/LDAP connectors: a ccache means Kerberos;
        # otherwise NTLM, pass-the-hash when an NT hash is stored. impacket
        # splits the `hashes` argument on ':', so a bare NT hash must be sent
        # as the lm:nt pair _split_nt_hash produces, never raw.
        if ccache:
            os.environ["KRB5CCNAME"] = ccache
            client.kerberosLogin("", username, "", domain, "", useCache=True)
        elif nthash:
            lmhash, nt = _split_nt_hash(nthash)
            client.login("", username, "", domain, f"{lmhash}:{nt}",
                         useWindowsAuth=True)
        else:
            client.login("", username, creds.get("password", ""), domain,
                         useWindowsAuth=True)
        rows = client.sql_query(_SYSADMIN_QUERY) or []
        for row in rows:
            # impacket returns the char(1) ``type`` column as bytes (b'U'/b'G'/
            # b'S'), while ``name`` (nvarchar) comes back as str. Decode so the
            # membership test below compares str-to-str — otherwise b'U' never
            # matches ("U", "G") and every principal is denied a SID (no edges).
            raw_type = row.get("type")
            if isinstance(raw_type, (bytes, bytearray)):
                raw_type = raw_type.decode("latin-1", "ignore")
            ptype = (raw_type or "").strip().upper()
            # Only Windows users ('U') and groups ('G') carry a Windows SID we
            # can map to a graph node; SQL logins ('S') and others are recorded
            # without a SID (no edge, no finding) even if their sid blob parses.
            sid = _sid_bytes_to_str(row.get("sid")) if ptype in ("U", "G") else ""
            res.sysadmins.append({
                "sid": sid,
                "login_name": row.get("name", ""),
                "type": ptype,
            })
        res.reachable = True
        # Best-effort plane enrichment: a permission error on any one query
        # must not drop the sysadmin data already gathered.
        try:
            for row in client.sql_query(_IMPERSONATE_QUERY) or []:
                grantee = _as_str(row.get("grantee"))
                target = _as_str(row.get("target"))
                if grantee and target:
                    res.impersonations.append(
                        {"grantee": grantee, "target": target})
        except Exception as exc:  # noqa: BLE001
            logger.debug("MSSQL impersonation query failed on %s:%s (%s)",
                         instance.host, instance.port, exc)
        try:
            for row in client.sql_query(_LINKED_SERVERS_QUERY) or []:
                ds = _as_str(row.get("data_source"))
                if ds:
                    res.linked_servers.append({
                        "data_source": ds,
                        "remote_login": _as_str(row.get("remote_login")),
                        "uses_self": bool(row.get("uses_self"))})
        except Exception as exc:  # noqa: BLE001
            logger.debug("MSSQL linked-servers query failed on %s:%s (%s)",
                         instance.host, instance.port, exc)
        try:
            for row in client.sql_query(_TRUSTWORTHY_QUERY) or []:
                if row.get("is_trustworthy"):
                    res.databases.append({
                        "name": _as_str(row.get("name")),
                        "is_trustworthy": True,
                        "owner_sid": _sid_bytes_to_str(row.get("owner_sid"))})
        except Exception as exc:  # noqa: BLE001
            logger.debug("MSSQL trustworthy query failed on %s:%s (%s)",
                         instance.host, instance.port, exc)
    except Exception as exc:  # noqa: BLE001 — per-instance warn-and-continue
        res.error = str(exc)
        logger.warning("MSSQL %s:%s not enumerated (%s)",
                       instance.host, instance.port, exc)
    finally:
        try:
            client.disconnect()
        except Exception:  # noqa: BLE001
            pass
    return res


def collect_mssql(
    objects: list[dict], creds: dict, *, timeout: int, query_timeout: int,
    client_factory=_default_client_factory,
) -> tuple[list[dict], list[dict], list[dict], dict]:
    """Enumerate every discovered instance; return
    ``(sql_admins, mssql_objects, mssql_edges, stats)``.

    - ``sql_admins`` — the legacy SQLAdmin rows (one per Windows sysadmin
      principal/host), unchanged, so the existing ``SQLAdmin`` edge/finding is
      preserved.
    - ``mssql_objects`` — first-class ``mssql_server/login/database`` nodes
      (``object_sid`` = the canonical id: server ``<computer_sid>:<port>``,
      login ``<name>@<server>``, database ``<server>\\<db>``).
    - ``mssql_edges`` — normalized ``{edge_type, source_id, target_id,
      properties}`` edges (HostFor, ExecuteOnHost, HasLogin, ControlServer,
      ExecuteAs, LinkedTo) consumed by ``_add_mssql_edges``.

    Node ids match MSSQLHound's scheme so native and ingested nodes collide.
    """
    instances = discover_instances(objects)
    host_sid = _host_to_sid(objects)
    sql_admins: list[dict] = []
    objs_by_id: dict[str, dict] = {}
    edges: dict[tuple[str, str, str], dict] = {}
    reachable = 0
    sysadmin_count = 0
    seen: set[tuple[str, str]] = set()

    def add_obj(oid, cls, name, props=None):
        if oid and oid not in objs_by_id:
            objs_by_id[oid] = {"object_sid": oid, "object_class": cls,
                               "name": name, "properties": props or {}}

    def add_edge(etype, src, dst, props=None):
        if src and dst and src != dst and (etype, src, dst) not in edges:
            edges[(etype, src, dst)] = {"edge_type": etype, "source_id": src,
                                        "target_id": dst,
                                        "properties": props or {}}

    for inst in instances:
        res = enumerate_sysadmins(inst, creds, timeout=timeout,
                                  query_timeout=query_timeout,
                                  client_factory=client_factory)
        if res.reachable:
            reachable += 1
        server_id = (f"{inst.computer_sid}:{inst.port}"
                     if inst.computer_sid else "")
        if server_id:
            add_obj(server_id, "mssql_server", inst.host,
                    {"port": inst.port, "host": inst.host})
            add_edge("MSSQL_HostFor", inst.computer_sid, server_id)
            add_edge("MSSQL_ExecuteOnHost", server_id, inst.computer_sid)

        for admin in res.sysadmins:
            sysadmin_count += 1
            sid = admin["sid"]
            lname = admin["login_name"]
            if server_id and lname:
                login_id = f"{lname}@{server_id}"
                add_obj(login_id, "mssql_login", lname)
                add_edge("MSSQL_ControlServer", login_id, server_id)
                if sid:
                    add_edge("MSSQL_HasLogin", sid, login_id)
            if sid and inst.computer_sid:
                key = (sid, inst.computer_sid)
                if key not in seen:
                    seen.add(key)
                    sql_admins.append({
                        "principal_sid": sid,
                        "host": inst.host,
                        "computer_sid": inst.computer_sid,
                        "login_name": lname,
                    })

        if not server_id:
            continue
        for imp in res.impersonations:
            g = f"{imp['grantee']}@{server_id}"
            t = f"{imp['target']}@{server_id}"
            add_obj(g, "mssql_login", imp["grantee"])
            add_obj(t, "mssql_login", imp["target"])
            add_edge("MSSQL_ExecuteAs", g, t)
        for lk in res.linked_servers:
            rsid = host_sid.get(lk["data_source"].lower(), "")
            if rsid:
                remote_id = f"{rsid}:1433"
                add_obj(remote_id, "mssql_server", lk["data_source"])
                # Native can't verify the linked-login is privileged on the
                # remote (LinkedAsAdmin is deferred to the ingestor), so the
                # link is informational — non-traversable, to avoid a false
                # RCE path onto the remote host.
                add_edge("MSSQL_LinkedTo", server_id, remote_id,
                         {"remote_login": lk.get("remote_login", ""),
                          "traversable": False})
        for db in res.databases:
            db_id = f"{server_id}\\{db['name']}"
            add_obj(db_id, "mssql_database", db["name"],
                    {"is_trustworthy": bool(db.get("is_trustworthy")),
                     "owner_sid": db.get("owner_sid", "")})

    stats = {"instances": len(instances), "reachable": reachable,
             "sysadmins": sysadmin_count, "edges": len(sql_admins),
             "mssql_objects": len(objs_by_id), "mssql_edges": len(edges)}
    return sql_admins, list(objs_by_id.values()), list(edges.values()), stats
