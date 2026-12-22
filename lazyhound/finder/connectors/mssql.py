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

logger = logging.getLogger(__name__)

# Server-level sysadmin membership, resolving each member to its SID.
_SYSADMIN_QUERY = (
    "SELECT sp.name AS name, sp.type AS type, sp.sid AS sid "
    "FROM sys.server_role_members rm "
    "JOIN sys.server_principals r ON rm.role_principal_id = r.principal_id "
    "JOIN sys.server_principals sp ON rm.member_principal_id = sp.principal_id "
    "WHERE r.name = 'sysadmin'"
)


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
    error: str | None = None


def _sid_bytes_to_str(raw: object) -> str:
    """Format a Windows SID (binary, or ``0x``-hex string) as ``S-1-5-…``.

    Returns "" for empty / NULL / malformed input (e.g. a SQL-auth login whose
    ``sys.server_principals.sid`` is not a Windows SID).
    """
    if not raw:
        return ""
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
    client = client_factory(instance.host, instance.port)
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
            ptype = (row.get("type") or "").strip().upper()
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
) -> tuple[list[dict], dict]:
    """Enumerate every discovered instance; return (sql_admins, stats).

    ``sql_admins`` holds one row per (Windows sysadmin principal, host) whose
    host resolves to a collected computer; SQL-auth logins and principals with
    no SID are counted but produce no row (no graph node to attach to).
    """
    instances = discover_instances(objects)
    sql_admins: list[dict] = []
    reachable = 0
    sysadmin_count = 0
    seen: set[tuple[str, str]] = set()
    for inst in instances:
        res = enumerate_sysadmins(inst, creds, timeout=timeout,
                                  query_timeout=query_timeout,
                                  client_factory=client_factory)
        if res.reachable:
            reachable += 1
        for admin in res.sysadmins:
            sysadmin_count += 1
            sid = admin["sid"]
            if not sid or not inst.computer_sid:
                continue
            key = (sid, inst.computer_sid)
            if key in seen:
                continue
            seen.add(key)
            sql_admins.append({
                "principal_sid": sid,
                "host": inst.host,
                "computer_sid": inst.computer_sid,
                "login_name": admin["login_name"],
            })
    stats = {"instances": len(instances), "reachable": reachable,
             "sysadmins": sysadmin_count, "edges": len(sql_admins)}
    return sql_admins, stats
