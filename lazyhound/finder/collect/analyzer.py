"""Post-collection attack path analyzer.

Loads JSON files produced by the collector and runs multiple BloodHound-style
checks to identify privilege escalation paths, dangerous configurations, and
Kerberos attack surfaces.

Checks implemented (see CHECK_REGISTRY for the full list):
  1.  acl           — WriteDACL, WriteOwner, GenericAll/Write, dangerous
                       extended rights, targeted WriteProperty
  2.  kerberoast    — Kerberoastable users (SPN set)
  3.  asrep         — AS-REP roastable users (pre-auth disabled)
  4.  unconstrained — Unconstrained delegation
  5.  constrained   — Constrained delegation (with protocol-transition)
  6.  rbcd          — Resource-based constrained delegation
  7.  membership    — Domain Admin nested group membership paths
  8.  config        — Dangerous configurations (PASSWD_NOTREQD, adminCount,
                       DONT_EXPIRE_PASSWORD, reversible encryption, DES-only)
  9.  ownership     — Object ownership abuse
 10.  gpo           — GPO abuse paths
 11.  ou            — OU control and AdminSDHolder
 12.  dcsync        — DCSync / replication rights
 13.  laps          — LAPS password read (ms-Mcs-AdmPwd, ms-LAPS-Password)
 14.  gmsa          — gMSA password read (msDS-ManagedPassword)
 15.  adcs          — ADCS certificate abuse (ESC1-ESC4, ESC6a/b, ESC7,
                       ESC9a, ESC10a/b, ESC13, GoldenCert, WritePKI flags)
 16.  trust         — Trust and forest trust abuse
 17.  shortest-path — Shortest attack paths to high-value targets
 18.  blast-radius  — Blast radius from owned/compromised principals
 19.  correlation   — Cross-correlation of compound risks
"""

from __future__ import annotations

import json
import re
from collections import OrderedDict, defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Callable

from ..security import (
    AccessMask,
    UAC,
    GUID_DS_REPL_GET_CHANGES,
    GUID_DS_REPL_GET_CHANGES_ALL,
    GUID_DS_REPL_GET_CHANGES_FILTERED,
    GUID_FORCE_CHANGE_PASSWORD,
    GUID_MEMBER,
    GUID_SPN,
    GUID_MSDS_ALLOWED_TO_ACT,
    GUID_MSDS_KEY_CREDENTIAL_LINK,
    GUID_GPLINK,
    GUID_ACCOUNT_RESTRICTIONS,
    GUID_ENROLL,
    GUID_AUTOENROLL,
    GUID_LABELS,
    GUID_LAPS_LEGACY,
    GUID_LAPS_PASSWORD,
    GUID_LAPS_ENCRYPTED_PASSWORD,
    GUID_GMSA_MANAGED_PASSWORD,
    GUID_PKI_NAME_FLAG,
    GUID_PKI_ENROLLMENT_FLAG,
)
from ..tier_zero import (
    TIER_ZERO_RIDS,
    TIER_ZERO_SIDS,
    is_tier_zero_object,
    is_tier_zero_sid,
)

# ---------------------------------------------------------------------------
# Well-known SIDs / RIDs
# ---------------------------------------------------------------------------
WELL_KNOWN_SIDS = {
    "S-1-0-0": "Nobody",
    "S-1-1-0": "Everyone",
    "S-1-3-0": "CREATOR OWNER",
    "S-1-3-1": "CREATOR GROUP",
    "S-1-5-7": "ANONYMOUS LOGON",
    "S-1-5-9": "ENTERPRISE DOMAIN CONTROLLERS",
    "S-1-5-10": "NT AUTHORITY\\SELF",
    "S-1-5-11": "NT AUTHORITY\\Authenticated Users",
    "S-1-5-18": "NT AUTHORITY\\SYSTEM",
    "S-1-5-19": "NT AUTHORITY\\LOCAL SERVICE",
    "S-1-5-20": "NT AUTHORITY\\NETWORK SERVICE",
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-32-546": "BUILTIN\\Guests",
    "S-1-5-32-547": "BUILTIN\\Power Users",
    "S-1-5-32-548": "BUILTIN\\Account Operators",
    "S-1-5-32-549": "BUILTIN\\Server Operators",
    "S-1-5-32-550": "BUILTIN\\Print Operators",
    "S-1-5-32-551": "BUILTIN\\Backup Operators",
    "S-1-5-32-552": "BUILTIN\\Replicators",
    "S-1-5-32-554": "BUILTIN\\Pre-Windows 2000 Compatible Access",
    "S-1-5-32-555": "BUILTIN\\Remote Desktop Users",
    "S-1-5-32-556": "BUILTIN\\Network Configuration Operators",
    "S-1-5-32-557": "BUILTIN\\Incoming Forest Trust Builders",
    "S-1-5-32-558": "BUILTIN\\Performance Monitor Users",
    "S-1-5-32-559": "BUILTIN\\Performance Log Users",
    "S-1-5-32-560": "BUILTIN\\Windows Authorization Access Group",
    "S-1-5-32-561": "BUILTIN\\Terminal Server License Servers",
    "S-1-5-32-562": "BUILTIN\\Distributed COM Users",
    "S-1-5-32-568": "BUILTIN\\IIS_IUSRS",
    "S-1-5-32-569": "BUILTIN\\Cryptographic Operators",
    "S-1-5-32-573": "BUILTIN\\Event Log Readers",
    "S-1-5-32-574": "BUILTIN\\Certificate Service DCOM Access",
    "S-1-5-32-575": "BUILTIN\\RDS Remote Access Servers",
    "S-1-5-32-576": "BUILTIN\\RDS Endpoint Servers",
    "S-1-5-32-577": "BUILTIN\\RDS Management Servers",
    "S-1-5-32-578": "BUILTIN\\Hyper-V Administrators",
    "S-1-5-32-579": "BUILTIN\\Access Control Assistance Operators",
    "S-1-5-32-580": "BUILTIN\\Remote Management Users",
}

PRIVILEGED_RIDS = {
    498: "Enterprise Read-only Domain Controllers",
    500: "Administrator",
    502: "krbtgt",
    512: "Domain Admins",
    513: "Domain Users",
    514: "Domain Guests",
    515: "Domain Computers",
    516: "Domain Controllers",
    517: "Cert Publishers",
    518: "Schema Admins",
    519: "Enterprise Admins",
    520: "Group Policy Creator Owners",
    521: "Read-only Domain Controllers",
    522: "Cloneable Domain Controllers",
    525: "Protected Users",
    526: "Key Admins",
    527: "Enterprise Key Admins",
    553: "RAS and IAS Servers",
    571: "Allowed RODC Password Replication Group",
    572: "Denied RODC Password Replication Group",
}

# RIDs considered high-value targets (DA-level).
# Can be extended at runtime via ``extend_high_value_rids()``.
HIGH_VALUE_RIDS: set[int] = set(TIER_ZERO_RIDS)

# Maximum BFS depth for shortest-path and blast-radius checks.
# These can be overridden via ``set_graph_depth_limits()``.
SHORTEST_PATH_MAX_DEPTH: int = 8
BLAST_RADIUS_MAX_DEPTH: int = 10

# ---------------------------------------------------------------------------
# Edge weights for Dijkstra-based path analysis
# ---------------------------------------------------------------------------
# Lower weight = easier to exploit.  Weights reflect real-world difficulty:
#   1.0 — Trivially exploitable (GenericAll, MemberOf, Owns)
#   2.0 — Easy exploitation with standard tools (WriteDACL, ForceChangePassword)
#   3.0 — Requires specific conditions (constrained delegation, RBCD)
#   4.0 — Requires network access or credentials (HasSession, AdminTo)
#   5.0 — Structural/informational edges (Contains, GPLink)
EDGE_WEIGHTS: dict[str, float] = {
    "MemberOf": 1.0,
    "GenericAll": 1.0,
    "Owns": 1.0,
    "WriteDACL": 1.5,
    "WriteOwner": 1.5,
    "GenericWrite": 1.5,
    "WriteAllProperties": 1.5,
    "AllExtendedRights": 1.5,
    "ForceChangePassword": 2.0,
    "DS-Replication-Get-Changes": 2.0,
    "DS-Replication-Get-Changes-All": 2.0,
    "WriteShadowCredentials": 2.0,
    "ADCSESC1": 2.0,
    "ADCSESC2": 2.0,
    "ADCSESC3": 2.0,
    "ADCSESC4": 2.0,
    "ADCSESC11": 2.0,
    "ADCSESC16": 2.0,
    "ADCSESC7": 2.0,
    "ADCSGoldenCert": 2.0,
    "HostsCAService": 1.0,
    "RootCAFor": 1.0,
    "NTAuthStoreFor": 1.0,
    "TrustedForNTAuth": 1.0,
    "EnterpriseCAFor": 1.0,
    "IssuedSignedBy": 1.0,
    "CoerceToTGT": 3.0,
    "CoerceAndRelayNTLMToLDAP": 2.0,
    "CoerceAndRelayNTLMToLDAPS": 2.0,
    "CoerceAndRelayNTLMToSMB": 2.5,
    "AllowedToDelegate": 3.0,
    "AllowedToDelegate+S4U": 2.5,
    "AllowedToAct": 3.0,
    "AddAllowedToAct": 3.0,
    "HasSIDHistory": 2.0,
    "HasSession": 4.0,
    "AdminTo": 3.0,
    "SQLAdmin": 3.0,
    # MSSQL plane
    "MSSQL_HasLogin": 1.0,
    "MSSQL_Connect": 1.0,
    "MSSQL_HostFor": 1.0,
    "MSSQL_ControlServer": 2.0,
    "MSSQL_ExecuteAs": 2.0,
    "MSSQL_Impersonate": 2.0,
    "MSSQL_ImpersonateAnyLogin": 2.0,
    "MSSQL_LinkedAsAdmin": 2.0,
    "MSSQL_LinkedTo": 2.5,
    "MSSQL_ExecuteOnHost": 3.0,
    "MSSQL_ControlDB": 2.0,
    "MSSQL_Contains": 1.0,
    "MSSQL_IsMappedTo": 1.0,
    "CoerceAndRelayToMSSQL": 4.0,
    # SCCM plane
    "SCCM_AssignAllPermissions": 1.0,
    "SCCM_AllPermissions": 1.0,
    "SCCM_FullAdministrator": 1.0,
    "SCCM_IsMappedTo": 1.0,
    "SCCM_AdminsReplicatedTo": 1.0,
    "SCCM_CoerceAndRelayToSMB": 4.0,
    "SCCM_CoerceAndRelayToAdminService": 4.0,
    "SCCM_Contains": 1.0,
    "SCCM_HasClient": 1.0,
    "SCCM_SameHostAs": 1.0,
    "CanRDP": 4.0,
    "ExecuteDCOM": 4.0,
    "CanPSRemote": 4.0,
    "GPLink": 5.0,
    "Contains": 5.0,
    "CanApplyGPO": 2.0,
    "GPOAppliesTo": 2.0,
    "DCFor": 1.0,
    "AZMGAddMember": 2.0,
    "AZMGAddOwner": 2.0,
    "OwnsLimitedRights": 3.0,
    "WriteOwnerLimitedRights": 3.0,
    "WriteAccountRestrictions": 2.0,
    "SameForestTrust": 1.0,
    "CrossForestTrust": 4.0,
    "SpoofSIDHistory": 2.0,
    "AbuseTGTDelegation": 2.0,
    "AZContains": 1.0,
    "AZGetSecrets": 2.0,
    "AZGetKeys": 2.0,
    "AZGetCertificates": 2.0,
    "AZExecuteCommand": 2.0,
    "AZNodeResourceGroup": 1.0,
}
DEFAULT_EDGE_WEIGHT = 3.0


def get_edge_weight(label: str) -> float:
    """Return the exploitation difficulty weight for an edge label.

    Handles WriteProperty:*, ADCS*, SyncedTo* and AZ* label families.
    """
    if label in EDGE_WEIGHTS:
        return EDGE_WEIGHTS[label]
    # WriteProperty:<attr> edges
    if label.startswith("WriteProperty:"):
        return 2.0
    # Any ADCS ESC edge (ADCSESC6/9/10/13 etc.) — easy with Certipy/Certify
    if label.startswith("ADCS"):
        return 2.0
    # Hybrid sync bridge — trivial to traverse if you own the synced account
    if label.startswith("SyncedTo"):
        return 1.0
    # Azure/Entra edges (AZMemberOf, AZHasRole, AZOwns, AZRoleAssignment, ...)
    if label.startswith("AZ"):
        return 2.0
    return DEFAULT_EDGE_WEIGHT

# Well-known SIDs that are high-value (seeded from the shared Tier Zero set)
HIGH_VALUE_SIDS: set[str] = set(TIER_ZERO_SIDS)


# ---------------------------------------------------------------------------
# Severity & categories
# ---------------------------------------------------------------------------
class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    INFO = "info"


class Category(str, Enum):
    ACL_ABUSE = "ACL Abuse"
    KERBEROAST = "Kerberoasting"
    ASREP_ROAST = "AS-REP Roasting"
    UNCONSTRAINED_DELEG = "Unconstrained Delegation"
    CONSTRAINED_DELEG = "Constrained Delegation"
    RBCD = "Resource-Based Constrained Delegation"
    GROUP_MEMBERSHIP = "Nested DA Group Membership"
    DANGEROUS_CONFIG = "Dangerous Configuration"
    OWNERSHIP = "Object Ownership"
    GPO_ABUSE = "GPO Abuse"
    OU_CONTROL = "OU Control"
    DCSYNC = "DCSync / Replication"
    LAPS_READ = "LAPS Password Read"
    GMSA_READ = "gMSA Password Read"
    ADCS_ABUSE = "ADCS Certificate Abuse"
    TRUST_ABUSE = "Trust Abuse"
    SESSION_ABUSE = "Session Abuse (Credential Theft)"
    LOCAL_ACCESS = "Local Group Access"
    SHORTEST_PATH = "Shortest Path to DA"
    BLAST_RADIUS = "Blast Radius (Owned)"
    CROSS_CORRELATION = "Cross-Correlated Risk"
    HYBRID_SYNC = "Hybrid Sync Risk"
    AZURE_PRIVILEGE = "Azure/Entra Privilege"
    DMSA_ABUSE = "dMSA / BadSuccessor"
    NTLM_RELAY = "NTLM Relay (Coercion)"
    SCCM_ABUSE = "SCCM Abuse"
    MSSQL_ABUSE = "MSSQL Abuse"

    @property
    def slug(self) -> str:
        """Space-free, copy-pasteable identifier (e.g. 'shortest_path').

        This is the canonical token for ``paths --category <slug>`` and for
        tab-completion; the enum *value* stays human-readable for display."""
        return self.name.lower()

    @classmethod
    def from_token(cls, token: str) -> "Category | None":
        """Resolve a user-supplied token to a Category by slug (exact or
        unique prefix) or substring of the human name. None if ambiguous/none."""
        t = token.strip().lower().replace("-", "_")
        if not t:
            return None
        for c in cls:
            if c.slug == t:
                return c
        matches = [c for c in cls if c.slug.startswith(t)]
        if len(matches) == 1:
            return matches[0]
        return None


# ---------------------------------------------------------------------------
# Finding & result dataclasses
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    """A single attack path finding."""

    category: Category
    severity: Severity
    principal_sid: str          # SID of the affected principal
    principal_name: str         # Resolved name
    target_dn: str              # DN of the target object (or "" for config findings)
    target_name: str            # Name of target
    target_class: str           # Object class
    description: str            # Human-readable description of the finding
    rights: list[str] = field(default_factory=list)
    inherited: bool = False
    is_builtin: bool = False
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """JSON-friendly projection of the finding (enums rendered as values)."""
        return {
            "category": self.category.value,
            "severity": self.severity.value,
            "principal_sid": self.principal_sid,
            "principal_name": self.principal_name,
            "target_dn": self.target_dn,
            "target_name": self.target_name,
            "target_class": self.target_class,
            "description": self.description,
            "rights": list(self.rights),
            "inherited": self.inherited,
            "is_builtin": self.is_builtin,
            "details": self.details,
        }


@dataclass
class AnalysisResult:
    """Container for all findings from a single analysis run."""

    domain: str
    source_file: str
    collection_id: str = ""
    findings: list[Finding] = field(default_factory=list)
    owned_sids: set[str] = field(default_factory=set)
    total_objects: int = 0
    tier_zero_suppressed: int = 0  # actor findings hidden (already Tier Zero)
    expansion_rolled_up: bool = False   # expansion exceeded cap -> per-class rollup
    expansion_projected: int = 0        # projected effective-finding count
    expansion_cap: int = 0              # cap in effect for this run

    @property
    def actionable(self) -> list[Finding]:
        """Findings where the principal is NOT a built-in privileged principal."""
        return [f for f in self.findings if not f.is_builtin]

    @property
    def builtin(self) -> list[Finding]:
        return [f for f in self.findings if f.is_builtin]

    def by_category(self) -> dict[Category, list[Finding]]:
        groups: dict[Category, list[Finding]] = {}
        for f in self.findings:
            groups.setdefault(f.category, []).append(f)
        return groups

    def by_severity(self) -> dict[Severity, list[Finding]]:
        groups: dict[Severity, list[Finding]] = {}
        for f in self.findings:
            groups.setdefault(f.severity, []).append(f)
        return groups


# ---------------------------------------------------------------------------
# Check registry infrastructure
# ---------------------------------------------------------------------------
@dataclass
class CheckDef:
    """Definition of a single analysis check."""

    name: str
    description: str
    func: Callable[..., list[Finding]]
    is_meta: bool = False  # Meta checks operate on findings, not objects
    category: str = ""  # category tag for filtering (e.g. "acl", "kerberos")


# Map check names to category tags for --categories filtering.
_CHECK_CATEGORIES: dict[str, str] = {
    "acl": "acl",
    "kerberoast": "kerberos",
    "asrep": "kerberos",
    "unconstrained": "delegation",
    "constrained": "delegation",
    "rbcd": "delegation",
    "membership": "membership",
    "config": "config",
    "ownership": "acl",
    "gpo": "gpo",
    "ou": "ou",
    "dcsync": "dcsync",
    "laps": "laps",
    "gmsa": "gmsa",
    "smsa": "gmsa",
    "adcs": "adcs",
    "certifried": "adcs",
    "dmsa": "dmsa",
    "trust": "trust",
    "sessions": "sessions",
    "local-access": "local-access",
    "shortest-path": "paths",
    "blast-radius": "paths",
    "correlation": "meta",
    "hybrid-sync": "hybrid",
    "azure-globaladmin": "azure",
    "azure-app-abuse": "azure",
    "azure-graph-approles": "azure",
    "azure-managed-identity": "azure",
    "azure-keyvault-dataplane": "azure",
    "azure-execute-command": "azure",
    "mssql-sqladmin": "local-access",
    "mssql": "mssql",
    "azure-dynamic-group": "azure",
    "azure-conditional-access": "azure",
    "azure-federation": "azure",
    "seamless-sso": "hybrid",
    "azure-cross-tenant-sync": "azure",
    "azure-admin-units": "azure",
}


# The finding Category each check emits — the slug shown in the 'paths' /
# 'export --category' views. This is the bridge between a check's *id* (used by
# 'run --checks <id>') and the finding *category slug* (used by
# 'paths --category <slug>'), so 'checks' can show both vocabularies. Kept in
# sync with the registry by test_checks_registry (asserts full coverage, no
# drift). The two azure checks both surface under 'azure_privilege'.
_CHECK_FINDING_CATEGORY: dict[str, str] = {
    "acl": "acl_abuse",
    "kerberoast": "kerberoast",
    "asrep": "asrep_roast",
    "unconstrained": "unconstrained_deleg",
    "constrained": "constrained_deleg",
    "rbcd": "rbcd",
    "membership": "group_membership",
    "config": "dangerous_config",
    "ownership": "ownership",
    "gpo": "gpo_abuse",
    "ou": "ou_control",
    "dcsync": "dcsync",
    "laps": "laps_read",
    "gmsa": "gmsa_read",
    "smsa": "gmsa_read",
    "adcs": "adcs_abuse",
    "certifried": "adcs_abuse",
    "dmsa": "dmsa_abuse",
    "trust": "trust_abuse",
    "ntlm-relay": "ntlm_relay",
    "sccm": "sccm_abuse",
    "sessions": "session_abuse",
    "local-access": "local_access",
    "shortest-path": "shortest_path",
    "blast-radius": "blast_radius",
    "correlation": "cross_correlation",
    "hybrid-sync": "hybrid_sync",
    "azure-globaladmin": "azure_privilege",
    "azure-app-abuse": "azure_privilege",
    "azure-graph-approles": "azure_privilege",
    "azure-managed-identity": "azure_privilege",
    "azure-keyvault-dataplane": "azure_privilege",
    "azure-execute-command": "azure_privilege",
    "mssql-sqladmin": "local_access",
    "mssql": "mssql_abuse",
    "azure-dynamic-group": "azure_privilege",
    "azure-conditional-access": "azure_privilege",
    "azure-federation": "azure_privilege",
    "seamless-sso": "hybrid_sync",
    "azure-cross-tenant-sync": "azure_privilege",
    "azure-admin-units": "azure_privilege",
}


def finding_category_slug(check_name: str) -> str:
    """The finding-category slug a check surfaces under (for 'paths --category').
    '' if the check has no fixed category (meta/graph checks may vary)."""
    return _CHECK_FINDING_CATEGORY.get(check_name, "")


# ---------------------------------------------------------------------------
# Name resolution helpers
# ---------------------------------------------------------------------------
def _resolve_name(sid: str | None, sid_map: dict[str, str], domain: str = "") -> str:
    if not sid:
        return sid or ""
    if sid in sid_map:
        return sid_map[sid]
    if sid in WELL_KNOWN_SIDS:
        return WELL_KNOWN_SIDS[sid]
    parts = sid.rsplit("-", 1)
    if len(parts) == 2:
        try:
            rid = int(parts[1])
            if rid in PRIVILEGED_RIDS:
                prefix = f"{domain}\\" if domain else ""
                return f"{prefix}{PRIVILEGED_RIDS[rid]}"
        except ValueError:
            pass
    return sid


def _is_builtin(sid: str | None) -> bool:
    if not sid:
        return False
    if sid in WELL_KNOWN_SIDS:
        return True
    parts = sid.rsplit("-", 1)
    if len(parts) == 2:
        try:
            rid = int(parts[1])
            if rid in PRIVILEGED_RIDS:
                return True
        except ValueError:
            pass
    return False


def _is_high_value(sid: str | None) -> bool:
    """Check if a SID represents a high-value target (DA-equivalent)."""
    if not sid:
        return False
    if sid in HIGH_VALUE_SIDS:
        return True
    # BloodHound CE prefixes well-known SIDs with the domain
    # (e.g. "CORP.LOCAL-S-1-5-32-544"); match those by suffix.
    for wk in HIGH_VALUE_SIDS:
        if sid.endswith("-" + wk):
            return True
    parts = sid.rsplit("-", 1)
    if len(parts) == 2:
        try:
            rid = int(parts[1])
            return rid in HIGH_VALUE_RIDS
        except ValueError:
            pass
    return False


def _adcs_enroller_privileged(sid: str | None) -> bool:
    """Whether an ADCS enroll/write grant to *sid* is NOT an escalation.

    ESC1/2/3/4 are dangerous precisely because a BROAD, low-privilege principal
    (Domain Users 513, Domain Computers 515, Authenticated Users S-1-5-11) can
    enroll in / write to a vulnerable template. ``_is_builtin`` treats those
    groups as privileged and would suppress the finding — hiding the whole
    point of the attack. A finding is only uninteresting when the principal is
    ALREADY Tier Zero (Domain/Enterprise Admins, Administrators), so gate on
    high-value membership instead of "builtin".
    """
    return _is_high_value(sid)


def _get_uac(obj: dict) -> int:
    """Extract userAccountControl as int from an object."""
    raw = obj.get("properties", {}).get("userAccountControl", 0)
    if isinstance(raw, int):
        return raw
    try:
        return int(raw)
    except (ValueError, TypeError):
        return 0


# ---------------------------------------------------------------------------
# Group membership graph
# ---------------------------------------------------------------------------
def _build_group_graph(objects: list[dict]) -> tuple[
    dict[str, set[str]],   # sid -> set of group SIDs this sid is a direct member of
    dict[str, str],        # sid -> name
    dict[str, str],        # dn_lower -> sid
]:
    """Build membership graph from collected objects.

    Returns:
        member_of: maps principal SID -> set of group SIDs it directly belongs to
        sid_names: maps SID -> display name
        dn_to_sid: maps lowercased DN -> SID

    Cached by objects identity — callers only read the result.
    """
    _gk = id(objects)
    _gh = _GROUP_GRAPH_CACHE.get(_gk)
    if _gh is not None and _gh[0] is objects:
        _GROUP_GRAPH_CACHE.move_to_end(_gk)
        return _gh[1]

    dn_to_sid: dict[str, str] = {}
    sid_names: dict[str, str] = {}
    group_members: dict[str, list[str]] = {}  # group SID -> list of member DNs

    for obj in objects:
        sid = obj.get("object_sid") or ""
        dn = obj.get("dn", "")
        name = obj.get("name", dn)
        if sid:
            sid_names[sid] = name
            if dn:
                dn_to_sid[dn.lower()] = sid

        if obj.get("object_class") == "group":
            raw_members = obj.get("properties", {}).get("member", [])
            if isinstance(raw_members, str):
                raw_members = [raw_members]
            if sid:
                group_members[sid] = [m.lower() for m in raw_members if m]

    # Build member_of: for each member DN found in a group, record the group SID
    # Also handle member lists containing SIDs directly (e.g. from BH import)
    member_of: dict[str, set[str]] = defaultdict(set)
    for group_sid, member_dns in group_members.items():
        for mdn in member_dns:
            msid = dn_to_sid.get(mdn)
            if msid:
                member_of[msid].add(group_sid)
            elif mdn.startswith("s-1-") or mdn.startswith("S-1-"):
                # Member value is already a SID (e.g. from BloodHound import)
                # SIDs are stored uppercased in sid_names, but lowercased here
                sid_upper = mdn.upper()
                if sid_upper in sid_names:
                    member_of[sid_upper].add(group_sid)

    # Handle primaryGroupID: users/computers have an implicit membership in
    # their primary group (typically Domain Users RID 513 or Domain Computers
    # RID 515).  The primary group does NOT list them in its "member" attribute.
    # For collections that predate primaryGroupID collection, fall back to the
    # AD defaults: RID 513 for users, RID 515 for computers.
    _DEFAULT_PRIMARY_GROUP: dict[str, int] = {"user": 513, "computer": 515}
    for obj in objects:
        sid = obj.get("object_sid") or ""
        if not sid:
            continue
        pgid = obj.get("properties", {}).get("primaryGroupID")
        if pgid is not None:
            try:
                rid = int(pgid)
            except (ValueError, TypeError):
                continue
        else:
            # Fall back to AD default for the object class
            cls = obj.get("object_class", "")
            rid = _DEFAULT_PRIMARY_GROUP.get(cls)  # type: ignore[arg-type]
            if rid is None:
                continue
        # Derive domain SID from the object SID (everything before the last RID)
        parts = sid.rsplit("-", 1)
        if len(parts) == 2:
            primary_group_sid = f"{parts[0]}-{rid}"
            if primary_group_sid in sid_names:
                member_of[sid].add(primary_group_sid)

    _res = (dict(member_of), sid_names, dn_to_sid)
    _GROUP_GRAPH_CACHE[_gk] = (objects, _res)
    _GROUP_GRAPH_CACHE.move_to_end(_gk)
    while len(_GROUP_GRAPH_CACHE) > _GRAPH_CACHE_MAX:
        _GROUP_GRAPH_CACHE.popitem(last=False)
    return _res


def _resolve_nested_groups(
    start_sid: str,
    member_of: dict[str, set[str]],
    target_sids: set[str],
    max_depth: int = 20,
) -> list[list[str]] | None:
    """Find all paths from start_sid to any target_sid through nested group membership.

    Returns a list of paths (each path is a list of SIDs from start to target),
    or None if no path exists.
    """
    paths: list[list[str]] = []

    def _dfs(current: str, path: list[str], visited: set[str]) -> None:
        if len(path) > max_depth:
            return
        if current in target_sids:
            paths.append(list(path))
            return
        for group_sid in member_of.get(current, set()):
            if group_sid not in visited:
                visited.add(group_sid)
                path.append(group_sid)
                _dfs(group_sid, path, visited)
                path.pop()
                visited.discard(group_sid)

    _dfs(start_sid, [start_sid], {start_sid})
    return paths if paths else None


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Shared helpers used by multiple checks
# ---------------------------------------------------------------------------

def _can_enroll(ace: dict) -> bool:
    """Return True if *ace* grants enrollment rights on a certificate template."""
    if "ALLOWED" not in ace.get("ace_type", ""):
        return False
    mask = ace.get("access_mask", 0)
    if mask & AccessMask.GENERIC_ALL:
        return True
    if mask & AccessMask.DS_CONTROL_ACCESS:
        object_type = ace.get("object_type")
        if object_type in (GUID_ENROLL, GUID_AUTOENROLL, None):
            return True
    return False


def _extract_acl_rights(ace: dict) -> list[str]:
    """Extract meaningful attack-relevant rights from an ACE.

    Returns a list of right labels (e.g. ``["GenericAll", "WriteDACL"]``).
    Used by GPO abuse, OU control, ADCS ESC4, and attack-graph checks.
    """
    mask = ace.get("access_mask", 0)
    rights: list[str] = []
    if mask & AccessMask.GENERIC_ALL:
        rights.append("GenericAll")
    if mask & AccessMask.GENERIC_WRITE:
        rights.append("GenericWrite")
    if mask & AccessMask.WRITE_DAC:
        rights.append("WriteDACL")
    if mask & AccessMask.WRITE_OWNER:
        rights.append("WriteOwner")
    if mask & AccessMask.DS_WRITE_PROPERTY:
        obj_type = ace.get("object_type")
        if obj_type is None and "GenericWrite" not in rights:
            rights.append("WriteAllProperties")
    return rights


# Masks that grant meaningful attack-relevant control
_DANGEROUS_MASKS = (
    AccessMask.GENERIC_ALL
    | AccessMask.GENERIC_WRITE
    | AccessMask.WRITE_DAC
    | AccessMask.WRITE_OWNER
    | AccessMask.DS_CONTROL_ACCESS
    | AccessMask.DS_WRITE_PROPERTY
    | AccessMask.DS_SELF
)

# Extended right GUIDs that are dangerous when granted via DS_CONTROL_ACCESS
_DANGEROUS_EXTENDED_RIGHTS = {
    GUID_DS_REPL_GET_CHANGES,
    GUID_DS_REPL_GET_CHANGES_ALL,
    GUID_DS_REPL_GET_CHANGES_FILTERED,
    GUID_FORCE_CHANGE_PASSWORD,
}

# WriteProperty GUIDs that are dangerous
_DANGEROUS_WRITE_PROPS = {
    GUID_MEMBER,
    GUID_SPN,
    GUID_MSDS_ALLOWED_TO_ACT,
    GUID_MSDS_KEY_CREDENTIAL_LINK,
    GUID_ACCOUNT_RESTRICTIONS,
    GUID_GPLINK,
}


def _check_acl_abuse(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
    *,
    aggregate: set[str] | None = None,
) -> list[Finding]:
    """Check 1: Comprehensive ACL abuse detection.

    Detects GenericAll, GenericWrite, WriteDACL, WriteOwner, dangerous extended
    rights (DCSync, ForceChangePassword), and targeted WriteProperty on
    sensitive attributes.

    When ``acl_abuse`` is in ``aggregate``, findings are collapsed *inline* by
    (trustee, rights, target-class) — the check accumulates counts instead of
    emitting one Finding per ACE, so peak memory is the aggregated count (a few
    thousand) rather than the raw ACE count (millions on large collections).
    """
    findings: list[Finding] = []
    _agg_acl = "acl_abuse" in aggregate if aggregate else False
    _acc: dict[tuple, dict] = {}   # (trustee_sid, sorted-rights, target_class) -> rollup

    for obj in objects:
        target_dn = obj.get("dn", "")
        target_name = obj.get("name", target_dn)
        target_class = obj.get("object_class", "unknown")
        target_sid = obj.get("object_sid") or ""
        target_is_hv = _is_high_value(target_sid) if target_sid else False

        for ace in obj.get("dacl", []):
            ace_type = ace.get("ace_type", "")
            if "ALLOWED" not in ace_type:
                continue

            mask = ace.get("access_mask", 0)
            if not (mask & _DANGEROUS_MASKS):
                continue

            trustee_sid = ace.get("trustee_sid", "")
            inherited = ace.get("inherited", False)
            object_type = ace.get("object_type")
            builtin = _is_builtin(trustee_sid)

            # Determine rights granted
            rights: list[str] = []
            descriptions: list[str] = []

            if mask & AccessMask.GENERIC_ALL:
                rights.append("GenericAll")
                descriptions.append("Full control")

            if mask & AccessMask.GENERIC_WRITE:
                rights.append("GenericWrite")
                descriptions.append("Write any property")

            if mask & AccessMask.WRITE_DAC:
                rights.append("WriteDACL")
                descriptions.append("Modify permissions")

            if mask & AccessMask.WRITE_OWNER:
                rights.append("WriteOwner")
                descriptions.append("Take ownership")

            # Extended rights (DS_CONTROL_ACCESS)
            if mask & AccessMask.DS_CONTROL_ACCESS:
                if object_type is None:
                    # No object_type = ALL extended rights
                    rights.append("AllExtendedRights")
                    descriptions.append("All extended rights (includes ForceChangePassword, DCSync)")
                elif object_type in _DANGEROUS_EXTENDED_RIGHTS:
                    label = GUID_LABELS.get(object_type, object_type)
                    rights.append(label)
                    descriptions.append(f"Extended right: {label}")
                else:
                    pass  # Non-dangerous extended right, but don't skip — ACE may have other flags

            # WriteProperty on specific dangerous attributes
            if mask & AccessMask.DS_WRITE_PROPERTY:
                if object_type is None:
                    # No object_type constraint = write ALL properties
                    if "GenericWrite" not in rights:
                        rights.append("WriteAllProperties")
                        descriptions.append("Write all properties")
                elif object_type in _DANGEROUS_WRITE_PROPS:
                    label = GUID_LABELS.get(object_type, object_type)
                    rights.append(f"WriteProperty:{label}")
                    descriptions.append(f"Write {label}")
                # else: non-dangerous WriteProperty — don't skip, DS_SELF may follow

            # Self / validated write (add-self to group)
            if mask & AccessMask.DS_SELF:
                if object_type == GUID_MEMBER or object_type is None:
                    rights.append("AddSelf")
                    descriptions.append("Add self to group")

            if not rights:
                continue

            # Determine severity
            severity = Severity.MEDIUM
            if "GenericAll" in rights or "AllExtendedRights" in rights:
                severity = Severity.CRITICAL if target_is_hv else Severity.HIGH
            elif "WriteDACL" in rights or "WriteOwner" in rights:
                severity = Severity.HIGH if target_is_hv else Severity.MEDIUM
            elif any(r.startswith("DS-Replication") for r in rights):
                severity = Severity.CRITICAL
            elif "User-Force-Change-Password" in rights:
                severity = Severity.HIGH

            trustee_name = _resolve_name(trustee_sid, sid_map, domain)

            if _agg_acl:
                # Inline rollup: accumulate counts, never materialise per-ACE Findings.
                akey = (trustee_sid, tuple(sorted(rights)), target_class)
                roll = _acc.get(akey)
                if roll is None:
                    _acc[akey] = roll = {"count": 0, "sev": severity, "name": trustee_name,
                                         "targets": [], "builtin": builtin}
                roll["count"] += 1
                if len(roll["targets"]) < 25:
                    roll["targets"].append(target_name)
                if _SEVERITY_ORDER.index(severity) < _SEVERITY_ORDER.index(roll["sev"]):
                    roll["sev"] = severity
                continue

            desc = f"{trustee_name} has {', '.join(rights)} on {target_name} ({target_class})"
            findings.append(Finding(
                category=Category.ACL_ABUSE,
                severity=severity,
                principal_sid=trustee_sid,
                principal_name=trustee_name,
                target_dn=target_dn,
                target_name=target_name,
                target_class=target_class,
                description=desc,
                rights=rights,
                inherited=inherited,
                is_builtin=builtin,
            ))

    if _agg_acl:
        for (tsid, rights_t, tclass), roll in _acc.items():
            noun = tclass or "object"
            sample = ", ".join(roll["targets"][:5]) + ("…" if roll["count"] > 5 else "")
            rlabel = "/".join(rights_t) if rights_t else Category.ACL_ABUSE.value
            findings.append(Finding(
                category=Category.ACL_ABUSE, severity=roll["sev"],
                principal_sid=tsid, principal_name=roll["name"],
                target_dn="", target_name=f"{roll['count']} {noun}s", target_class=tclass,
                description=(f"{roll['name']} has {rlabel} on {roll['count']} "
                             f"{noun}(s)" + (f" (e.g. {sample})" if sample else "")),
                rights=list(rights_t), is_builtin=roll["builtin"],
                details={"aggregated": True, "count": roll["count"],
                         "targets_sample": roll["targets"][:25]},
            ))

    return findings


def _check_kerberoastable(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check 2: Kerberoastable users -- user accounts with SPNs set."""
    findings: list[Finding] = []

    for obj in objects:
        if obj.get("object_class") != "user":
            continue

        props = obj.get("properties", {})
        spns = props.get("servicePrincipalName", [])
        if isinstance(spns, str):
            spns = [spns]
        if not spns:
            continue

        uac = _get_uac(obj)
        if uac & UAC.ACCOUNT_DISABLE:
            continue

        sid = obj.get("object_sid") or ""
        name = obj.get("name", obj.get("dn", ""))
        admin_count = props.get("adminCount", 0)
        try:
            admin_count = int(admin_count)
        except (ValueError, TypeError):
            admin_count = 0

        is_hv = _is_high_value(sid)
        severity = Severity.CRITICAL if is_hv else (Severity.HIGH if admin_count else Severity.MEDIUM)

        desc_parts = [f"{name} has SPN(s): {', '.join(spns[:3])}"]
        if len(spns) > 3:
            desc_parts[0] += f" (+{len(spns) - 3} more)"
        if admin_count:
            desc_parts.append("adminCount=1 (privileged)")
        if is_hv:
            desc_parts.append("HIGH-VALUE TARGET")

        findings.append(Finding(
            category=Category.KERBEROAST,
            severity=severity,
            principal_sid=sid,
            principal_name=name,
            target_dn=obj.get("dn", ""),
            target_name=name,
            target_class="user",
            description="; ".join(desc_parts),
            details={"spns": spns, "admin_count": admin_count},
        ))

    return findings


def _check_asrep_roastable(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check 3: AS-REP roastable users -- Kerberos pre-auth not required."""
    findings: list[Finding] = []

    for obj in objects:
        if obj.get("object_class") != "user":
            continue

        uac = _get_uac(obj)
        if not (uac & UAC.DONT_REQ_PREAUTH):
            continue
        if uac & UAC.ACCOUNT_DISABLE:
            continue

        sid = obj.get("object_sid") or ""
        name = obj.get("name", obj.get("dn", ""))
        is_hv = _is_high_value(sid)
        severity = Severity.CRITICAL if is_hv else Severity.HIGH

        findings.append(Finding(
            category=Category.ASREP_ROAST,
            severity=severity,
            principal_sid=sid,
            principal_name=name,
            target_dn=obj.get("dn", ""),
            target_name=name,
            target_class="user",
            description=f"{name} does not require Kerberos pre-authentication (AS-REP roastable)",
        ))

    return findings


def _check_ntlm_relay(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
    local_group_members: list[dict] | None = None,
) -> list[Finding]:
    """Coerce-and-relay to SMB / LDAP / LDAPS, from crawl relay_posture.

    Findings are emitted only where the target's signing / channel-binding
    posture is *known* not-enforced (mirrors ``_add_relay_edges``). LDAP/LDAPS
    require a WebClient-running DC (Decision B1) and are CRITICAL (domain
    takeover); SMB relay is HIGH, CRITICAL when the target is Tier 0.
    """
    findings: list[Finding] = []
    domain_sids = [o.get("object_sid") for o in objects
                   if o.get("object_class") == "domain" and o.get("object_sid")]
    if not domain_sids:
        return findings

    def _known_off(v) -> bool:
        if v is None:
            return False
        try:
            return int(v) != 2
        except (ValueError, TypeError):
            return False

    computers = [o for o in objects if o.get("object_class") == "computer"]
    comp_sids = {(o.get("object_sid") or "").upper() for o in computers
                 if o.get("object_sid")
                 and not (_get_uac(o) & UAC.ACCOUNT_DISABLE)}
    host_to_sid: dict[str, str] = {}
    for o in computers:
        sid = o.get("object_sid") or ""
        if not sid:
            continue
        props = o.get("properties", {})
        for key in (o.get("name"), (o.get("name") or "").rstrip("$"),
                    props.get("dNSHostName"), o.get("dNSHostName"),
                    (props.get("sAMAccountName") or "").rstrip("$")):
            if key:
                host_to_sid[str(key).lower()] = sid

    # --- SMB relay findings ---
    admins_on: dict[str, set[str]] = {}
    for m in local_group_members or []:
        if m.get("edge_type") != "AdminTo":
            continue
        t_sid = host_to_sid.get(str(m.get("target_host", "")).lower())
        if t_sid:
            admins_on.setdefault(t_sid.upper(), set()).add(
                str(m.get("member_sid", "")).upper())
    for o in computers:
        rp = o.get("relay_posture") or {}
        if rp.get("smb_signing_required") is not False:
            continue
        t_sid = o.get("object_sid") or ""
        victims = admins_on.get(t_sid.upper(), set())
        if not any(v in comp_sids and v != t_sid.upper() for v in victims):
            continue
        name = o.get("name", o.get("dn", ""))
        tier0 = _is_high_value(t_sid)
        findings.append(Finding(
            category=Category.NTLM_RELAY,
            severity=Severity.CRITICAL if tier0 else Severity.HIGH,
            principal_sid="S-1-5-11",
            principal_name="Authenticated Users",
            target_dn=o.get("dn", ""),
            target_name=name,
            target_class="computer",
            description=(
                f"CoerceAndRelayNTLMToSMB: '{name}' does not require SMB "
                "signing and a coercible computer is a local admin on it — "
                "coerce that computer and relay its NTLM to SMB on "
                f"'{name}' for local-admin access"
                + (" (Tier-0 target)" if tier0 else "")
            ),
            rights=["CoerceAndRelayNTLMToSMB"],
            details={"relay": "SMB", "target": name},
        ))

    # --- LDAP / LDAPS relay findings (per domain; B1: WebClient DC) ---
    dcs_by_domain: dict[str, list[dict]] = {}
    for o in computers:
        uac = _get_uac(o)
        if not (uac & UAC.SERVER_TRUST) or (uac & UAC.ACCOUNT_DISABLE):
            continue
        dom = _adcs_domain_sid_for(o.get("object_sid") or "", domain_sids)
        if dom:
            dcs_by_domain.setdefault(dom, []).append(o)
    for dom, dcs in dcs_by_domain.items():
        if not any((d.get("relay_posture") or {}).get("webclient_running") is True
                   for d in dcs):
            continue
        dname = _resolve_name(dom, sid_map, domain)
        for value_name, label in (("LDAPServerIntegrity", "LDAP"),
                                   ("LdapEnforceChannelBinding", "LDAPS")):
            if any(_known_off(((d.get("relay_posture") or {}).get("dc_registry") or {})
                              .get(value_name)) for d in dcs):
                findings.append(Finding(
                    category=Category.NTLM_RELAY,
                    severity=Severity.CRITICAL,
                    principal_sid="S-1-5-11",
                    principal_name="Authenticated Users",
                    target_dn="",
                    target_name=dname,
                    target_class="domain",
                    description=(
                        f"CoerceAndRelayNTLMTo{label}: a WebClient-running DC "
                        f"can be coerced over HTTP and relayed to {label} on a "
                        "DC that does not enforce "
                        + ("signing" if label == "LDAP" else "channel binding")
                        + " — write RBCD / shadow credential on a DC → domain "
                        "compromise"
                    ),
                    rights=[f"CoerceAndRelayNTLMTo{label}"],
                    details={"relay": label, "domain": dname},
                ))
    return findings


def _check_unconstrained_delegation(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check 4: Unconstrained delegation (excluding domain controllers)."""
    findings: list[Finding] = []

    for obj in objects:
        obj_class = obj.get("object_class", "")
        if obj_class not in ("user", "computer"):
            continue

        uac = _get_uac(obj)
        if not (uac & UAC.TRUSTED_FOR_DELEGATION):
            continue
        # Domain controllers (SERVER_TRUST) are expected to have this
        if uac & UAC.SERVER_TRUST:
            continue
        if uac & UAC.ACCOUNT_DISABLE:
            continue

        sid = obj.get("object_sid") or ""
        name = obj.get("name", obj.get("dn", ""))

        findings.append(Finding(
            category=Category.UNCONSTRAINED_DELEG,
            severity=Severity.CRITICAL,
            principal_sid=sid,
            principal_name=name,
            target_dn=obj.get("dn", ""),
            target_name=name,
            target_class=obj_class,
            description=f"{name} ({obj_class}) has unconstrained delegation — can capture TGTs",
        ))

    return findings


def _check_constrained_delegation(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check 5: Constrained delegation (msDS-AllowedToDelegateTo)."""
    findings: list[Finding] = []

    for obj in objects:
        obj_class = obj.get("object_class", "")
        if obj_class not in ("user", "computer"):
            continue

        props = obj.get("properties", {})
        delegate_to = props.get("msDS-AllowedToDelegateTo", [])
        if isinstance(delegate_to, str):
            delegate_to = [delegate_to]
        if not delegate_to:
            continue

        uac = _get_uac(obj)
        if uac & UAC.ACCOUNT_DISABLE:
            continue

        sid = obj.get("object_sid") or ""
        name = obj.get("name", obj.get("dn", ""))
        protocol_transition = bool(uac & UAC.TRUSTED_TO_AUTH_FOR_DELEGATION)

        severity = Severity.HIGH if protocol_transition else Severity.MEDIUM

        desc_parts = [f"{name} can delegate to: {', '.join(delegate_to[:3])}"]
        if len(delegate_to) > 3:
            desc_parts[0] += f" (+{len(delegate_to) - 3} more)"
        if protocol_transition:
            desc_parts.append("PROTOCOL TRANSITION enabled (T2A4D) — more dangerous")

        findings.append(Finding(
            category=Category.CONSTRAINED_DELEG,
            severity=severity,
            principal_sid=sid,
            principal_name=name,
            target_dn=obj.get("dn", ""),
            target_name=name,
            target_class=obj_class,
            description="; ".join(desc_parts),
            details={
                "delegate_to": delegate_to,
                "protocol_transition": protocol_transition,
            },
        ))

    return findings


def _check_rbcd(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check 6: Resource-based constrained delegation.

    Objects with msDS-AllowedToActOnBehalfOfOtherIdentity set allow the
    principals listed in that SD to impersonate any user to this object.
    """
    findings: list[Finding] = []

    for obj in objects:
        props = obj.get("properties", {})
        rbcd_raw = props.get("msDS-AllowedToActOnBehalfOfOtherIdentity")
        if not rbcd_raw:
            continue

        sid = obj.get("object_sid") or ""
        name = obj.get("name", obj.get("dn", ""))
        obj_class = obj.get("object_class", "")

        findings.append(Finding(
            category=Category.RBCD,
            severity=Severity.HIGH,
            principal_sid=sid,
            principal_name=name,
            target_dn=obj.get("dn", ""),
            target_name=name,
            target_class=obj_class,
            description=(
                f"{name} has msDS-AllowedToActOnBehalfOfOtherIdentity set — "
                "resource-based constrained delegation configured"
            ),
        ))

    return findings


# Groups whose membership confers full domain/forest admin — being a member
# (directly or nested) is effectively "you have DA", i.e. CRITICAL impact.
# (Domain Controllers/RODCs and the operator groups are high-value but NOT
# full-DA-by-membership, so they keep the info/nested-medium weighting.)
_FULL_ADMIN_RIDS = {512, 518, 519, 526, 527}   # Domain / Schema / Enterprise / Key / Ent-Key Admins
_FULL_ADMIN_SIDS = {"S-1-5-32-544"}            # BUILTIN\\Administrators


def _check_nested_da_membership(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check 7: All users that are members (directly or nested) of DA-equivalent groups."""
    member_of, sid_names, dn_to_sid = _build_group_graph(objects)

    # Identify the target group SIDs (DA, EA, SA, Administrators). Track which
    # of those are full-admin groups (membership == full DA) separately so we
    # can rate that membership CRITICAL.
    target_sids: set[str] = set()
    full_admin_sids: set[str] = set()
    for obj in objects:
        sid = obj.get("object_sid") or ""
        if not sid:
            continue
        parts = sid.rsplit("-", 1)
        if len(parts) == 2:
            try:
                rid = int(parts[1])
                if rid in HIGH_VALUE_RIDS:
                    target_sids.add(sid)
                    if rid in _FULL_ADMIN_RIDS:
                        full_admin_sids.add(sid)
            except ValueError:
                pass
        if sid in HIGH_VALUE_SIDS:
            target_sids.add(sid)
            if sid in _FULL_ADMIN_SIDS:
                full_admin_sids.add(sid)

    if not target_sids:
        return []

    findings: list[Finding] = []
    seen: set[str] = set()

    for obj in objects:
        if obj.get("object_class") not in ("user", "computer"):
            continue
        sid = obj.get("object_sid") or ""
        if not sid or sid in target_sids or sid in seen:
            continue

        paths = _resolve_nested_groups(sid, member_of, target_sids)
        if not paths:
            continue
        seen.add(sid)

        name = obj.get("name", obj.get("dn", ""))

        for path in paths:
            chain_names = [sid_names.get(s, s) for s in path]
            # The path head is this object; show its own name so the path stays
            # consistent with principal_name even when a SID is shared by
            # multiple objects (last-writer-wins sid_names would disagree).
            if chain_names:
                chain_names[0] = name
            chain_str = " → ".join(chain_names)
            target_sid = path[-1]
            target_name = sid_names.get(target_sid, target_sid)

            # Membership in a full-admin group (direct OR nested) is full
            # domain/forest compromise -> CRITICAL. Other high-value groups
            # (DCs, RODCs, operators) keep the info/nested-medium weighting.
            if target_sid in full_admin_sids:
                severity = Severity.CRITICAL
            elif len(path) > 2:
                severity = Severity.MEDIUM  # nested membership in a high-value group
            else:
                severity = Severity.INFO    # direct member of a non-full-admin HV group

            findings.append(Finding(
                category=Category.GROUP_MEMBERSHIP,
                severity=severity,
                principal_sid=sid,
                principal_name=name,
                target_dn="",
                target_name=target_name,
                target_class="group",
                description=f"Member of {target_name} via: {chain_str}",
                details={
                    "path": path,
                    "path_names": chain_names,
                    "depth": len(path) - 1,
                },
            ))

    return findings


def _check_dangerous_config(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check 8: Dangerous account configurations."""
    findings: list[Finding] = []

    for obj in objects:
        obj_class = obj.get("object_class", "")
        sid = obj.get("object_sid") or ""
        name = obj.get("name", obj.get("dn", ""))
        props = obj.get("properties", {})

        # Domain-level: MachineAccountQuota > 0
        if obj_class == "domain":
            maq = props.get("ms-DS-MachineAccountQuota", 0)
            try:
                maq = int(maq)
            except (ValueError, TypeError):
                maq = 0
            if maq > 0:
                findings.append(Finding(
                    category=Category.DANGEROUS_CONFIG,
                    severity=Severity.MEDIUM,
                    principal_sid=sid,
                    principal_name=name,
                    target_dn=obj.get("dn", ""),
                    target_name=name,
                    target_class="domain",
                    description=(
                        f"ms-DS-MachineAccountQuota = {maq} — any authenticated user can "
                        "create machine accounts, enabling RBCD, noPac / sAMAccountName "
                        "spoofing (CVE-2021-42278/42287) and Certifried (CVE-2022-26923)"
                    ),
                    details={"machine_account_quota": maq,
                             "attack_vectors": ["RBCD", "noPac", "Certifried"]},
                ))
            continue

        if obj_class not in ("user", "computer"):
            continue

        uac = _get_uac(obj)
        if uac & UAC.ACCOUNT_DISABLE:
            continue

        # PASSWORD_NOT_REQUIRED
        if uac & UAC.PASSWD_NOTREQD:
            findings.append(Finding(
                category=Category.DANGEROUS_CONFIG,
                severity=Severity.HIGH,
                principal_sid=sid,
                principal_name=name,
                target_dn=obj.get("dn", ""),
                target_name=name,
                target_class=obj_class,
                description=f"{name} has PASSWORD_NOT_REQUIRED flag set",
            ))

        # Orphaned adminCount -- adminCount=1 on non-privileged accounts
        admin_count = props.get("adminCount", 0)
        try:
            admin_count = int(admin_count)
        except (ValueError, TypeError):
            admin_count = 0
        if admin_count and not _is_high_value(sid):
            findings.append(Finding(
                category=Category.DANGEROUS_CONFIG,
                severity=Severity.INFO,
                principal_sid=sid,
                principal_name=name,
                target_dn=obj.get("dn", ""),
                target_name=name,
                target_class=obj_class,
                description=f"{name} has adminCount=1 but is not a known privileged principal (orphaned AdminSDHolder)",
            ))

        # DONT_EXPIRE_PASSWORD
        if uac & UAC.DONT_EXPIRE_PASSWORD:
            findings.append(Finding(
                category=Category.DANGEROUS_CONFIG,
                severity=Severity.MEDIUM if not _is_high_value(sid) else Severity.HIGH,
                principal_sid=sid,
                principal_name=name,
                target_dn=obj.get("dn", ""),
                target_name=name,
                target_class=obj_class,
                description=f"{name} has DONT_EXPIRE_PASSWORD flag — password never rotates",
            ))

        # Reversible encryption (ENCRYPTED_TEXT_PWD_ALLOWED)
        if uac & UAC.ENCRYPTED_TEXT_PWD_ALLOWED:
            findings.append(Finding(
                category=Category.DANGEROUS_CONFIG,
                severity=Severity.HIGH,
                principal_sid=sid,
                principal_name=name,
                target_dn=obj.get("dn", ""),
                target_name=name,
                target_class=obj_class,
                description=f"{name} stores password with reversible encryption — password recoverable from NTDS.dit",
            ))

        # USE_DES_KEY_ONLY — weak Kerberos encryption
        if uac & UAC.USE_DES_KEY_ONLY:
            findings.append(Finding(
                category=Category.DANGEROUS_CONFIG,
                severity=Severity.MEDIUM,
                principal_sid=sid,
                principal_name=name,
                target_dn=obj.get("dn", ""),
                target_name=name,
                target_class=obj_class,
                description=f"{name} has USE_DES_KEY_ONLY flag — restricted to weak DES Kerberos encryption",
            ))

    return findings


def _check_ownership(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check 9: Objects owned by non-privileged principals.

    The owner of an object can grant themselves WriteDACL, making ownership
    of sensitive objects a privilege escalation vector.
    """
    findings: list[Finding] = []

    for obj in objects:
        owner_sid = obj.get("owner_sid")
        if not owner_sid:
            continue

        target_sid = obj.get("object_sid") or ""
        target_name = obj.get("name", obj.get("dn", ""))
        target_class = obj.get("object_class", "")

        # Only flag non-builtin owners on high-value targets
        if _is_builtin(owner_sid):
            continue
        if not (target_class in ("user", "group", "computer", "domain") and _is_high_value(target_sid)):
            continue

        owner_name = _resolve_name(owner_sid, sid_map, domain)

        findings.append(Finding(
            category=Category.OWNERSHIP,
            severity=Severity.HIGH,
            principal_sid=owner_sid,
            principal_name=owner_name,
            target_dn=obj.get("dn", ""),
            target_name=target_name,
            target_class=target_class,
            description=f"{owner_name} owns {target_name} ({target_class}) — owner can grant self WriteDACL",
        ))

    return findings


# ---------------------------------------------------------------------------
# New checks: GPO abuse, OU control, DCSync, ADCS, Trust, Shortest paths
# ---------------------------------------------------------------------------

def _check_gpo_abuse(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check 10: GPO abuse paths — modification rights, linking rights, and inheritance."""
    findings: list[Finding] = []

    # Application closure: which computers/users each GPO actually applies to
    # (OU chain + Apply-Group-Policy filtering), and whether a DC is in scope.
    from .gpo_closure import compute_gpo_closure
    member_of = _build_group_graph(objects)[0]
    gpo_scopes = compute_gpo_closure(objects, member_of)

    # Parse gPLink on OUs/domain to find which GPOs are linked where
    ou_gpo_links: dict[str, list[str]] = {}  # ou_dn_lower -> [gpo_dn_lower, ...]
    for obj in objects:
        if obj.get("object_class") not in ("ou", "domain"):
            continue
        gplink = obj.get("properties", {}).get("gPLink", "")
        if not gplink:
            continue
        linked_dns = []
        for m in re.finditer(r"\[LDAP://([^;]+);(\d+)\]", str(gplink), re.IGNORECASE):
            if not (int(m.group(2)) & 1):  # skip disabled links (flag bit 0)
                linked_dns.append(m.group(1))
        obj_dn = obj.get("dn", "")
        if obj_dn:
            ou_gpo_links[obj_dn.lower()] = [dn.lower() for dn in linked_dns]

    # Check ACLs on GPO objects for modification rights
    for obj in objects:
        if obj.get("object_class") != "gpo":
            continue

        target_dn = obj.get("dn", "")
        target_name = obj.get("name", target_dn)

        # Which OUs link this GPO?
        linked_ous = [
            ou_dn for ou_dn, gpo_dns in ou_gpo_links.items()
            if target_dn.lower() in gpo_dns
        ]

        for ace in obj.get("dacl", []):
            if "ALLOWED" not in ace.get("ace_type", ""):
                continue

            trustee_sid = ace.get("trustee_sid", "")
            inherited = ace.get("inherited", False)
            if not trustee_sid:
                continue

            rights = _extract_acl_rights(ace)
            if not rights:
                continue

            builtin = _is_builtin(trustee_sid)
            trustee_name = _resolve_name(trustee_sid, sid_map, domain)

            # Real application set: which machines/users this GPO reaches.
            scope = gpo_scopes.get(target_dn.lower())
            n_comp = len(scope.affected_computers) if scope else 0
            n_user = len(scope.affected_users) if scope else 0
            dc_sids = sorted(scope.dc_sids) if scope else []
            dc_in_scope = bool(dc_sids)

            desc_parts = [f"{trustee_name} can modify GPO '{target_name}' ({', '.join(rights)})"]
            if dc_in_scope:
                dc_names = ", ".join(_resolve_name(s, sid_map, domain) for s in dc_sids)
                desc_parts.append(
                    f"applies to {n_comp} computer(s) incl. domain controller(s) "
                    f"[{dc_names}] and {n_user} user(s) — control = domain compromise")
            elif n_comp or n_user:
                desc_parts.append(
                    f"applies to {n_comp} computer(s) and {n_user} user(s)")
            if linked_ous:
                desc_parts.append(f"linked to {len(linked_ous)} OU(s)")

            if dc_in_scope:
                severity = Severity.CRITICAL
            elif (n_comp or n_user) or linked_ous:
                severity = Severity.HIGH
            else:
                severity = Severity.MEDIUM

            findings.append(Finding(
                category=Category.GPO_ABUSE,
                severity=severity,
                principal_sid=trustee_sid,
                principal_name=trustee_name,
                target_dn=target_dn,
                target_name=target_name,
                target_class="gpo",
                description="; ".join(desc_parts),
                rights=rights,
                inherited=inherited,
                is_builtin=builtin,
                details={
                    "linked_ous": linked_ous,
                    "affected_computers": sorted(scope.affected_computers) if scope else [],
                    "affected_users": sorted(scope.affected_users) if scope else [],
                    "dc_in_scope": dc_in_scope,
                    "filtered": bool(scope.filtered) if scope else False,
                    "approximations": "block-inheritance (gPOptions) and WMI "
                                      "filters (gPCWQLFilter) not modelled",
                },
            ))

    # Check for gPLink write rights on OUs (can link arbitrary GPOs)
    for obj in objects:
        if obj.get("object_class") not in ("ou", "domain"):
            continue

        target_dn = obj.get("dn", "")
        target_name = obj.get("name", target_dn)
        target_class = obj.get("object_class", "")

        for ace in obj.get("dacl", []):
            if "ALLOWED" not in ace.get("ace_type", ""):
                continue

            mask = ace.get("access_mask", 0)
            trustee_sid = ace.get("trustee_sid", "")
            inherited = ace.get("inherited", False)
            object_type = ace.get("object_type")
            if not trustee_sid:
                continue

            builtin = _is_builtin(trustee_sid)

            # Check for gPLink write capability
            can_link = False
            if mask & (AccessMask.GENERIC_ALL | AccessMask.GENERIC_WRITE):
                can_link = True
            elif mask & AccessMask.DS_WRITE_PROPERTY:
                if object_type == GUID_GPLINK or object_type is None:
                    can_link = True

            if not can_link:
                continue

            trustee_name = _resolve_name(trustee_sid, sid_map, domain)

            findings.append(Finding(
                category=Category.GPO_ABUSE,
                severity=Severity.HIGH,
                principal_sid=trustee_sid,
                principal_name=trustee_name,
                target_dn=target_dn,
                target_name=target_name,
                target_class=target_class,
                description=f"{trustee_name} can link GPOs to {target_name} ({target_class}) — GPO abuse vector",
                rights=["WriteProperty:gPLink"],
                inherited=inherited,
                is_builtin=builtin,
            ))

    return findings


def _check_ou_control(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check 11: OU/container control and AdminSDHolder abuse.

    Detects non-builtin principals with dangerous rights on OUs (affects child
    objects) and control over the AdminSDHolder container (propagates DACL to
    all adminCount=1 objects).
    """
    findings: list[Finding] = []

    # Identify AdminSDHolder DN pattern
    adminsdholder_dn_suffix = "cn=adminsdholder,cn=system,"

    for obj in objects:
        obj_class = obj.get("object_class", "")
        target_dn = obj.get("dn", "")
        is_adminsdholder = adminsdholder_dn_suffix in target_dn.lower()

        # Include OUs and domain objects, plus containers that match AdminSDHolder
        if obj_class not in ("ou", "domain") and not (obj_class == "container" and is_adminsdholder):
            continue

        target_name = obj.get("name", target_dn)
        target_class = obj_class

        for ace in obj.get("dacl", []):
            if "ALLOWED" not in ace.get("ace_type", ""):
                continue

            trustee_sid = ace.get("trustee_sid", "")
            inherited = ace.get("inherited", False)
            if not trustee_sid:
                continue

            rights = _extract_acl_rights(ace)
            if not rights:
                continue

            builtin = _is_builtin(trustee_sid)
            trustee_name = _resolve_name(trustee_sid, sid_map, domain)

            if is_adminsdholder:
                severity = Severity.CRITICAL
                desc = (
                    f"{trustee_name} has {', '.join(rights)} on AdminSDHolder — "
                    "DACL propagates to all adminCount=1 objects"
                )
            else:
                severity = Severity.HIGH
                desc = (
                    f"{trustee_name} has {', '.join(rights)} on OU '{target_name}' — "
                    "affects all child objects"
                )

            findings.append(Finding(
                category=Category.OU_CONTROL,
                severity=severity,
                principal_sid=trustee_sid,
                principal_name=trustee_name,
                target_dn=target_dn,
                target_name=target_name,
                target_class=target_class,
                description=desc,
                rights=rights,
                inherited=inherited,
                is_builtin=builtin,
                details={"is_adminsdholder": is_adminsdholder},
            ))

    return findings


# Safety guard: don't expand a pathologically large group (e.g. a misconfigured
# 'Domain Users' with DCSync) into thousands of member findings.
_GROUP_MEMBER_CAP = 200
# Default projected effective-finding count above which expansion rolls up to
# per-(member, right, class) counts instead of one finding per member/target.
# Keeps peak memory bounded on very large forests. Override via analyze(
# expand_cap=...) / `analyze run --expand-cap N` / LAZYHOUND_EXPAND_CAP.
_DEFAULT_EXPAND_CAP = 250_000


def _transitive_leaf_members(
    top_group: str,
    group_to_members: dict[str, set[str]],
    obj_class: dict[str, str],
    cap: int,
) -> dict[str, list[str]]:
    """Transitive non-group members of ``top_group``.

    Returns ``{leaf_sid: [group_sid chain from the leaf's direct parent group up
    to top_group]}``. Follows nested groups, is cycle-safe, and stops after
    ``cap`` leaves.
    """
    leaves: dict[str, list[str]] = {}
    seen = {top_group}
    queue: deque[tuple[str, list[str]]] = deque([(top_group, [top_group])])
    while queue:
        grp, chain = queue.popleft()
        for msid in group_to_members.get(grp, ()):
            if obj_class.get(msid) == "group":
                if msid not in seen:
                    seen.add(msid)
                    queue.append((msid, [msid] + chain))
            elif msid not in leaves:
                leaves[msid] = chain
                if len(leaves) >= cap:
                    return leaves
    return leaves


def _check_dcsync(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check 12: DCSync / replication rights.

    Identifies principals with GetChanges AND GetChangesAll on the domain
    object, which together enable DCSync (full credential replication).
    Also flags GetChangesInFilteredSet. Group holders are expanded to their
    effective members by the shared actor-member pass in ``analyze()``.
    """
    findings: list[Finding] = []

    # Find domain objects
    for obj in objects:
        if obj.get("object_class") != "domain":
            continue

        target_dn = obj.get("dn", "")
        target_name = obj.get("name", target_dn)

        # Collect replication rights per trustee
        trustee_repl: dict[str, set[str]] = defaultdict(set)

        for ace in obj.get("dacl", []):
            if "ALLOWED" not in ace.get("ace_type", ""):
                continue

            mask = ace.get("access_mask", 0)
            if not (mask & AccessMask.DS_CONTROL_ACCESS):
                continue

            trustee_sid = ace.get("trustee_sid", "")
            object_type = ace.get("object_type")
            if not trustee_sid:
                continue

            if object_type == GUID_DS_REPL_GET_CHANGES:
                trustee_repl[trustee_sid].add("GetChanges")
            elif object_type == GUID_DS_REPL_GET_CHANGES_ALL:
                trustee_repl[trustee_sid].add("GetChangesAll")
            elif object_type == GUID_DS_REPL_GET_CHANGES_FILTERED:
                trustee_repl[trustee_sid].add("GetChangesInFilteredSet")
            elif object_type is None:
                # AllExtendedRights includes all replication rights
                trustee_repl[trustee_sid].update(
                    {"GetChanges", "GetChangesAll", "GetChangesInFilteredSet"}
                )

        # Report principals with DCSync capability (group holders are expanded
        # to their members by the shared actor-member pass in analyze()).
        for trustee_sid, repl_rights in trustee_repl.items():
            builtin = _is_builtin(trustee_sid)
            trustee_name = _resolve_name(trustee_sid, sid_map, domain)

            if {"GetChanges", "GetChangesAll"} <= repl_rights:
                severity = Severity.CRITICAL
                desc = (
                    f"{trustee_name} has DCSync rights (GetChanges + GetChangesAll) "
                    f"on {target_name} — can replicate all credentials including KRBTGT"
                )
            elif repl_rights:
                severity = Severity.HIGH
                desc = (
                    f"{trustee_name} has partial replication rights "
                    f"({', '.join(sorted(repl_rights))}) on {target_name}"
                )
            else:
                continue

            findings.append(Finding(
                category=Category.DCSYNC,
                severity=severity,
                principal_sid=trustee_sid,
                principal_name=trustee_name,
                target_dn=target_dn,
                target_name=target_name,
                target_class="domain",
                description=desc,
                rights=sorted(repl_rights),
                is_builtin=builtin,
                details={"replication_rights": sorted(repl_rights)},
            ))

    return findings


# ---------------------------------------------------------------------------
# LAPS / gMSA credential access checks
# ---------------------------------------------------------------------------
_LAPS_GUIDS = {GUID_LAPS_LEGACY, GUID_LAPS_PASSWORD, GUID_LAPS_ENCRYPTED_PASSWORD}


def _check_laps_read(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check: ReadLAPSPassword — principals that can read LAPS passwords.

    Detects DS_CONTROL_ACCESS or DS_READ_PROPERTY on LAPS attributes
    (ms-Mcs-AdmPwd, ms-LAPS-Password, ms-LAPS-EncryptedPassword) on
    computer objects.
    """
    findings: list[Finding] = []

    for obj in objects:
        if obj.get("object_class") != "computer":
            continue
        target_sid = obj.get("object_sid") or ""
        target_name = obj.get("name", obj.get("dn", ""))
        target_dn = obj.get("dn", "")

        for ace in obj.get("dacl", []):
            if "ALLOWED" not in ace.get("ace_type", ""):
                continue
            trustee_sid = ace.get("trustee_sid", "")
            if not trustee_sid or trustee_sid == target_sid:
                continue

            mask = ace.get("access_mask", 0)
            object_type = ace.get("object_type")

            can_read = False
            laps_type = ""

            # GenericAll grants all property reads
            if mask & AccessMask.GENERIC_ALL:
                can_read = True
                laps_type = "GenericAll"
            # AllExtendedRights (DS_CONTROL_ACCESS with no object_type)
            elif mask & AccessMask.DS_CONTROL_ACCESS and object_type is None:
                can_read = True
                laps_type = "AllExtendedRights"
            # Specific LAPS property read or extended right
            elif mask & (AccessMask.DS_CONTROL_ACCESS | AccessMask.DS_READ_PROPERTY):
                if object_type in _LAPS_GUIDS:
                    can_read = True
                    # Windows LAPS encrypted attribute → BloodHound SyncLAPSPassword.
                    if object_type == GUID_LAPS_ENCRYPTED_PASSWORD:
                        laps_type = "SyncLAPSPassword"
                    else:
                        laps_type = GUID_LABELS.get(object_type, "LAPS")

            if can_read:
                builtin = _is_builtin(trustee_sid)
                trustee_name = _resolve_name(trustee_sid, sid_map, domain)
                inherited = ace.get("inherited", False)
                findings.append(Finding(
                    category=Category.LAPS_READ,
                    severity=Severity.HIGH,
                    principal_sid=trustee_sid,
                    principal_name=trustee_name,
                    target_dn=target_dn,
                    target_name=target_name,
                    target_class="computer",
                    description=(
                        f"{trustee_name} can read LAPS password on {target_name} "
                        f"via {laps_type}"
                    ),
                    rights=[laps_type],
                    inherited=inherited,
                    is_builtin=builtin,
                    details={"laps_type": laps_type},
                ))

    return findings


def _check_gmsa_read(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check: ReadGMSAPassword — principals that can read gMSA managed passwords.

    Detects DS_CONTROL_ACCESS or DS_READ_PROPERTY on msDS-ManagedPassword
    on gMSA (msDS-GroupManagedServiceAccount) objects, or principals listed
    in msDS-GroupMSAMembership.
    """
    findings: list[Finding] = []

    for obj in objects:
        obj_class = obj.get("object_class", "")
        # gMSA accounts may be classified as 'msDS-GroupManagedServiceAccount' or 'user'
        # with the msDS-ManagedPassword property indicator
        props = obj.get("properties", {})
        is_gmsa = (
            obj_class == "gmsa"
            or obj_class == "msds-groupmanagedserviceaccount"
            or props.get("msDS-GroupMSAMembership") is not None
            or obj_class == "user" and (props.get("objectCategory") or "").lower().find("ms-ds-group-managed-service-account") >= 0
        )
        if not is_gmsa:
            continue

        target_sid = obj.get("object_sid") or ""
        target_name = obj.get("name", obj.get("dn", ""))
        target_dn = obj.get("dn", "")

        for ace in obj.get("dacl", []):
            if "ALLOWED" not in ace.get("ace_type", ""):
                continue
            trustee_sid = ace.get("trustee_sid", "")
            if not trustee_sid or trustee_sid == target_sid:
                continue

            mask = ace.get("access_mask", 0)
            object_type = ace.get("object_type")

            can_read = False
            via = ""

            if mask & AccessMask.GENERIC_ALL:
                can_read = True
                via = "GenericAll"
            elif mask & AccessMask.DS_CONTROL_ACCESS and object_type is None:
                can_read = True
                via = "AllExtendedRights"
            elif mask & (AccessMask.DS_CONTROL_ACCESS | AccessMask.DS_READ_PROPERTY):
                if object_type == GUID_GMSA_MANAGED_PASSWORD:
                    can_read = True
                    via = "msDS-ManagedPassword"

            if can_read:
                builtin = _is_builtin(trustee_sid)
                trustee_name = _resolve_name(trustee_sid, sid_map, domain)
                inherited = ace.get("inherited", False)
                findings.append(Finding(
                    category=Category.GMSA_READ,
                    severity=Severity.HIGH,
                    principal_sid=trustee_sid,
                    principal_name=trustee_name,
                    target_dn=target_dn,
                    target_name=target_name,
                    target_class="msds-groupmanagedserviceaccount",
                    description=(
                        f"{trustee_name} can read gMSA password of {target_name} "
                        f"via {via}"
                    ),
                    rights=[via],
                    inherited=inherited,
                    is_builtin=builtin,
                    details={"via": via},
                ))

    return findings


def _check_smsa_dump(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check: DumpSMSAPassword — a computer that hosts a standalone MSA can dump
    its password (SYSTEM on the host -> the sMSA secret).

    Emitted in the GMSA_READ category (the host computer is the principal), so it
    groups with gMSA reads and auto-feeds cross-correlation via _category_sid_map.
    """
    findings: list[Finding] = []
    dn_to_sid = _smsa_dn_to_sid(objects)
    smsa_by_sid = {o["object_sid"]: o for o in objects
                   if o.get("object_class") == "smsa" and o.get("object_sid")}

    for comp in objects:
        if comp.get("object_class") != "computer":
            continue
        comp_sid = comp.get("object_sid")
        if not comp_sid:
            continue
        comp_name = _resolve_name(comp_sid, sid_map, domain) or comp.get("name", comp_sid)
        for smsa_sid in _hosted_smsa_sids(comp, dn_to_sid):
            if smsa_sid == comp_sid:
                continue
            smsa_obj = smsa_by_sid.get(smsa_sid)
            smsa_name = ((smsa_obj.get("name") if smsa_obj else None)
                         or _resolve_name(smsa_sid, sid_map, domain))
            findings.append(Finding(
                category=Category.GMSA_READ,
                severity=Severity.HIGH,
                principal_sid=comp_sid,
                principal_name=comp_name,
                target_dn=(smsa_obj.get("dn", "") if smsa_obj else ""),
                target_name=smsa_name,
                target_class="msds-managedserviceaccount",
                description=(
                    f"{comp_name} hosts sMSA {smsa_name} and can dump its "
                    f"password (DumpSMSAPassword)"
                ),
                rights=["DumpSMSAPassword"],
                is_builtin=_is_builtin(comp_sid),
                details={"via": "msDS-HostServiceAccount"},
            ))

    return findings


def _check_adcs(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check 13: ADCS certificate abuse (ESC1-ESC13).

    Detects dangerous certificate template configurations and enrollment
    rights. Requires certificate template and CA objects in the collection
    (object_class 'certtemplate' or 'pki').
    """
    findings: list[Finding] = []

    cert_templates = [o for o in objects if o.get("object_class") == "certtemplate"]
    ca_objects = [o for o in objects if o.get("object_class") == "pki"]

    if not cert_templates and not ca_objects:
        return findings  # No ADCS data collected

    # Templates published (enabled) on at least one enterprise CA. A template no
    # CA publishes is not enrollable, so it yields no attack-path edge. When no
    # CA carries a published list (e.g. a BloodHound import), the set is empty and
    # we fall back to not gating — never hide a real path on data we don't have.
    published_templates = {
        str(name).lower()
        for ca in ca_objects
        for name in (ca.get("properties", {}).get("certificateTemplates") or [])
    }

    def _template_cn(obj) -> str:
        # A CA's certificateTemplates stores the template cn. The serialized
        # object's top-level `name` is the displayName (sAMAccountName → displayName
        # → name → dn in _serialize_entry), which usually differs from the cn, so
        # resolve the cn from properties['name'] (the raw `name`/RDN attribute),
        # falling back to the DN's leading RDN.
        props = obj.get("properties", {})
        cn = props.get("name")
        if cn:
            return str(cn)
        dn = obj.get("dn", "") or ""
        if dn[:3].upper() == "CN=":
            return dn.split(",", 1)[0][3:]
        return str(obj.get("name", ""))

    def _is_published(obj) -> bool:
        # Unpublished templates can't be enrolled. Empty set ⇒ can't confirm ⇒
        # treat as published (fallback).
        return (not published_templates) or _template_cn(obj).lower() in published_templates

    for tmpl in cert_templates:
        props = tmpl.get("properties", {})
        tmpl_name = tmpl.get("name", tmpl.get("dn", ""))
        tmpl_dn = tmpl.get("dn", "")

        # Parse template flags
        name_flag = 0
        try:
            name_flag = int(props.get("msPKI-Certificate-Name-Flag", 0) or 0)
        except (ValueError, TypeError):
            pass

        enrollment_flag = 0
        try:
            enrollment_flag = int(props.get("msPKI-Enrollment-Flag", 0) or 0)
        except (ValueError, TypeError):
            pass

        ra_sig = 0
        try:
            ra_sig = int(props.get("msPKI-RA-Signature", 0) or 0)
        except (ValueError, TypeError):
            pass

        ekus = props.get("pKIExtendedKeyUsage", [])
        if isinstance(ekus, str):
            ekus = [ekus]

        # CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x00000001
        supplies_san = bool(name_flag & 0x00000001)

        # Manager approval required flag
        manager_approval = bool(enrollment_flag & 0x00000002)

        # Dangerous EKU check
        any_purpose_eku = "2.5.29.37.0" in ekus
        client_auth_eku = "1.3.6.1.5.5.7.3.2" in ekus
        smart_card_eku = "1.3.6.1.4.1.311.20.2.2" in ekus
        no_eku = len(ekus) == 0

        # ESC1: Enrollee supplies SAN + client auth EKU + no manager approval + no RA sig
        if supplies_san and (client_auth_eku or smart_card_eku or any_purpose_eku or no_eku):
            if _is_published(tmpl) and not manager_approval and ra_sig == 0:
                # Check who can enroll
                for ace in tmpl.get("dacl", []):
                    trustee_sid = ace.get("trustee_sid", "")
                    if not trustee_sid:
                        continue
                    if _can_enroll(ace):
                        # Suppress only when the enroller is ALREADY Tier Zero;
                        # a low-priv enroller (Domain Users etc.) IS the attack.
                        builtin = _adcs_enroller_privileged(trustee_sid)
                        trustee_name = _resolve_name(trustee_sid, sid_map, domain)
                        findings.append(Finding(
                            category=Category.ADCS_ABUSE,
                            severity=Severity.CRITICAL,
                            principal_sid=trustee_sid,
                            principal_name=trustee_name,
                            target_dn=tmpl_dn,
                            target_name=tmpl_name,
                            target_class="certtemplate",
                            description=(
                                f"ESC1: {trustee_name} can enroll in template '{tmpl_name}' "
                                "which allows requestor-supplied SAN with client auth EKU — "
                                "can impersonate any user"
                            ),
                            rights=["Enroll"],
                            is_builtin=builtin,
                            details={"esc_type": "ESC1", "template": tmpl_name},
                        ))

        # ESC2: Template with Any Purpose or no EKU (can be used for anything)
        # Skip if already reported as ESC1 for the same template (avoids double-reporting)
        esc1_trustee_sids = {
            f.principal_sid for f in findings
            if f.details.get("esc_type") == "ESC1" and f.details.get("template") == tmpl_name
        }
        if any_purpose_eku or no_eku:
            if _is_published(tmpl) and not manager_approval and ra_sig == 0:
                for ace in tmpl.get("dacl", []):
                    trustee_sid = ace.get("trustee_sid", "")
                    if not trustee_sid:
                        continue
                    if _can_enroll(ace) and not _adcs_enroller_privileged(trustee_sid) and trustee_sid not in esc1_trustee_sids:
                        trustee_name = _resolve_name(trustee_sid, sid_map, domain)
                        findings.append(Finding(
                            category=Category.ADCS_ABUSE,
                            severity=Severity.HIGH,
                            principal_sid=trustee_sid,
                            principal_name=trustee_name,
                            target_dn=tmpl_dn,
                            target_name=tmpl_name,
                            target_class="certtemplate",
                            description=(
                                f"ESC2: {trustee_name} can enroll in template '{tmpl_name}' "
                                "with Any Purpose / no EKU — dangerous subordinate CA potential"
                            ),
                            rights=["Enroll"],
                            details={"esc_type": "ESC2", "template": tmpl_name},
                        ))

        # ESC4: Non-builtin principal has write access to certificate template
        for ace in tmpl.get("dacl", []):
            if "ALLOWED" not in ace.get("ace_type", ""):
                continue
            trustee_sid = ace.get("trustee_sid", "")
            if not trustee_sid:
                continue

            rights_list = _extract_acl_rights(ace)
            if rights_list and not _adcs_enroller_privileged(trustee_sid):
                trustee_name = _resolve_name(trustee_sid, sid_map, domain)
                findings.append(Finding(
                    category=Category.ADCS_ABUSE,
                    severity=Severity.CRITICAL,
                    principal_sid=trustee_sid,
                    principal_name=trustee_name,
                    target_dn=tmpl_dn,
                    target_name=tmpl_name,
                    target_class="certtemplate",
                    description=(
                        f"ESC4: {trustee_name} has {', '.join(rights_list)} on template "
                        f"'{tmpl_name}' — can modify template to enable ESC1/ESC2"
                    ),
                    rights=rights_list,
                    details={"esc_type": "ESC4", "template": tmpl_name},
                ))

    # ESC3: Enrollment agent template — Certificate Request Agent EKU
    # OID 1.3.6.1.4.1.311.20.2.1 = Certificate Request Agent
    CERT_REQUEST_AGENT_OID = "1.3.6.1.4.1.311.20.2.1"
    for tmpl in cert_templates:
        props = tmpl.get("properties", {})
        tmpl_name = tmpl.get("name", tmpl.get("dn", ""))
        tmpl_dn = tmpl.get("dn", "")
        ekus = props.get("pKIExtendedKeyUsage", [])
        if isinstance(ekus, str):
            ekus = [ekus]

        enrollment_flag = 0
        try:
            enrollment_flag = int(props.get("msPKI-Enrollment-Flag", 0))
        except (ValueError, TypeError):
            pass
        ra_sig = 0
        try:
            ra_sig = int(props.get("msPKI-RA-Signature", 0))
        except (ValueError, TypeError):
            pass
        manager_approval = bool(enrollment_flag & 0x00000002)

        if CERT_REQUEST_AGENT_OID in ekus and _is_published(tmpl) and not manager_approval and ra_sig == 0:
            for ace in tmpl.get("dacl", []):
                trustee_sid = ace.get("trustee_sid", "")
                if not trustee_sid:
                    continue
                if _can_enroll(ace) and not _adcs_enroller_privileged(trustee_sid):
                    trustee_name = _resolve_name(trustee_sid, sid_map, domain)
                    findings.append(Finding(
                        category=Category.ADCS_ABUSE,
                        severity=Severity.HIGH,
                        principal_sid=trustee_sid,
                        principal_name=trustee_name,
                        target_dn=tmpl_dn,
                        target_name=tmpl_name,
                        target_class="certtemplate",
                        description=(
                            f"ESC3: {trustee_name} can enroll in template '{tmpl_name}' "
                            "with Certificate Request Agent EKU — can request certs on behalf of others"
                        ),
                        rights=["Enroll"],
                        details={"esc_type": "ESC3", "template": tmpl_name},
                    ))

    # ESC7: Non-builtin principal with Manage CA / Manage Certificates on CA object
    # ESC6: CA with EDITF_ATTRIBUTESUBJECTALTNAME2 flag
    # GoldenCert: Non-builtin principal with admin on CA host
    for ca in ca_objects:
        ca_name = ca.get("name", ca.get("dn", ""))
        ca_dn = ca.get("dn", "")
        ca_props = ca.get("properties", {})
        # CA-host enrichment from `collect crawl --adcs` (None fields = unread).
        adcs = ca.get("adcs") or {}

        # ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2. The LDAP `flags` attribute does
        # NOT carry this — it's a CA registry value — so prefer the enriched
        # (registry-truth) value when the CA was crawled with --adcs.
        ca_flags = 0
        try:
            ca_flags = int(ca_props.get("flags", 0))
        except (ValueError, TypeError):
            pass
        editf_san2 = bool(ca_flags & 0x00040000)  # EDITF_ATTRIBUTESUBJECTALTNAME2
        if adcs.get("editf_san2") is not None:
            editf_san2 = bool(adcs["editf_san2"])

        # -- CA-host ESCs from --adcs enrichment (only when present) ----------
        if adcs.get("web_enrollment_http"):  # ESC8
            findings.append(Finding(
                category=Category.ADCS_ABUSE,
                severity=Severity.CRITICAL,
                principal_sid="S-1-5-11",  # Authenticated Users (coerce+relay)
                principal_name="Authenticated Users",
                target_dn=ca_dn,
                target_name=ca_name,
                target_class="pki",
                description=(
                    f"ESC8: CA '{ca_name}' exposes HTTP web enrollment (certsrv) — "
                    "vulnerable to NTLM relay (PetitPotam/coercion) to obtain a "
                    "certificate as a relayed victim (e.g. a DC)"
                ),
                details={"esc_type": "ESC8", "ca": ca_name},
            ))
        if adcs.get("enforce_encrypt_rpc") is False:  # ESC11 (known-not-enforced)
            findings.append(Finding(
                category=Category.ADCS_ABUSE,
                severity=Severity.HIGH,
                principal_sid="S-1-5-11",
                principal_name="Authenticated Users",
                target_dn=ca_dn,
                target_name=ca_name,
                target_class="pki",
                description=(
                    f"ESC11: CA '{ca_name}' does not enforce encrypted RPC "
                    "enrollment (IF_ENFORCEENCRYPTICERTREQUEST off) — ICPR RPC "
                    "requests can be NTLM-relayed"
                ),
                details={"esc_type": "ESC11", "ca": ca_name},
            ))
        # ESC7 from the CA role-security (registry) DACL — the real Manage CA /
        # Manage Certificates rights (LDAP object DACL below is separate).
        for ace in adcs.get("ca_security") or []:
            if "ALLOWED" not in ace.get("ace_type", ""):
                continue
            tsid = ace.get("trustee_sid", "")
            if not tsid or _adcs_enroller_privileged(tsid):
                continue
            mask = ace.get("access_mask", 0)
            ca_rights = []
            if mask & 0x01:
                ca_rights.append("ManageCA")
            if mask & 0x02:
                ca_rights.append("ManageCertificates")
            if not ca_rights:
                continue
            tname = _resolve_name(tsid, sid_map, domain)
            findings.append(Finding(
                category=Category.ADCS_ABUSE,
                severity=Severity.CRITICAL,
                principal_sid=tsid,
                principal_name=tname,
                target_dn=ca_dn,
                target_name=ca_name,
                target_class="pki",
                description=(
                    f"ESC7: {tname} has {', '.join(ca_rights)} on CA "
                    f"'{ca_name}' (CA role security) — can manage CA / issue certs"
                ),
                rights=ca_rights,
                details={"esc_type": "ESC7", "ca": ca_name, "source": "ca_security"},
            ))

        if editf_san2:
            findings.append(Finding(
                category=Category.ADCS_ABUSE,
                severity=Severity.CRITICAL,
                principal_sid=ca.get("object_sid", ""),
                principal_name=ca_name,
                target_dn=ca_dn,
                target_name=ca_name,
                target_class="pki",
                description=(
                    f"ESC6a: CA '{ca_name}' has EDITF_ATTRIBUTESUBJECTALTNAME2 enabled — "
                    "any enrollee can specify arbitrary SAN in requests"
                ),
                details={"esc_type": "ESC6a", "ca": ca_name, "editf_san2": True},
            ))

        for ace in ca.get("dacl", []):
            if "ALLOWED" not in ace.get("ace_type", ""):
                continue
            mask = ace.get("access_mask", 0)
            trustee_sid = ace.get("trustee_sid", "")
            if not trustee_sid:
                continue

            # Start with standard rights, then add CA-specific ones
            rights_list = _extract_acl_rights(ace)

            # ManageCA (0x01) and ManageCertificates (0x02) specific to CA objects.
            # Only flag these when generic/broad access rights aren't already present,
            # since 0x01/0x02 collide with DS_LIST_CONTENTS/DS_READ_PROPERTY.
            has_broad = mask & (AccessMask.GENERIC_ALL | AccessMask.GENERIC_WRITE | AccessMask.WRITE_DAC | AccessMask.WRITE_OWNER)
            if mask & 0x01 and not has_broad:
                rights_list.append("ManageCA")
            if mask & 0x02 and not has_broad:
                rights_list.append("ManageCertificates")

            if rights_list and not _adcs_enroller_privileged(trustee_sid):
                trustee_name = _resolve_name(trustee_sid, sid_map, domain)

                # ESC7: ManageCA or ManageCertificates
                if "ManageCA" in rights_list or "ManageCertificates" in rights_list or "GenericAll" in rights_list:
                    findings.append(Finding(
                        category=Category.ADCS_ABUSE,
                        severity=Severity.CRITICAL,
                        principal_sid=trustee_sid,
                        principal_name=trustee_name,
                        target_dn=ca_dn,
                        target_name=ca_name,
                        target_class="pki",
                        description=(
                            f"ESC7: {trustee_name} has {', '.join(rights_list)} on CA "
                            f"'{ca_name}' — can manage CA configuration"
                        ),
                        rights=rights_list,
                        details={"esc_type": "ESC7", "ca": ca_name},
                    ))

                # ESC6b: ManageCA without EDITF enabled = can enable it
                if ("ManageCA" in rights_list or "GenericAll" in rights_list) and not editf_san2:
                    findings.append(Finding(
                        category=Category.ADCS_ABUSE,
                        severity=Severity.HIGH,
                        principal_sid=trustee_sid,
                        principal_name=trustee_name,
                        target_dn=ca_dn,
                        target_name=ca_name,
                        target_class="pki",
                        description=(
                            f"ESC6b: {trustee_name} has ManageCA on '{ca_name}' — "
                            "can enable EDITF_ATTRIBUTESUBJECTALTNAME2 to allow arbitrary SAN"
                        ),
                        rights=rights_list,
                        details={"esc_type": "ESC6b", "ca": ca_name},
                    ))

                # GoldenCert: WriteDACL/WriteOwner/GenericAll on CA = CA private key access
                if any(r in rights_list for r in ("GenericAll", "WriteDACL", "WriteOwner")):
                    findings.append(Finding(
                        category=Category.ADCS_ABUSE,
                        severity=Severity.CRITICAL,
                        principal_sid=trustee_sid,
                        principal_name=trustee_name,
                        target_dn=ca_dn,
                        target_name=ca_name,
                        target_class="pki",
                        description=(
                            f"GoldenCert: {trustee_name} has {', '.join(rights_list)} on CA "
                            f"'{ca_name}' — can potentially extract CA private key to forge certificates"
                        ),
                        rights=rights_list,
                        details={"esc_type": "GoldenCert", "ca": ca_name},
                    ))

    # ESC9/ESC10: Template conditions for weak mapping / no security extension
    # These require DC registry values (StrongCertificateBindingEnforcement,
    # CertificateMappingMethods) which may be present in collection metadata.
    dc_registry = {}
    for obj in objects:
        if obj.get("object_class") == "dc_registry":
            dc_registry = obj.get("properties", {})
            break

    strong_binding = 1  # Default: 1 = compatibility mode
    try:
        strong_binding = int(dc_registry.get("StrongCertificateBindingEnforcement", 1))
    except (ValueError, TypeError):
        pass

    cert_mapping = 0x1F  # Default: all methods enabled
    try:
        cert_mapping = int(dc_registry.get("CertificateMappingMethods", 0x1F))
    except (ValueError, TypeError):
        pass

    for tmpl in cert_templates:
        props = tmpl.get("properties", {})
        tmpl_name = tmpl.get("name", tmpl.get("dn", ""))
        tmpl_dn = tmpl.get("dn", "")
        schema_version = 0
        try:
            schema_version = int(props.get("msPKI-Template-Schema-Version", 0))
        except (ValueError, TypeError):
            pass

        # msPKI-Enrollment-Flag bit 0x00080000 = CT_FLAG_NO_SECURITY_EXTENSION
        enrollment_flag = 0
        try:
            enrollment_flag = int(props.get("msPKI-Enrollment-Flag", 0))
        except (ValueError, TypeError):
            pass
        no_security_ext = bool(enrollment_flag & 0x00080000)

        # ESC9: No security extension in certificate + weak binding enforcement
        # Condition: no szOID_NTDS_CA_SECURITY_EXT and StrongCertificateBindingEnforcement != 2
        if no_security_ext and strong_binding != 2:
            for ace in tmpl.get("dacl", []):
                trustee_sid = ace.get("trustee_sid", "")
                if not trustee_sid:
                    continue
                if _can_enroll(ace) and not _adcs_enroller_privileged(trustee_sid):
                    trustee_name = _resolve_name(trustee_sid, sid_map, domain)
                    findings.append(Finding(
                        category=Category.ADCS_ABUSE,
                        severity=Severity.HIGH,
                        principal_sid=trustee_sid,
                        principal_name=trustee_name,
                        target_dn=tmpl_dn,
                        target_name=tmpl_name,
                        target_class="certtemplate",
                        description=(
                            f"ESC9a: Template '{tmpl_name}' has CT_FLAG_NO_SECURITY_EXTENSION "
                            f"and StrongCertificateBindingEnforcement={strong_binding} (not 2) — "
                            "certificate mapping bypass possible"
                        ),
                        rights=["Enroll"],
                        details={
                            "esc_type": "ESC9a",
                            "template": tmpl_name,
                            "strong_binding": strong_binding,
                        },
                    ))

        # ESC10: Weak certificate mapping with schema v1 templates or UPN mapping
        # CertificateMappingMethods & 0x04 = UPN mapping enabled
        upn_mapping = bool(cert_mapping & 0x04)
        if upn_mapping and strong_binding != 2:
            # Schema v1 templates or templates without security extension
            if schema_version == 1 or no_security_ext:
                for ace in tmpl.get("dacl", []):
                    trustee_sid = ace.get("trustee_sid", "")
                    if not trustee_sid:
                        continue
                    if _can_enroll(ace) and not _adcs_enroller_privileged(trustee_sid):
                        trustee_name = _resolve_name(trustee_sid, sid_map, domain)
                        variant = "ESC10a" if schema_version == 1 else "ESC10b"
                        findings.append(Finding(
                            category=Category.ADCS_ABUSE,
                            severity=Severity.HIGH,
                            principal_sid=trustee_sid,
                            principal_name=trustee_name,
                            target_dn=tmpl_dn,
                            target_name=tmpl_name,
                            target_class="certtemplate",
                            description=(
                                f"{variant}: Template '{tmpl_name}' vulnerable to weak certificate "
                                f"mapping (UPN mapping enabled, StrongCertBinding={strong_binding}, "
                                f"schema v{schema_version}) — account takeover via certificate"
                            ),
                            rights=["Enroll"],
                            details={
                                "esc_type": variant,
                                "template": tmpl_name,
                                "cert_mapping": cert_mapping,
                                "strong_binding": strong_binding,
                                "schema_version": schema_version,
                            },
                        ))

    # ESC16: CA-wide security extension disabled. When the CA's policy module
    # lists szOID_NTDS_CA_SECURITY_EXT in DisableExtensionList, the requester
    # SID is stripped from every issued cert — a CA-wide ESC9. Confirmed only
    # from --adcs registry enrichment (security_ext_disabled is True).
    for ca in ca_objects:
        adcs = ca.get("adcs") or {}
        if adcs.get("security_ext_disabled") is not True:
            continue
        ca_name = ca.get("name", ca.get("dn", ""))
        desc = (
            f"ESC16: CA '{ca_name}' disables the SID security extension "
            "(szOID_NTDS_CA_SECURITY_EXT) for every issued certificate — a "
            "CA-wide ESC9. Any enrollee of a client-authentication template "
            "can obtain a certificate that authenticates as another principal."
        )
        if strong_binding == 2:
            desc += (
                " Domain controllers are in Full enforcement "
                "(StrongCertificateBindingEnforcement=2), so this is currently "
                "latent — but any DC reverting to compatibility mode makes it "
                "immediately exploitable."
            )
        findings.append(Finding(
            category=Category.ADCS_ABUSE,
            severity=Severity.CRITICAL,
            principal_sid=ca.get("object_sid", ""),
            principal_name=ca_name,
            target_dn=ca.get("dn", ""),
            target_name=ca_name,
            target_class="pki",
            description=desc,
            rights=["Enroll"],
            details={"esc_type": "ESC16", "ca": ca_name,
                     "strong_binding": strong_binding},
        ))

    # ESC13: Issuance policy with OID group link
    # If a template has an issuance policy that links to a group via OID,
    # enrolling gets membership in that group.
    # Build a lookup: OID value -> group DN(s) from oidobject entries.
    oid_objects = [o for o in objects if o.get("object_class") == "oidobject"]
    oid_to_group: dict[str, str] = {}
    for oid_obj in oid_objects:
        oid_props = oid_obj.get("properties", {})
        oid_val = oid_props.get("msPKI-Cert-Template-OID", "")
        group_link = oid_props.get("msDS-OIDToGroupLink", "")
        if oid_val and group_link:
            oid_to_group[oid_val] = group_link

    for tmpl in cert_templates:
        props = tmpl.get("properties", {})
        tmpl_name = tmpl.get("name", tmpl.get("dn", ""))
        tmpl_dn = tmpl.get("dn", "")
        issuance_policies = props.get("msPKI-Certificate-Policy", [])
        if isinstance(issuance_policies, str):
            issuance_policies = [issuance_policies]

        # Check if any issuance policy OID has a group link via OID objects
        oid_group_links = [
            oid_to_group[p] for p in issuance_policies if p in oid_to_group
        ]

        if issuance_policies and oid_group_links:
            enrollment_flag = 0
            try:
                enrollment_flag = int(props.get("msPKI-Enrollment-Flag", 0))
            except (ValueError, TypeError):
                pass
            ra_sig = 0
            try:
                ra_sig = int(props.get("msPKI-RA-Signature", 0))
            except (ValueError, TypeError):
                pass
            manager_approval = bool(enrollment_flag & 0x00000002)

            if not manager_approval and ra_sig == 0:
                for ace in tmpl.get("dacl", []):
                    trustee_sid = ace.get("trustee_sid", "")
                    if not trustee_sid:
                        continue
                    if _can_enroll(ace) and not _adcs_enroller_privileged(trustee_sid):
                        trustee_name = _resolve_name(trustee_sid, sid_map, domain)
                        group_names = ", ".join(oid_group_links[:3])
                        findings.append(Finding(
                            category=Category.ADCS_ABUSE,
                            severity=Severity.HIGH,
                            principal_sid=trustee_sid,
                            principal_name=trustee_name,
                            target_dn=tmpl_dn,
                            target_name=tmpl_name,
                            target_class="certtemplate",
                            description=(
                                f"ESC13: {trustee_name} can enroll in template '{tmpl_name}' "
                                f"with issuance policy linked to group(s): {group_names} — "
                                "enrollment grants group membership via OID link"
                            ),
                            rights=["Enroll"],
                            details={
                                "esc_type": "ESC13",
                                "template": tmpl_name,
                                "oid_group_links": oid_group_links,
                            },
                        ))

    # WritePKINameFlag / WritePKIEnrollmentFlag: WriteProperty on template PKI attributes
    for tmpl in cert_templates:
        tmpl_name = tmpl.get("name", tmpl.get("dn", ""))
        tmpl_dn = tmpl.get("dn", "")

        for ace in tmpl.get("dacl", []):
            if "ALLOWED" not in ace.get("ace_type", ""):
                continue
            mask = ace.get("access_mask", 0)
            trustee_sid = ace.get("trustee_sid", "")
            object_type = ace.get("object_type")
            if not trustee_sid or not (mask & AccessMask.DS_WRITE_PROPERTY):
                continue
            if _adcs_enroller_privileged(trustee_sid):
                continue

            pki_right = ""
            if object_type == GUID_PKI_NAME_FLAG:
                pki_right = "WritePKINameFlag"
            elif object_type == GUID_PKI_ENROLLMENT_FLAG:
                pki_right = "WritePKIEnrollmentFlag"
            else:
                continue

            trustee_name = _resolve_name(trustee_sid, sid_map, domain)
            findings.append(Finding(
                category=Category.ADCS_ABUSE,
                severity=Severity.HIGH,
                principal_sid=trustee_sid,
                principal_name=trustee_name,
                target_dn=tmpl_dn,
                target_name=tmpl_name,
                target_class="certtemplate",
                description=(
                    f"{pki_right}: {trustee_name} can write {pki_right.replace('Write', '')} "
                    f"on template '{tmpl_name}' — can modify template to enable SAN supply or enrollment flags"
                ),
                rights=[pki_right],
                details={"esc_type": pki_right, "template": tmpl_name},
            ))

    return findings


def _check_trust_abuse(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Check 14: Trust and forest trust abuse paths.

    Analyzes trustedDomain objects for dangerous trust configurations and
    checks for SIDHistory on user/computer accounts.
    """
    findings: list[Finding] = []

    # Trust direction constants
    TRUST_INBOUND = 1
    TRUST_OUTBOUND = 2
    TRUST_BIDIRECTIONAL = 3

    trust_dir_names = {
        TRUST_INBOUND: "Inbound",
        TRUST_OUTBOUND: "Outbound",
        TRUST_BIDIRECTIONAL: "Bidirectional",
    }

    # Check trustedDomain objects
    for obj in objects:
        if obj.get("object_class") != "trusteddomain":
            continue

        props = obj.get("properties", {})
        trust_name = obj.get("name", obj.get("dn", ""))

        trust_direction = 0
        try:
            trust_direction = int(props.get("trustDirection", 0))
        except (ValueError, TypeError):
            pass

        trust_attributes = 0
        try:
            trust_attributes = int(props.get("trustAttributes", 0))
        except (ValueError, TypeError):
            pass

        dir_name = trust_dir_names.get(trust_direction, f"Unknown({trust_direction})")

        # TRUST_ATTRIBUTE_WITHIN_FOREST = 0x20
        is_intra_forest = bool(trust_attributes & 0x20)
        # TRUST_ATTRIBUTE_FILTER_SIDS = 0x04
        sid_filtering = bool(trust_attributes & 0x04)

        desc_parts = [f"Trust to '{trust_name}' — {dir_name}"]
        if not is_intra_forest:
            desc_parts.append("EXTERNAL/FOREST trust")
        if not sid_filtering and not is_intra_forest:
            desc_parts.append("SID FILTERING DISABLED — SIDHistory abuse possible")

        severity = Severity.MEDIUM
        if trust_direction in (TRUST_INBOUND, TRUST_BIDIRECTIONAL) and not sid_filtering and not is_intra_forest:
            severity = Severity.HIGH

        findings.append(Finding(
            category=Category.TRUST_ABUSE,
            severity=severity,
            principal_sid="",
            principal_name=domain,
            target_dn=obj.get("dn", ""),
            target_name=trust_name,
            target_class="trusteddomain",
            description="; ".join(desc_parts),
            details={
                "trust_direction": dir_name,
                "sid_filtering": sid_filtering,
                "trust_attributes": trust_attributes,
            },
        ))

    # Check for SIDHistory on user/computer accounts
    for obj in objects:
        if obj.get("object_class") not in ("user", "computer"):
            continue

        props = obj.get("properties", {})
        sid_history = props.get("sIDHistory", [])
        if isinstance(sid_history, str):
            sid_history = [sid_history]
        if not sid_history:
            continue

        sid = obj.get("object_sid") or ""
        name = obj.get("name", obj.get("dn", ""))

        # Check if any SIDHistory entries are for high-value targets
        hv_entries = [s for s in sid_history if _is_high_value(s)]

        severity = Severity.CRITICAL if hv_entries else Severity.HIGH

        findings.append(Finding(
            category=Category.TRUST_ABUSE,
            severity=severity,
            principal_sid=sid,
            principal_name=name,
            target_dn=obj.get("dn", ""),
            target_name=name,
            target_class=obj.get("object_class", ""),
            description=(
                f"{name} has SIDHistory entries: {', '.join(sid_history[:3])}"
                + (" — includes HIGH-VALUE SID" if hv_entries else "")
            ),
            details={"sid_history": sid_history, "high_value_entries": hv_entries},
        ))

    return findings


# ---------------------------------------------------------------------------
# Check 15b: Session abuse (HasSession edges from network collection)
# ---------------------------------------------------------------------------
def _check_session_abuse(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
    *,
    sessions: list[dict] | None = None,
) -> list[Finding]:
    """Analyse session data for credential-theft lateral movement paths.

    When a high-privilege user has a session on a computer where a
    lower-privilege user has local admin access, the low-privilege user
    can extract the high-privilege user's credentials (Kerberos tickets,
    NT hash, potentially cleartext password).
    """
    if not sessions:
        return []

    findings: list[Finding] = []

    # Build reverse SID map: name -> SID
    name_to_sid: dict[str, str] = {}
    for sid, name in sid_map.items():
        name_to_sid[name.lower()] = sid
    for obj in objects:
        sid = obj.get("object_sid") or ""
        name = obj.get("name", "")
        if sid and name:
            name_to_sid[name.lower()] = sid

    # Identify which users have sessions on which hosts
    host_sessions: dict[str, list[str]] = {}  # host -> [usernames]
    for sess in sessions:
        host = sess.get("target_host", "")
        user = sess.get("username", "")
        if host and user:
            host_sessions.setdefault(host.lower(), []).append(user)

    # Find high-value users with sessions
    hv_users_with_sessions: list[tuple[str, str, str]] = []  # (user, user_sid, host)
    for host, users in host_sessions.items():
        for user in users:
            user_lower = user.lower()
            # Strip domain prefix
            if "\\" in user_lower:
                user_lower = user_lower.split("\\", 1)[1]
            user_sid = name_to_sid.get(user_lower, "")
            if user_sid and _is_high_value(user_sid):
                hv_users_with_sessions.append((user, user_sid, host))

    for user, user_sid, host in hv_users_with_sessions:
        findings.append(Finding(
            category=Category.SESSION_ABUSE,
            severity=Severity.HIGH,
            principal_sid=user_sid,
            principal_name=user,
            target_dn="",
            target_name=host,
            target_class="session",
            description=(
                f"High-value user {user} has an active session on {host}. "
                f"If an attacker gains local admin on this host, they can "
                f"extract privileged credentials."
            ),
            details={
                "user": user,
                "host": host,
            },
        ))

    # Report total session count as info
    total_sessions = sum(len(v) for v in host_sessions.values())
    if total_sessions > 0:
        findings.append(Finding(
            category=Category.SESSION_ABUSE,
            severity=Severity.INFO,
            principal_sid="",
            principal_name="Summary",
            target_dn="",
            target_name="Session Summary",
            target_class="session",
            description=(
                f"{total_sessions} active session(s) discovered across "
                f"{len(host_sessions)} host(s)."
            ),
            details={
                "total_sessions": total_sessions,
                "total_hosts": len(host_sessions),
            },
        ))

    return findings


# ---------------------------------------------------------------------------
# Check 15c: Local group access (AdminTo / CanRDP / ExecuteDCOM / CanPSRemote)
# ---------------------------------------------------------------------------
def _check_local_access(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
    *,
    local_group_members: list[dict] | None = None,
) -> list[Finding]:
    """Analyse local group membership for lateral movement edges.

    Reports non-builtin principals that are members of local
    Administrators, Remote Desktop Users, Distributed COM Users, or
    Remote Management Users on domain computers.
    """
    if not local_group_members:
        return []

    findings: list[Finding] = []

    # Group by edge type
    edge_groups: dict[str, list[dict]] = {}
    for member in local_group_members:
        edge_type = member.get("edge_type", "Unknown")
        edge_groups.setdefault(edge_type, []).append(member)

    edge_descriptions = {
        "AdminTo": (
            "Local Administrator access — can execute commands, dump credentials, "
            "and extract Kerberos tickets from these hosts."
        ),
        "CanRDP": (
            "Remote Desktop access — can interactively log on to these hosts."
        ),
        "ExecuteDCOM": (
            "Distributed COM access — can execute commands via DCOM lateral movement."
        ),
        "CanPSRemote": (
            "PowerShell Remoting access — can execute commands via WinRM."
        ),
    }

    for edge_type, members in edge_groups.items():
        # Filter to non-builtin, non-expected members
        interesting: list[dict] = []
        for m in members:
            member_sid = m.get("member_sid", "")
            # Skip well-known expected SIDs (SYSTEM, Administrators, Domain Admins)
            if member_sid in WELL_KNOWN_SIDS:
                continue
            if _is_builtin(member_sid):
                continue
            interesting.append(m)

        if not interesting:
            continue

        # Resolve names
        affected = []
        for m in interesting:
            member_sid = m.get("member_sid", "")
            member_name = m.get("member_name", "") or sid_map.get(member_sid, member_sid)
            host = m.get("target_host", "")
            affected.append(f"{member_name} -> {host}")

        # Count unique non-builtin principals
        unique_principals = len({m.get("member_sid", "") for m in interesting})
        unique_hosts = len({m.get("target_host", "") for m in interesting})

        if edge_type == "AdminTo":
            severity = Severity.HIGH
        elif edge_type in ("CanRDP", "CanPSRemote"):
            severity = Severity.MEDIUM
        else:
            severity = Severity.INFO

        findings.append(Finding(
            category=Category.LOCAL_ACCESS,
            severity=severity,
            principal_sid="",
            principal_name=f"{unique_principals} principal(s)",
            target_dn="",
            target_name=f"{edge_type} ({unique_hosts} hosts)",
            target_class="local-group",
            description=(
                f"{len(interesting)} {edge_type} relationship(s): "
                f"{unique_principals} principal(s) across {unique_hosts} host(s). "
                f"{edge_descriptions.get(edge_type, '')}"
            ),
            details={
                "edge_type": edge_type,
                "relationships": affected[:20],
                "total": len(interesting),
                "unique_principals": unique_principals,
                "unique_hosts": unique_hosts,
            },
        ))

    return findings


def _adcs_domain_sid_for(sid: str, domain_sids: list[str]) -> str:
    """Return the domain object SID that owns `sid` (longest matching prefix)."""
    best = ""
    for d in domain_sids:
        if sid.startswith(d) and len(d) > len(best):
            best = d
    if best:
        return best
    return domain_sids[0] if len(domain_sids) == 1 else ""


def _add_adcs_edges(graph, sid_names, objects, sid_map):
    """Add ADCS ESC escalation edges: abusing principal -> its domain object.

    Derived directly from the ADCS findings check so every ESC the check
    detects (ESC1/2/3/4/6/7/9/GoldenCert, and any added later) becomes a
    pathfinding edge with no duplicated detection logic. Each ESC yields a
    certificate authenticating as a privileged principal => domain compromise.
    Findings whose 'principal' is not an attacker-controllable object (e.g.
    ESC6a, where it is the CA itself) are skipped.
    """
    domain_sids = [o.get("object_sid") for o in objects
                   if o.get("object_class") == "domain" and o.get("object_sid")]
    if not domain_sids:
        return
    obj_class = {o.get("object_sid"): (o.get("object_class") or "").lower()
                 for o in objects if o.get("object_sid")}

    for f in _check_adcs(objects, sid_map, ""):
        psid = f.principal_sid
        esc = f.details.get("esc_type", "")
        if not psid or not esc or _is_builtin(psid):
            continue
        cls = obj_class.get(psid, "")
        if cls and cls not in _PRINCIPAL_CLASSES:
            continue  # e.g. ESC6a: the "principal" is the CA object, not an actor
        norm = esc[:-1] if esc[-1] in ("a", "b") else esc   # ESC6a/9a -> ESC6/9
        dom = _adcs_domain_sid_for(psid, domain_sids)
        if dom and psid != dom:
            graph[psid].add((dom, "ADCS" + norm))


def _ca_has_web_enrollment(ca: dict) -> bool:
    """True if a CA exposes web enrollment (ESC8 relay candidate).

    Pure-LDAP signal: an explicit web-enrollment flag (e.g. from a BloodHound
    import), or the presence of CES enrollment-server URIs. Classic certsrv
    role detection requires an active HTTP probe (not done here).
    """
    props = ca.get("properties", {}) or {}
    if props.get("webenrollment") or props.get("hasenrollmentendpoint"):
        return True
    servers = props.get("msPKI-Enrollment-Servers") or props.get("msPKI-Enrollment-Server")
    return bool(servers)


def _add_esc8_edges(graph, objects, domain_sids):
    """Add ESC8 edges: Domain Computers (515) -> domain for web-enroll CAs.

    ESC8 = coerce a DC's NTLM auth and relay it to the CA's web enrollment to
    obtain a DC certificate -> DCSync. Any domain machine can coerce, so we add
    one edge from the Domain Computers group to the domain; computers reach it
    via their (already modelled) primary-group membership.
    """
    if not domain_sids:
        return
    vuln_domains = set()
    for ca in objects:
        if ca.get("object_class") == "pki" and _ca_has_web_enrollment(ca):
            dom = _adcs_domain_sid_for(ca.get("object_sid") or "", domain_sids)
            if dom:
                vuln_domains.add(dom)
    for dom in vuln_domains:
        graph[f"{dom}-515"].add((dom, "ADCSESC8"))


def _add_adcs_relay_edges(graph, objects, domain_sids):
    """Add ESC11 / ESC16 edges: Domain Computers (515) -> domain.

    Both are CA-wide / relay primitives whose findings carry a non-actor
    principal (Authenticated Users for ESC11, the CA object for ESC16), so the
    generic ``_add_adcs_edges`` skips them. Like ESC8 they belong as a single
    edge from the Domain Computers group to the domain; computers reach it via
    their primary-group membership. Both signals come only from the ``--adcs``
    registry enrichment (``ca["adcs"]``) — a ``None``/missing value is "unread",
    not "safe", so only the definite condition draws an edge.
    """
    if not domain_sids:
        return
    # ESC16 is latent when DCs are in full strong-binding enforcement (=2) — the
    # stripped SID extension can't be exploited while DCs reject weak mappings.
    # Gate the edge on it exactly as the ESC9 edge is (its finding gates on
    # strong_binding != 2), so the pathfinder never shows a currently-dead DA
    # path; the ESC16 finding still reports the latent misconfiguration.
    strong_binding = 1  # 1 = compatibility (default when unread)
    for obj in objects:
        if obj.get("object_class") == "dc_registry":
            try:
                strong_binding = int(obj.get("properties", {}).get(
                    "StrongCertificateBindingEnforcement", 1))
            except (ValueError, TypeError):
                strong_binding = 1
            break
    for ca in objects:
        if ca.get("object_class") != "pki":
            continue
        adcs = ca.get("adcs") or {}
        dom = _adcs_domain_sid_for(ca.get("object_sid") or "", domain_sids)
        if not dom:
            continue
        if adcs.get("enforce_encrypt_rpc") is False:  # ESC11: ICPR RPC relayable
            graph[f"{dom}-515"].add((dom, "ADCSESC11"))
        if adcs.get("security_ext_disabled") is True and strong_binding != 2:
            graph[f"{dom}-515"].add((dom, "ADCSESC16"))  # ESC16: CA-wide ESC9


def _add_coercion_edges(graph, objects, domain_sids):
    """Add CoerceToTGT edges: non-DC unconstrained-delegation host -> domain.

    An attacker controlling a host with unconstrained delegation can coerce a
    DC (PetitPotam/PrinterBug) to authenticate to it, capture the DC's TGT, and
    DCSync — i.e. domain compromise. DCs themselves (SERVER_TRUST) are excluded
    (already Tier Zero), as are disabled accounts.
    """
    if not domain_sids:
        return
    for obj in objects:
        if obj.get("object_class") not in ("user", "computer"):
            continue
        uac = _get_uac(obj)
        if not (uac & UAC.TRUSTED_FOR_DELEGATION):
            continue
        if uac & UAC.SERVER_TRUST or uac & UAC.ACCOUNT_DISABLE:
            continue
        sid = obj.get("object_sid") or ""
        dom = _adcs_domain_sid_for(sid, domain_sids)
        if sid and dom and sid != dom:
            graph[sid].add((dom, "CoerceToTGT"))


def _add_relay_edges(graph, objects, domain_sids, local_group_members):
    """Add CoerceAndRelayNTLMTo{SMB,LDAP,LDAPS} edges from the coercible set.

    Edges are drawn ONLY where the target's signing/channel-binding posture is
    *known* not-enforced (from crawl ``relay_posture``); unknown (``None``)
    draws nothing. Like ``_add_esc8_edges``, edges emanate from the Domain
    Computers group ``f"{dom}-515"`` (coercion needs no ownership of the
    victim). LDAP/LDAPS require a WebClient-running **DC** (cross-protocol
    HTTP→LDAP relay yielding a privileged write), per design Decision B1.
    """
    if not domain_sids:
        return

    def _known_off(v) -> bool:
        if v is None:
            return False
        try:
            return int(v) != 2
        except (ValueError, TypeError):
            return False

    computers = [o for o in objects if o.get("object_class") == "computer"]
    comp_sids = {(o.get("object_sid") or "").upper() for o in computers
                 if o.get("object_sid")
                 and not (_get_uac(o) & UAC.ACCOUNT_DISABLE)}

    # hostname -> computer SID (cover every identity the crawl may have used)
    host_to_sid: dict[str, str] = {}
    for o in computers:
        sid = o.get("object_sid") or ""
        if not sid:
            continue
        props = o.get("properties", {})
        for key in (o.get("name"), (o.get("name") or "").rstrip("$"),
                    props.get("dNSHostName"), o.get("dNSHostName"),
                    (props.get("sAMAccountName") or "").rstrip("$")):
            if key:
                host_to_sid[str(key).lower()] = sid

    # --- SMB relay: target with signing off AND a coercible computer admin ---
    admins_on: dict[str, set[str]] = {}
    for m in local_group_members or []:
        if m.get("edge_type") != "AdminTo":
            continue
        t_sid = host_to_sid.get(str(m.get("target_host", "")).lower())
        if t_sid:
            admins_on.setdefault(t_sid.upper(), set()).add(
                str(m.get("member_sid", "")).upper())
    for o in computers:
        rp = o.get("relay_posture") or {}
        if rp.get("smb_signing_required") is not False:
            continue
        t_sid = o.get("object_sid") or ""
        victims = admins_on.get(t_sid.upper(), set())
        if any(v in comp_sids and v != t_sid.upper() for v in victims):
            dom = _adcs_domain_sid_for(t_sid, domain_sids)
            if dom:
                graph[f"{dom}-515"].add((t_sid, "CoerceAndRelayNTLMToSMB"))

    # --- LDAP/LDAPS relay: per domain, a WebClient DC + a signing-off DC ------
    dcs_by_domain: dict[str, list[dict]] = {}
    for o in computers:
        uac = _get_uac(o)
        if not (uac & UAC.SERVER_TRUST) or (uac & UAC.ACCOUNT_DISABLE):
            continue
        dom = _adcs_domain_sid_for(o.get("object_sid") or "", domain_sids)
        if dom:
            dcs_by_domain.setdefault(dom, []).append(o)
    for dom, dcs in dcs_by_domain.items():
        webclient_dc = any((d.get("relay_posture") or {}).get("webclient_running") is True
                           for d in dcs)
        if not webclient_dc:
            continue
        ldap_off = any(_known_off(((d.get("relay_posture") or {}).get("dc_registry") or {})
                                   .get("LDAPServerIntegrity")) for d in dcs)
        cbt_off = any(_known_off(((d.get("relay_posture") or {}).get("dc_registry") or {})
                                 .get("LdapEnforceChannelBinding")) for d in dcs)
        if ldap_off:
            graph[f"{dom}-515"].add((dom, "CoerceAndRelayNTLMToLDAP"))
        if cbt_off:
            graph[f"{dom}-515"].add((dom, "CoerceAndRelayNTLMToLDAPS"))


def _add_network_edges(
    graph: dict[str, set[tuple[str, str]]],
    sid_names: dict[str, str],
    objects: list[dict],
    sid_map: dict[str, str],
    sessions: list[dict] | None = None,
    local_group_members: list[dict] | None = None,
) -> None:
    """Add HasSession and local-access edges to an attack graph.

    Session edges (HasSession):
      Computer --[HasSession]--> User
      The computer "possesses" the user's credentials.  If you compromise
      the computer, you gain the user's credentials.  In graph terms the
      edge goes from the host (source of compromise) to the user (target
      of credential theft).

    Local-access edges (AdminTo, CanRDP, ExecuteDCOM, CanPSRemote):
      User --[AdminTo/...]--> Computer
      The user can access the computer with the given privilege level.
    """
    # Build hostname -> computer SID map
    host_to_sid: dict[str, str] = {}
    for obj in objects:
        if obj.get("object_class") != "computer":
            continue
        sid = obj.get("object_sid", "")
        if not sid:
            continue
        name = obj.get("name", "")
        props = obj.get("properties", {})
        dns_name = props.get("dNSHostName", "")

        if name:
            host_to_sid[name.lower().rstrip("$")] = sid
            host_to_sid[name.lower()] = sid
        if dns_name:
            host_to_sid[dns_name.lower()] = sid

    # Build username -> user SID map
    name_to_sid: dict[str, str] = {}
    for s, n in sid_map.items():
        name_to_sid[n.lower()] = s
    for obj in objects:
        sid = obj.get("object_sid", "")
        name = obj.get("name", "")
        if sid and name:
            name_to_sid[name.lower()] = sid

    # HasSession edges: computer -> user (computer possesses user credentials)
    if sessions:
        for sess in sessions:
            user = sess.get("username", "")
            host = sess.get("target_host", "")
            if not user or not host:
                continue
            # Resolve user to SID
            user_lower = user.lower()
            if "\\" in user_lower:
                user_lower = user_lower.split("\\", 1)[1]
            user_sid = name_to_sid.get(user_lower, "")
            # Resolve host to SID
            host_sid = host_to_sid.get(host.lower(), "")
            if user_sid and host_sid and user_sid != host_sid:
                graph[host_sid].add((user_sid, "HasSession"))
                if host_sid not in sid_names and host:
                    sid_names[host_sid] = host
                if user_sid not in sid_names and user:
                    sid_names[user_sid] = user

    # Local-access edges: member -> computer
    if local_group_members:
        for member in local_group_members:
            member_sid = member.get("member_sid", "")
            host = member.get("target_host", "")
            edge_type = member.get("edge_type", "AdminTo")
            if not member_sid or not host:
                continue
            host_sid = host_to_sid.get(host.lower(), "")
            if host_sid and member_sid != host_sid:
                graph[member_sid].add((host_sid, edge_type))
                if member_sid not in sid_names:
                    name = member.get("member_name", "") or sid_map.get(member_sid, member_sid)
                    sid_names[member_sid] = name
                if host_sid not in sid_names:
                    sid_names[host_sid] = host


def _owner_rights_limited(obj: dict) -> bool:
    """True when the object's DACL has an OWNER RIGHTS (S-1-3-4) ACE that does
    NOT grant full control. Per the post-2021 model, such an ACE replaces the
    owner's implicit rights with exactly what it grants, so an owner (or a
    principal who can set the owner) gets only limited rights — not takeover.
    No S-1-3-4 ACE → default (full) owner rights → not limited."""
    found = False
    for ace in obj.get("dacl", []):
        if ace.get("trustee_sid") != "S-1-3-4" or "ALLOWED" not in ace.get("ace_type", ""):
            continue
        found = True
        rights = _extract_acl_rights(ace)
        if any(r in rights for r in ("GenericAll", "WriteDACL", "WriteOwner")):
            return False  # owner retains takeover-capable rights
    return found


def _acl_edge_labels(mask: int, object_type: str | None) -> list[str]:
    """Return granular edge labels for an ACE's access mask and object type.

    Uses actual AD permission/right names.  ``WriteProperty`` edges use
    colon notation (``WriteProperty:<attribute>``) to show the target
    attribute.
    """
    labels: list[str] = []

    # Mask-level rights — each flag tested individually
    if mask & AccessMask.GENERIC_ALL:
        labels.append("GenericAll")
    if mask & AccessMask.WRITE_DAC:
        labels.append("WriteDACL")
    if mask & AccessMask.WRITE_OWNER:
        labels.append("WriteOwner")
    if mask & AccessMask.GENERIC_WRITE:
        labels.append("GenericWrite")

    # Extended rights (DS_CONTROL_ACCESS)
    if mask & AccessMask.DS_CONTROL_ACCESS:
        if object_type is None:
            labels.append("AllExtendedRights")
        elif object_type in _DANGEROUS_EXTENDED_RIGHTS:
            labels.append(GUID_LABELS.get(object_type, object_type))

    # WriteProperty on specific dangerous attributes
    if mask & AccessMask.DS_WRITE_PROPERTY:
        if object_type is None:
            if "GenericWrite" not in labels:  # avoid redundancy with GenericWrite
                labels.append("WriteAllProperties")
        elif object_type in _DANGEROUS_WRITE_PROPS:
            # Shadow Credentials: use dedicated edge label for msDS-KeyCredentialLink
            if object_type == GUID_MSDS_KEY_CREDENTIAL_LINK:
                labels.append("WriteShadowCredentials")
            elif object_type == GUID_MSDS_ALLOWED_TO_ACT:
                labels.append("AddAllowedToAct")
            elif object_type == GUID_ACCOUNT_RESTRICTIONS:
                labels.append("WriteAccountRestrictions")
            else:
                attr_name = GUID_LABELS.get(object_type, object_type)
                labels.append(f"WriteProperty:{attr_name}")

    return labels


def _check_shortest_paths(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
    *,
    sessions: list[dict] | None = None,
    local_group_members: list[dict] | None = None,
    azure_edges: list[dict] | None = None,
    sql_admins: list[dict] | None = None,
    mssql_edges: list[dict] | None = None,
    sccm_edges: list[dict] | None = None,
) -> list[Finding]:
    """Check 15: Shortest attack paths to high-value targets.

    Builds a directed attack graph from group membership, ACL abuse edges,
    ownership, and network-collected edges (HasSession, AdminTo, CanRDP,
    ExecuteDCOM, CanPSRemote), then uses multi-source reverse BFS from
    high-value targets to find shortest paths from any non-builtin principal.
    """
    findings: list[Finding] = []

    # Build the full attack graph (includes delegation, RBCD, SID history,
    # GPLink, Contains, trust edges — not just MemberOf/ACL/Owns/Network)
    graph, sid_names, _ = _build_attack_graph(
        objects, sid_map=sid_map,
        sessions=sessions,
        local_group_members=local_group_members,
        azure_edges=azure_edges,
        sql_admins=sql_admins,
        mssql_edges=mssql_edges,
        sccm_edges=sccm_edges,
    )

    # Map SID -> object_class so we can keep path SOURCES to attacker-
    # controllable principals (users/groups/computers), not GPOs/OUs/etc.
    obj_class: dict[str, str] = {}
    for obj in objects:
        s = obj.get("object_sid") or ""
        if s:
            obj_class[s] = (obj.get("object_class") or "").lower()

    # Find all high-value target SIDs (well-known/RID matches, computed Tier
    # Zero objects incl. Azure tenant, plus DCs detected by RID-516 membership).
    hv_sids = _high_value_target_sids(objects, graph, obj_class)

    if not hv_sids:
        return findings

    # Build reverse graph for BFS from targets backward
    reverse_graph: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for src, edges in graph.items():
        for tgt, label in edges:
            reverse_graph[tgt].add((src, label))

    # Multi-source reverse BFS from all high-value targets, bounded so forest
    # trusts never chain through a third forest (_bounded_reach guard).
    max_depth = SHORTEST_PATH_MAX_DEPTH
    dist, parent, nearest_hv, best_state = _bounded_reach(
        reverse_graph, hv_sids, max_depth)

    # Report findings for reachable non-builtin, non-HV principals
    for sid in sorted(dist.keys(), key=lambda s: dist[s]):
        d = dist[sid]
        if d == 0 or _is_builtin(sid) or sid in hv_sids:
            continue
        # A path SOURCE must be something an attacker can control — a
        # user/group/computer principal. Skip GPOs, OUs, containers, the
        # domain object, etc. (they appear via GPLink/Contains edges but
        # are not attacker-controllable starting points).
        cls = obj_class.get(sid, "")
        if cls and cls not in _PRINCIPAL_CLASSES:
            continue

        # Reconstruct path with edge labels (state-aware, <=1 crossing)
        path_sids: list[str] = [sid]
        path_edges: list[str] = []
        for next_node, edge_label in _walk_parents(sid, parent, best_state):
            path_edges.append(edge_label)
            path_sids.append(next_node)

        path_names = [
            sid_names.get(s, _resolve_name(s, sid_map, domain))
            for s in path_sids
        ]
        target_name = path_names[-1]

        # Build description with edge labels:  name -[label]-> name -[label]-> ...
        desc_parts: list[str] = [path_names[0]]
        for i, edge in enumerate(path_edges):
            desc_parts.append(f"-[{edge}]-> {path_names[i + 1]}")
        path_str = " ".join(desc_parts)

        # Any path to a Tier-Zero target = full domain/forest compromise, which
        # is CRITICAL impact regardless of hop count. The hop count (shown in the
        # report) conveys effort/likelihood, not impact.
        severity = Severity.CRITICAL

        findings.append(Finding(
            category=Category.SHORTEST_PATH,
            severity=severity,
            principal_sid=sid,
            principal_name=path_names[0],
            target_dn="",
            target_name=target_name,
            target_class="high-value",
            description=f"Shortest path ({d} hops): {path_str}",
            details={
                "path_sids": path_sids,
                "path_names": path_names,
                "path_edges": path_edges,
                "depth": d,
                "target_hv_sid": nearest_hv[sid],
            },
        ))

    return findings


def paths_to_target(
    data: dict,
    target: str,
    source: str | None = None,
    max_depth: int = SHORTEST_PATH_MAX_DEPTH,
) -> list[Finding]:
    """Shortest attack paths to an ARBITRARY target (not just Tier Zero).

    Resolves ``target`` (and optional ``source``) by name/SID/sAMAccountName,
    builds the attack graph, and reverse-BFS from the target. With no source,
    returns paths from every controllable principal that can reach the target;
    with a source, returns the single source->target path. Returns Finding
    objects (reusing the shortest-path schema) so existing renderers work.
    """
    objects = data.get("objects", [])
    sid_map = dict(data.get("sid_map", {}))
    domain = data.get("meta", {}).get("domain", "unknown")
    for obj in objects:
        sid = obj.get("object_sid")
        name = obj.get("name") or obj.get("dn", "")
        if sid and name and sid not in sid_map:
            sid_map[sid] = name

    graph, sid_names, _ = _build_attack_graph(
        objects, sid_map=sid_map,
        sessions=data.get("sessions"),
        local_group_members=data.get("local_group_members"),
        azure_edges=data.get("azure_edges"),
        sql_admins=data.get("sql_admins"),
        mssql_edges=data.get("mssql_edges"),
        sccm_edges=data.get("sccm_edges"),
    )
    target_sids = _resolve_owned_sids([target], objects, sid_map)
    if not target_sids:
        return []
    source_sids = _resolve_owned_sids([source], objects, sid_map) if source else None

    obj_class = {o.get("object_sid"): (o.get("object_class") or "").lower()
                 for o in objects if o.get("object_sid")}

    reverse_graph: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for src, edges in graph.items():
        for tgt, label in edges:
            reverse_graph[tgt].add((src, label))

    findings: list[Finding] = []
    for tsid in target_sids:
        # Bounded reverse BFS — forest trusts don't chain (_bounded_reach guard).
        dist, parent, _, best_state = _bounded_reach(
            reverse_graph, {tsid}, max_depth)

        target_name = sid_names.get(tsid, _resolve_name(tsid, sid_map, domain))
        for sid in sorted(dist, key=lambda s: dist[s]):
            d = dist[sid]
            if d == 0:
                continue
            if source_sids is not None:
                if sid not in source_sids:
                    continue
            else:
                cls = obj_class.get(sid, "")
                if (cls and cls not in _PRINCIPAL_CLASSES) or _is_builtin(sid):
                    continue

            path_sids = [sid]
            path_edges: list[str] = []
            for next_node, edge_label in _walk_parents(sid, parent, best_state):
                path_edges.append(edge_label)
                path_sids.append(next_node)
            path_names = [sid_names.get(s, _resolve_name(s, sid_map, domain))
                          for s in path_sids]
            desc_parts = [path_names[0]]
            for i, edge in enumerate(path_edges):
                desc_parts.append(f"-[{edge}]-> {path_names[i + 1]}")
            severity = (Severity.CRITICAL if d <= 2
                        else Severity.HIGH if d <= 4 else Severity.MEDIUM)
            findings.append(Finding(
                category=Category.SHORTEST_PATH,
                severity=severity,
                principal_sid=sid,
                principal_name=path_names[0],
                target_dn="",
                target_name=target_name,
                target_class=obj_class.get(tsid, ""),
                description=f"Path ({d} hops): {' '.join(desc_parts)}",
                details={
                    "path_sids": path_sids,
                    "path_names": path_names,
                    "path_edges": path_edges,
                    "depth": d,
                    "target_sid": tsid,
                },
            ))
    return findings


def _high_value_target_sids(objects, graph, obj_class) -> set[str]:
    """All Tier-Zero / high-value target SIDs: well-known/RID matches, computed
    Tier-Zero objects (domain, Azure tenant/sub/KV, DCs), plus DCs detected by
    membership in the Domain Controllers group (RID 516)."""
    hv: set[str] = set()
    custom_rids = HIGH_VALUE_RIDS - TIER_ZERO_RIDS
    for obj in objects:
        sid = obj.get("object_sid") or ""
        if sid and (_is_high_value(sid) or is_tier_zero_object(obj, custom_rids)):
            hv.add(sid)
    dc_group_sids = {s for s in obj_class if s.rsplit("-", 1)[-1] == "516"}
    if dc_group_sids:
        for src, edges in graph.items():
            for dst, label in edges:
                if label == "MemberOf" and dst in dc_group_sids:
                    hv.add(src)
    return hv


def paths_to_tier_zero(
    data: dict,
    source: str,
    max_depth: int = SHORTEST_PATH_MAX_DEPTH,
) -> list[Finding]:
    """Shortest attack path from ``source`` to its NEAREST Tier-Zero target.

    Unlike :func:`paths_to_target` (which needs a named target), this finds the
    closest high-value target of ANY kind — on-prem Domain Admins / DC, the
    Entra tenant (via hybrid sync), an ADCS CA, etc. Used so that *any* principal
    that shows up on a path can be exported, even when the destination isn't DA.
    Returns SHORTEST_PATH Findings (one per resolved source SID).
    """
    objects = data.get("objects", [])
    sid_map = dict(data.get("sid_map", {}))
    domain = data.get("meta", {}).get("domain", "unknown")
    for obj in objects:
        sid = obj.get("object_sid")
        name = obj.get("name") or obj.get("dn", "")
        if sid and name and sid not in sid_map:
            sid_map[sid] = name

    graph, sid_names, _ = _build_attack_graph(
        objects, sid_map=sid_map,
        sessions=data.get("sessions"),
        local_group_members=data.get("local_group_members"),
        azure_edges=data.get("azure_edges"),
        sql_admins=data.get("sql_admins"),
        mssql_edges=data.get("mssql_edges"),
        sccm_edges=data.get("sccm_edges"),
    )
    source_sids = _resolve_owned_sids([source], objects, sid_map)
    if not source_sids:
        return []
    obj_class = {o.get("object_sid"): (o.get("object_class") or "").lower()
                 for o in objects if o.get("object_sid")}
    hv_sids = _high_value_target_sids(objects, graph, obj_class)
    if not hv_sids:
        return []

    findings: list[Finding] = []
    for ssid in source_sids:
        # Bounded forward BFS from the source (forest trusts don't chain); the
        # nearest reachable Tier-Zero node is the hit.
        dist, parent, _, best_state = _bounded_reach(graph, {ssid}, max_depth)
        reachable_hv = [h for h in hv_sids if h in dist and h != ssid]
        if not reachable_hv:
            continue
        hit = min(reachable_hv, key=lambda h: dist[h])

        path_sids = [hit]
        path_edges: list[str] = []
        for prev, label in _walk_parents(hit, parent, best_state):
            path_edges.append(label)
            path_sids.append(prev)
        path_sids.reverse()
        path_edges.reverse()
        path_names = [sid_names.get(s, _resolve_name(s, sid_map, domain))
                      for s in path_sids]
        d = len(path_edges)
        desc_parts = [path_names[0]]
        for i, edge in enumerate(path_edges):
            desc_parts.append(f"-[{edge}]-> {path_names[i + 1]}")
        severity = (Severity.CRITICAL if d <= 2
                    else Severity.HIGH if d <= 4 else Severity.MEDIUM)
        findings.append(Finding(
            category=Category.SHORTEST_PATH,
            severity=severity,
            principal_sid=ssid,
            principal_name=path_names[0],
            target_dn="",
            target_name=path_names[-1],
            target_class=obj_class.get(hit, ""),
            description=f"Path ({d} hops): {' '.join(desc_parts)}",
            details={
                "path_sids": path_sids,
                "path_names": path_names,
                "path_edges": path_edges,
                "depth": d,
                "target_sid": hit,
            },
        ))
    return findings


def tier_zero_reach(data: dict) -> dict[str, int]:
    """Map principal SID -> min hops to a Tier Zero target (from attack paths)."""
    result = analyze(data, categories={"paths"})
    reach: dict[str, int] = {}
    for f in result.findings:
        if f.category == Category.SHORTEST_PATH:
            sid = f.principal_sid
            d = f.details.get("depth", 99)
            if sid and (sid not in reach or d < reach[sid]):
                reach[sid] = d
    return reach


def name_to_sid_index(data: dict) -> dict[str, str]:
    """Lower-cased name / sAMAccountName -> SID, for resolving finding principals."""
    idx: dict[str, str] = {}
    for sid, name in (data.get("sid_map") or {}).items():
        if name:
            idx.setdefault(name.lower(), sid)
    for o in data.get("objects", []):
        sid = o.get("object_sid")
        if not sid:
            continue
        nm = o.get("name")
        if nm:
            idx.setdefault(nm.lower(), sid)
        sam = (o.get("properties") or {}).get("sAMAccountName")
        if sam:
            idx[sam.lower()] = sid   # sAMAccountName wins (scan findings use it)
    return idx


def _node_matches_predicate(obj: dict, pred: str) -> bool:
    """Evaluate a single ad-hoc query predicate against an object."""
    cls = (obj.get("object_class") or "").lower()
    props = obj.get("properties", {}) or {}
    uac = _get_uac(obj)
    p = pred.strip().lower()
    if not p:
        return True
    if p.startswith("type:"):
        return cls == p.split(":", 1)[1]
    if p.startswith("name:"):
        return p.split(":", 1)[1] in (obj.get("name", "") or "").lower()
    if p == "tier0":
        return is_tier_zero_object(obj)
    if p == "kerberoastable":
        spns = props.get("servicePrincipalName") or []
        return cls == "user" and bool(spns)
    if p == "asrep":
        return bool(uac & UAC.DONT_REQ_PREAUTH)
    if p == "unconstrained":
        return bool(uac & UAC.TRUSTED_FOR_DELEGATION) and not (uac & UAC.SERVER_TRUST)
    if p == "enabled":
        return not (uac & UAC.ACCOUNT_DISABLE)
    if p == "disabled":
        return bool(uac & UAC.ACCOUNT_DISABLE)
    if p == "admincount":
        return bool(props.get("adminCount"))
    raise ValueError(
        f"Unknown predicate: {pred!r} (use type:/name:/tier0/kerberoastable/"
        "asrep/unconstrained/enabled/disabled/admincount)"
    )


def query_graph(
    data: dict,
    predicates: list[str] | None = None,
    reaches: str | None = None,
    reachable_from: str | None = None,
    max_depth: int = SHORTEST_PATH_MAX_DEPTH,
) -> list[dict]:
    """Ad-hoc graph query: filter objects by predicates and/or reachability.

    predicates: ANDed node predicates (see _node_matches_predicate).
    reaches: keep only nodes with a path to this target ("tier0" = any Tier
        Zero node, else a resolved name/SID).
    reachable_from: keep only nodes reachable FROM this source principal.
    Returns dicts: {sid, name, type, tags}.
    """
    objects = data.get("objects", [])
    sid_map = dict(data.get("sid_map", {}))
    domain = data.get("meta", {}).get("domain", "unknown")
    for obj in objects:
        s = obj.get("object_sid")
        n = obj.get("name") or obj.get("dn", "")
        if s and n and s not in sid_map:
            sid_map[s] = n

    preds = predicates or []
    matched = {o.get("object_sid"): o for o in objects
               if o.get("object_sid")
               and all(_node_matches_predicate(o, p) for p in preds)}
    result_sids = set(matched)

    if reaches or reachable_from:
        graph, sid_names, _ = _build_attack_graph(
            objects, sid_map=sid_map,
            sessions=data.get("sessions"),
            local_group_members=data.get("local_group_members"),
            azure_edges=data.get("azure_edges"),
            sql_admins=data.get("sql_admins"),
            mssql_edges=data.get("mssql_edges"),
            sccm_edges=data.get("sccm_edges"),
        )
    else:
        sid_names = {o.get("object_sid"): (o.get("name") or o.get("dn", ""))
                     for o in objects if o.get("object_sid")}

    if reaches:
        if reaches.lower() == "tier0":
            targets = {o.get("object_sid") for o in objects
                       if o.get("object_sid")
                       and (_is_high_value(o.get("object_sid")) or is_tier_zero_object(o))}
        else:
            targets = _resolve_owned_sids([reaches], objects, sid_map)
        reverse: dict[str, set[str]] = defaultdict(set)
        for src, edges in graph.items():
            for dst, _label in edges:
                reverse[dst].add(src)
        reach_set: set[str] = set()
        seen = set(targets)
        queue = deque((t, 0) for t in targets)
        while queue:
            cur, d = queue.popleft()
            if d >= max_depth:
                continue
            for pred in reverse.get(cur, set()):
                if pred in seen:
                    continue
                seen.add(pred)
                reach_set.add(pred)
                queue.append((pred, d + 1))
        result_sids &= reach_set

    if reachable_from:
        sources = _resolve_owned_sids([reachable_from], objects, sid_map)
        from_set: set[str] = set()
        # Generic reachability query (not a reported attack path): intentionally
        # forest-unaware — it does not apply the _bounded_reach non-chaining guard.
        seen = set(sources)
        queue = deque((s, 0) for s in sources)
        while queue:
            cur, d = queue.popleft()
            if d >= max_depth:
                continue
            for dst, _label in graph.get(cur, set()):
                if dst in seen:
                    continue
                seen.add(dst)
                from_set.add(dst)
                queue.append((dst, d + 1))
        result_sids &= from_set

    by_sid = {o.get("object_sid"): o for o in objects if o.get("object_sid")}
    rows: list[dict] = []
    for s in sorted(result_sids, key=lambda x: sid_names.get(x, x)):
        obj = by_sid.get(s, {})
        tags = [t for t in ("kerberoastable", "asrep", "unconstrained", "admincount", "tier0")
                if obj and _safe_pred(obj, t)]
        rows.append({
            "sid": s,
            "name": sid_names.get(s, _resolve_name(s, sid_map, domain)),
            "type": (obj.get("object_class") or "").lower(),
            "tags": tags,
        })
    return rows


def _safe_pred(obj: dict, pred: str) -> bool:
    try:
        return _node_matches_predicate(obj, pred)
    except ValueError:
        return False


# AzureRM control edges that make an SP tier-zero when held over a whole
# subscription or management group: full control incl. the ability to grant
# RBAC. (AzureHound per-resource kinds like AZSubscriptionOwner are mapped to
# these fixed labels before reaching _add_azure_edges, so matching the label
# set + a sub/MG target-class gate is sufficient.)
_AZURERM_TIER0_LABELS = {"AZOwner", "AZUserAccessAdministrator"}


# ---------------------------------------------------------------------------
# Blast radius (owned principals)
# ---------------------------------------------------------------------------
def _add_azure_edges(graph, azure_edges, objects=None):
    """Add Azure/Entra + hybrid edges into the unified attack graph.

    Each azure edge is {edge_type, source_id, target_id}; the source can
    compromise/reach the target. Includes hybrid SyncedTo* edges that bridge
    on-prem AD (SID nodes) and Entra (GUID nodes), enabling cross-realm paths.

    High-value Entra role assignments (e.g. Global Administrator) target the
    role's *scope* ("/"), so we also link the holder to the tenant object
    (Tier Zero) — holding such a role == tenant compromise.
    """
    from ..utils_pkg.azure_ingestor import (
        _HIGHVALUE_ENTRA_ROLES, _HIGHVALUE_ENTRA_ROLE_NAMES,
        _APP_CREDENTIAL_ENTRA_ROLES, classify_graph_approle)

    tenant_sids = [o.get("object_sid") for o in (objects or [])
                   if o.get("object_class") == "azure_tenant" and o.get("object_sid")]

    for edge in azure_edges or []:
        src = edge.get("source_id", "")
        dst = edge.get("target_id", "")
        label = edge.get("edge_type", "")
        if src and dst and label and src != dst:
            graph[src].add((dst, label))
        # Route high-value role holders to the tenant (Tier Zero). Carry the
        # role name on the edge so paths show WHICH role grants the access.
        if label in ("AZHasRole", "AZPIMEligible"):
            props = edge.get("properties") or {}
            role = props.get("roleTemplateId", "")
            # App-credential roles (App Admin / Cloud App Admin) are NOT routed
            # straight to the tenant — they get AZAddSecret edges to privileged
            # apps/SPs below, so a tenant path composes only when such a target
            # exists (no over-claim). True tenant-takeover roles keep this edge.
            # Scope gate (M1): only a tenant-wide assignment (directoryScopeId,
            # here `dst`, == "/" or absent) grants tenant takeover — an AU/app-
            # scoped assignment does not. Missing/empty = tenant-wide (back-compat).
            if (role in _HIGHVALUE_ENTRA_ROLES
                    and role not in _APP_CREDENTIAL_ENTRA_ROLES
                    and (dst or "/") == "/"):
                rname = (_HIGHVALUE_ENTRA_ROLE_NAMES.get(role)
                         or props.get("roleName") or "privileged role")
                routed_label = f"{label}: {rname}"
                for tsid in tenant_sids:
                    if src and src != tsid:
                        graph[src].add((tsid, routed_label))

    # Microsoft Graph app-role escalation edges (AZMG*). A service principal
    # holding a high-risk Graph app-role can escalate to tenant takeover; model
    # it as traversable edges so shortest-path / Tier Zero light up the route.
    # Matched by appRoleId GUID alone (globally unique to MS Graph), so a grant
    # is caught even if the MS Graph resource SP object was not collected.
    sp_app_sids = {o.get("object_sid") for o in (objects or [])
                   if o.get("object_class") in ("aad_sp", "aad_app")
                   and o.get("object_sid")}

    # high_value_targets: aad_sp/aad_app only (you cannot add a secret to a
    # user/group) that EITHER (a) hold a high-value directory role OR (b) hold a
    # tenant-takeover Graph app-role. (b) is required so the chained path
    # App.RW.All SP -> add-secret -> RoleMgmt SP -> Tenant is modeled; the set
    # stays small (privileged principals only), so no edge explosion.
    # Case-folded node id -> class, for resolving an AzureRM edge's target_id
    # (an ARM path) to its node class. For sub/MG nodes object_sid IS the ARM
    # path, so an exact (case-folded) match resolves.
    _azrm_class = {(o.get("object_sid") or "").lower(): o.get("object_class")
                   for o in (objects or []) if o.get("object_sid")}
    high_value_targets: set[str] = set()
    for edge in azure_edges or []:
        src = edge.get("source_id", "")
        if src not in sp_app_sids:
            continue
        et = edge.get("edge_type", "")
        props = edge.get("properties") or {}
        if et in ("AZHasRole", "AZPIMEligible"):
            # Scope gate (M1): a scoped (AU/app) directory role does not make the
            # SP tier-zero. Gate here only — NOT the AZAppRoleAssignment /
            # AzureRM branches, whose target_id is a resource, not a scope.
            if ((edge.get("target_id") or "/") == "/"
                    and (props.get("isHighValue")
                         or props.get("roleTemplateId") in _HIGHVALUE_ENTRA_ROLES)):
                high_value_targets.add(src)
        elif et == "AZAppRoleAssignment":
            info = classify_graph_approle(props.get("appRoleId", ""))
            if info and info["kind"] == "tenant":
                high_value_targets.add(src)
        elif et in _AZURERM_TIER0_LABELS:
            # SP that is Owner / User Access Administrator over a whole
            # subscription or management group — tier-zero via AzureRM, so a
            # worthwhile add-secret target (an attacker who hijacks it reaches
            # the subscription/MG). VM / RG / resource-scoped ownership and
            # Contributor are intentionally excluded (not whole-sub control).
            if _azrm_class.get((edge.get("target_id") or "").lower()) in (
                    "azure_sub", "azure_mg"):
                high_value_targets.add(src)

    # High-value GROUPS: a group that itself holds a privileged directory role.
    # Adding oneself to such a group inherits the role (AZMGAddMember target).
    group_sids = {o.get("object_sid") for o in (objects or [])
                  if o.get("object_class") == "aad_group" and o.get("object_sid")}
    high_value_group_sids: set[str] = set()
    for edge in azure_edges or []:
        if edge.get("edge_type") not in ("AZHasRole", "AZPIMEligible"):
            continue
        src = edge.get("source_id", "")
        if src not in group_sids:
            continue
        props = edge.get("properties") or {}
        # Scope gate (M1): a scoped role on the group does not confer tenant-wide
        # privilege, so joining it is not an escalation.
        if ((edge.get("target_id") or "/") == "/"
                and (props.get("isHighValue")
                     or props.get("roleTemplateId") in _HIGHVALUE_ENTRA_ROLES)):
            high_value_group_sids.add(src)

    for edge in azure_edges or []:
        if edge.get("edge_type") != "AZAppRoleAssignment":
            continue
        src = edge.get("source_id", "")
        if not src:
            continue
        info = classify_graph_approle((edge.get("properties") or {}).get("appRoleId", ""))
        if not info:
            continue
        if info["kind"] == "tenant":
            routed = f"{info['primitive']}: {info['permission']}"
            for tsid in tenant_sids:
                if tsid and src != tsid:
                    graph[src].add((tsid, routed))
        elif info["kind"] == "addsecret":
            # Application.ReadWrite.All grants both add-credential and add-owner
            # to a target app/SP — both are the same takeover; surface both names.
            for t in high_value_targets:
                if t and t != src:
                    graph[src].add((t, "AZMGAddSecret"))
                    graph[src].add((t, "AZMGAddOwner"))
        elif info["kind"] == "addmember":
            # GroupMember/Group.ReadWrite.All: add self to a role-bearing group.
            for g in high_value_group_sids:
                if g and g != src:
                    graph[src].add((g, "AZMGAddMember"))

    # App-credential directory roles (Application Administrator / Cloud
    # Application Administrator): the holder can add a credential to any app/SP
    # and act as it. Model it precisely — AZAddSecret to each privileged app/SP
    # (reusing high_value_targets) — so the existing SP->tenant chain completes
    # the path only when a privileged target exists, instead of the old blanket
    # role->tenant shortcut that over-claimed takeover.
    for edge in azure_edges or []:
        if edge.get("edge_type") not in ("AZHasRole", "AZPIMEligible"):
            continue
        src = edge.get("source_id", "")
        if not src:
            continue
        role = (edge.get("properties") or {}).get("roleTemplateId", "")
        if role not in _APP_CREDENTIAL_ENTRA_ROLES:
            continue
        # Scope gate (M1): a scoped App/Cloud App Admin cannot add secrets
        # tenant-wide, so it sources no AZAddSecret edges here.
        if (edge.get("target_id") or "/") != "/":
            continue
        for t in high_value_targets:
            if t and t != src:
                graph[src].add((t, "AZAddSecret"))


# Attack-graph cache: keyed by id(objects), storing the input references so a
# reused id() can never alias (identity-checked on hit). Bounded LRU — one loaded
# collection normally, room for a hybrid/second. Cleared on collection change.
_GRAPH_CACHE: "OrderedDict[int, tuple]" = OrderedDict()
# Membership-graph cache: _build_group_graph does an expensive transitive DFS and
# is called by _build_attack_graph, _expand_actor_findings, and the nested-
# membership check — cache it by objects identity so it's built once.
_GROUP_GRAPH_CACHE: "OrderedDict[int, tuple]" = OrderedDict()
_GRAPH_CACHE_MAX = 2


def clear_graph_cache() -> None:
    """Drop the cached attack/membership graph(s). Call when the loaded
    collection changes (a new collection means new graphs)."""
    _GRAPH_CACHE.clear()
    _GROUP_GRAPH_CACHE.clear()


def _domain_sid_for_dn(dn: str, dc_suffix_to_sid: dict[str, str]) -> str:
    """Resolve the owning domain SID of an object from its DN's DC= suffix.

    e.g. "CN=ext,CN=System,DC=corp,DC=com" -> looks up "dc=corp,dc=com".
    Returns "" when no collected domain matches (caller falls back).
    """
    suffix = ",".join(p.strip() for p in (dn or "").lower().split(",")
                      if p.strip().startswith("dc="))
    return dc_suffix_to_sid.get(suffix, "") if suffix else ""


# Edges that cross a forest/external trust boundary. Forest trusts are NOT
# transitive through a third forest, so a path may traverse at most one of
# these; _bounded_reach enforces that. SameForestTrust is free (genuinely
# transitive within a forest).
_CROSS_FOREST_LABELS = {"CrossForestTrust", "AbuseTGTDelegation", "SpoofSIDHistory"}

# ADCS CA-hierarchy structural edges: definitional "this CA anchors / is trusted
# by / was signed by" relationships, emitted into the graph for visualization but
# NOT real escalation primitives. They must never be *traversed* by pathfinding —
# on imported data a CA/NTAuth/AIACA object carries a DACL, and composing an
# inbound ACL edge with one of these would fabricate a path to domain compromise
# (holding an ACL over the AD object of a root CA / NTAuth store is not itself a
# domain-takeover primitive). Kept out of _bounded_reach and dijkstra traversal.
_STRUCTURAL_ONLY_EDGES = frozenset({
    "RootCAFor", "NTAuthStoreFor", "TrustedForNTAuth", "EnterpriseCAFor",
    "IssuedSignedBy",
})


def _bounded_reach(
    adjacency: dict[str, set[tuple[str, str]]],
    sources: set[str] | list[str],
    max_depth: int,
) -> tuple[
    dict[str, int],
    dict[tuple[str, bool], tuple[str, bool, str]],
    dict[str, str],
    dict[str, bool],
]:
    """BFS over `adjacency` from `sources` that crosses at most one forest
    boundary per path (a `_CROSS_FOREST_LABELS` edge).

    Returns (dist, parent, source_of, best_state):
      - dist: node -> min hops
      - parent: (node, crossed) -> (prev_node, prev_crossed, edge_label)
      - source_of: node -> which source its min-hop route came from
      - best_state: node -> the `crossed` flag of its min-hop arrival

    State is (node, crossed_boundary): a cross-forest edge is traversable only
    while the boundary is uncrossed and then flips it, so chained forest trusts
    (A->B->C) never compose. With the crossing constraint, shortest paths have
    optimal substructure on (node, state), NOT on node alone — a node can sit
    on a path in a different state than its own min-hop state — so `parent` is
    keyed by state. Reconstruct with `_walk_parents`, which starts from
    `best_state[node]` and follows the state chain; a node-keyed parent map
    would splice inconsistent states and render an invalid path.
    """
    dist: dict[str, int] = {}
    parent: dict[tuple[str, bool], tuple[str, bool, str]] = {}
    source_of: dict[str, str] = {}
    best_state: dict[str, bool] = {}
    visited: set[tuple[str, bool]] = set()
    queue: deque[tuple[str, int, bool]] = deque()
    for s in sources:
        dist[s] = 0
        source_of[s] = s
        best_state[s] = False
        visited.add((s, False))
        queue.append((s, 0, False))

    while queue:
        current, d, crossed = queue.popleft()
        if d >= max_depth:
            continue
        for nxt, label in adjacency.get(current, set()):
            if label in _STRUCTURAL_ONLY_EDGES:
                continue  # definitional ADCS hierarchy edge, not an escalation
            is_cross = label in _CROSS_FOREST_LABELS
            if is_cross and crossed:
                continue  # second forest boundary — forest trusts don't chain
            ncrossed = crossed or is_cross
            if (nxt, ncrossed) in visited:
                continue
            visited.add((nxt, ncrossed))
            parent[(nxt, ncrossed)] = (current, crossed, label)
            if nxt not in dist:  # first sighting (FIFO => min hops)
                dist[nxt] = d + 1
                source_of[nxt] = source_of[current]
                best_state[nxt] = ncrossed
            queue.append((nxt, d + 1, ncrossed))
    return dist, parent, source_of, best_state


def _walk_parents(
    node: str,
    parent: dict[tuple[str, bool], tuple[str, bool, str]],
    best_state: dict[str, bool],
) -> list[tuple[str, str]]:
    """Reconstruct a valid route from `node` back toward its source, as an
    ordered list of (prev_node, edge_label) pairs — the state-aware equivalent
    of walking a node-keyed parent map. Starts from `node`'s min-hop state so
    the returned chain honours the one-crossing rule and its length equals
    `dist[node]`.
    """
    chain: list[tuple[str, str]] = []
    cur = node
    cr = best_state.get(node, False)
    while (cur, cr) in parent:
        prev_node, prev_crossed, label = parent[(cur, cr)]
        chain.append((prev_node, label))
        cur, cr = prev_node, prev_crossed
    return chain


def _add_intraforest_closure(
    graph: dict[str, set[tuple[str, str]]], objects: list[dict],
) -> None:
    """Make intra-forest reachability complete.

    SameForestTrust is genuinely transitive and two-way: every domain in a
    forest reaches every other, even when a pair didn't directly enumerate each
    other. Derive forests by union-find over existing SameForestTrust edges
    (restricted to collected domain SIDs) and add SameForestTrust between every
    pair in each multi-domain component. Structural only — never abuse edges.
    """
    domain_sids = {o.get("object_sid") for o in objects
                   if o.get("object_class") == "domain" and o.get("object_sid")}
    if len(domain_sids) < 2:
        return

    parent: dict[str, str] = {s: s for s in domain_sids}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    for src, edges in graph.items():
        if src not in domain_sids:
            continue
        for dst, label in edges:
            if label == "SameForestTrust" and dst in domain_sids:
                union(src, dst)

    forests: dict[str, list[str]] = defaultdict(list)
    for s in domain_sids:
        forests[find(s)].append(s)

    for members in forests.values():
        if len(members) < 2:
            continue
        for a in members:
            for b in members:
                if a != b:
                    graph[a].add((b, "SameForestTrust"))


def _add_sqladmin_edges(
    graph: dict[str, set[tuple[str, str]]], objects: list[dict],
    sql_admins: list[dict] | None,
) -> None:
    """Draw SQLAdmin edges: each MSSQL sysadmin principal -> the host computer.

    A sysadmin login can run xp_cmdshell and execute code as the SQL service
    account on the host. The principal may be a user or a group; a group node's
    membership expands through existing MemberOf edges, so no re-expansion here.
    Principals whose SID is not a collected object are skipped (no phantom node).
    """
    if not sql_admins:
        return
    known = {o.get("object_sid") for o in objects if o.get("object_sid")}
    for admin in sql_admins:
        psid = admin.get("principal_sid")
        comp = admin.get("computer_sid")
        if psid and comp and psid in known and comp in known and psid != comp:
            graph[psid].add((comp, "SQLAdmin"))


def _add_mssql_edges(
    graph: dict[str, set[tuple[str, str]]],
    mssql_edges: list[dict] | None,
    objects: list[dict] | None = None,
) -> None:
    """Add MSSQL-plane edges into the unified attack graph.

    Each edge is the normalized shape produced identically by the native TDS
    collector and the MSSQLHound ingestor:
    ``{edge_type, source_id, target_id, properties}`` — mirroring
    ``_add_azure_edges``. Node ids are canonical and source-independent (server
    ``<ad_computer_sid>:<port>``, login ``<name>@<server>``), so AD principals
    (bare SID), MSSQL logins/servers, and the AD computer compose into one
    traversable path, e.g. ``principal -HasLogin-> login -ControlServer->
    server -ExecuteOnHost-> computer``.

    Edges flagged ``properties.traversable is False`` are informational only and
    are not added to the attack graph.
    """
    for edge in mssql_edges or []:
        src = edge.get("source_id", "")
        dst = edge.get("target_id", "")
        label = edge.get("edge_type", "")
        if not (src and dst and label) or src == dst:
            continue
        if (edge.get("properties") or {}).get("traversable") is False:
            continue
        graph[src].add((dst, label))


def _add_sccm_edges(
    graph: dict[str, set[tuple[str, str]]],
    sccm_edges: list[dict] | None,
    objects: list[dict] | None = None,
) -> None:
    """Add SCCM-plane edges into the unified attack graph.

    Same normalized shape and semantics as ``_add_mssql_edges``:
    ``{edge_type, source_id, target_id, properties}``, produced identically by
    the native SCCM collector and the ConfigManBearPig ingestor. Node ids
    collide by construction (site = site code, collection ``<id>@<site>``,
    admin ``<DOMAIN\\user>@<site>``, client ``GUID:<guid>``), so AD principals
    (bare SID), the SCCM plane, and — via the shared site-server computer and
    the MSSQL plane — a SQL foothold compose into one traversable path, e.g.
    ``principal -AssignAllPermissions-> site`` or
    ``login -ControlServer-> server -ExecuteOnHost-> computer
    -AssignAllPermissions-> site``.

    Edges flagged ``properties.traversable is False`` are informational only.
    """
    for edge in sccm_edges or []:
        src = edge.get("source_id", "")
        dst = edge.get("target_id", "")
        label = edge.get("edge_type", "")
        if not (src and dst and label) or src == dst:
            continue
        if (edge.get("properties") or {}).get("traversable") is False:
            continue
        graph[src].add((dst, label))


def _add_gpo_edges(
    graph: dict[str, set[tuple[str, str]]], objects: list[dict],
    sid_names: dict[str, str], domain_sids: list[str],
) -> None:
    """Draw the traversable GPO path on both live and imported collections.

    - CanApplyGPO: a principal with GPO-modify rights -> the GPO node. The GPO
      node-id is its ``object_sid`` when present (imported BloodHound data) or
      ``GPO:<dn>`` otherwise (live-collected GPOs carry no SID).
    - GPOAppliesTo: the GPO node -> each computer/user it actually applies to,
      from ``compute_gpo_closure`` (OU chain + Apply-Group-Policy filtering), so
      the edge honors security filtering rather than over-approximating.
    - DCFor: a DC in a GPO's application scope -> the domain node, so a
      GPO-applies-to-DC route reaches the domain (domain compromise) end-to-end.

    Graph-only; the GPO-abuse Finding is produced separately by
    ``_check_gpo_abuse``. Structural GPLink/Contains edges are left untouched.
    """
    from .gpo_closure import compute_gpo_closure

    gpos = [o for o in objects if o.get("object_class") == "gpo" and o.get("dn")]
    if not gpos:
        return

    member_of = _build_group_graph(objects)[0]
    scopes = compute_gpo_closure(objects, member_of)
    dc_sids: set[str] = set()

    for gpo in gpos:
        dn = gpo["dn"]
        node = gpo.get("object_sid") or ("GPO:" + dn.lower())
        sid_names[node] = (gpo.get("name") or gpo.get("displayName") or dn)

        # CanApplyGPO: principals with modify rights on the GPO object.
        for ace in gpo.get("dacl", []):
            if "ALLOWED" not in ace.get("ace_type", ""):
                continue
            trustee = ace.get("trustee_sid", "")
            if not trustee or _is_builtin(trustee):
                continue
            if _extract_acl_rights(ace):
                graph[trustee].add((node, "CanApplyGPO"))

        # GPOAppliesTo: the computers/users the GPO actually applies to.
        scope = scopes.get(dn.lower())
        if scope is None:
            continue
        for sid in scope.affected_computers | scope.affected_users:
            graph[node].add((sid, "GPOAppliesTo"))
        dc_sids |= scope.dc_sids

    # DCFor: each in-scope DC -> its OWN domain node (completes the domain
    # path). Resolve per-DC by longest-prefix so a multi-domain/forest merge
    # attributes each DC to the domain it belongs to, not a global first.
    for dc_sid in dc_sids:
        dom = _adcs_domain_sid_for(dc_sid, domain_sids)
        if dom:
            graph[dc_sid].add((dom, "DCFor"))


def _add_ca_host_edges(
    graph: dict[str, set[tuple[str, str]]], objects: list[dict],
    sid_names: dict[str, str], domain_sids: list[str],
) -> None:
    """Model enterprise CAs so 'own the CA host -> domain' is traversable.

    - HostsCAService: the computer whose dNSHostName matches the CA host ->
      the CA node. Hosting the CA service means SYSTEM on that box, i.e. access
      to the CA private key.
    - ManageCA: a principal with a golden-cert-capable right (GenericAll /
      WriteDACL / WriteOwner) on the CA object -> the CA node.
    - ADCSGoldenCert: the CA node -> its own domain. Controlling the CA (its
      host or its object) forges a certificate authenticating as any principal
      => domain compromise.

    CA node-id = ``object_sid`` when present (imported BloodHound data) or
    ``CA:<dn>`` otherwise (live pki objects carry no SID), mirroring the GPO
    node scheme. Graph-only; the finding-sourced ADCS principal->domain edges
    are produced separately and left untouched (additive redundancy).
    """
    cas = [o for o in objects if o.get("object_class") == "pki" and o.get("dn")]
    if not cas:
        return

    # dNSHostName (lowercased) -> computer sid
    host_to_comp: dict[str, str] = {}
    for o in objects:
        if o.get("object_class") != "computer":
            continue
        sid = o.get("object_sid")
        host = ((o.get("properties", {}) or {}).get("dNSHostName") or "")
        if sid and host:
            host_to_comp[host.lower()] = sid

    # dc= suffix -> domain sid, for per-CA domain attribution in merges.
    dc_suffix_to_sid: dict[str, str] = {}
    for o in objects:
        if o.get("object_class") == "domain" and o.get("object_sid"):
            suffix = ",".join(p.strip() for p in (o.get("dn", "")).lower().split(",")
                              if p.strip().startswith("dc="))
            if suffix:
                dc_suffix_to_sid[suffix] = o["object_sid"]
    sole_domain = domain_sids[0] if len(domain_sids) == 1 else ""
    _golden_rights = {"GenericAll", "WriteDACL", "WriteOwner"}

    for ca in cas:
        dn = ca["dn"]
        node = ca.get("object_sid") or ("CA:" + dn.lower())
        props = ca.get("properties", {}) or {}
        sid_names[node] = (ca.get("name") or props.get("caName") or dn)

        # HostsCAService: the computer hosting the CA service -> CA node.
        host = (props.get("dNSHostName") or "").lower()
        comp = host_to_comp.get(host) if host else None
        has_host = bool(comp and comp != node)
        if has_host:
            graph[comp].add((node, "HostsCAService"))

        # Object-control route: a principal with GenericAll / WriteDACL /
        # WriteOwner on the CA object -> CA node, labeled with the ACTUAL right
        # (not "ManageCA" — a distinct ADCS right the principal may not hold).
        has_controller = False
        for ace in ca.get("dacl", []):
            if "ALLOWED" not in ace.get("ace_type", ""):
                continue
            trustee = ace.get("trustee_sid", "")
            if not trustee or _is_builtin(trustee) or trustee == node:
                continue
            for right in _golden_rights.intersection(_extract_acl_rights(ace)):
                graph[trustee].add((node, right))
                has_controller = True

        # CA -> its own domain, labeled by the route that can reach it:
        #  - ADCSGoldenCert when a host exists (SYSTEM -> CA private key -> forge).
        #  - ADCSESC7 when object control exists (grant self ManageCA -> ESC7).
        dom = _domain_sid_for_dn(dn, dc_suffix_to_sid) or sole_domain
        if dom and dom != node:
            if has_host:
                graph[node].add((dom, "ADCSGoldenCert"))
            if has_controller:
                graph[node].add((dom, "ADCSESC7"))


_ADCS_NODE_PREFIX = {"pki": "CA:", "rootca": "ROOTCA:", "aiaca": "AIACA:",
                     "ntauthstore": "NTAUTH:"}


def _add_adcs_structural_edges(
    graph: dict[str, set[tuple[str, str]]], objects: list[dict],
    sid_names: dict[str, str], domain_sids: list[str],
) -> None:
    """Model the ADCS CA-hierarchy backbone (BloodHound structural edges).

    - RootCAFor / NTAuthStoreFor: a RootCA / NTAuthStore -> the domain it
      anchors. Forest-wide singletons under the forest-root config partition,
      so on live they attribute to the forest-root domain (their own DN's dc=
      suffix); imported objects carry ``domainsid``.
    - TrustedForNTAuth: an enterprise CA (pki) whose cert thumbprint is in the
      NTAuthStore's trusted set -> that store.
    - EnterpriseCAFor: a pki whose cert thumbprint matches an AIACA -> the AIACA.
    - IssuedSignedBy: any CA whose signed-by thumbprint matches another CA's
      cert thumbprint -> that issuer CA (no self-loop for self-signed roots).

    All matching is thumbprint set-intersection; node-ids follow the CA/GPO
    scheme (``object_sid`` on import, else ``<PREFIX>:<dn>``). Structural /
    definitional edges (weight 1.0); no new reachability over the ESC edges.
    """
    cas = [o for o in objects if o.get("object_class") in _ADCS_NODE_PREFIX
           and o.get("dn")]
    if not cas:
        return

    dc_suffix_to_sid: dict[str, str] = {}
    for o in objects:
        if o.get("object_class") == "domain" and o.get("object_sid"):
            suffix = ",".join(p.strip() for p in (o.get("dn", "")).lower().split(",")
                              if p.strip().startswith("dc="))
            if suffix:
                dc_suffix_to_sid[suffix] = o["object_sid"]
    sole_domain = domain_sids[0] if len(domain_sids) == 1 else ""

    def _node(obj):
        return obj.get("object_sid") or (_ADCS_NODE_PREFIX[obj["object_class"]]
                                         + obj["dn"].lower())

    # thumbprint -> set of CA nodes holding that cert (for issuer resolution).
    thumb_to_node: dict[str, set[str]] = {}
    for ca in cas:
        node = _node(ca)
        props = ca.get("properties", {}) or {}
        sid_names.setdefault(node, ca.get("name") or ca["dn"])
        for t in props.get("cert_thumbprints", []) or []:
            thumb_to_node.setdefault(t, set()).add(node)

    ntauth = [c for c in cas if c["object_class"] == "ntauthstore"]
    aiacas = [c for c in cas if c["object_class"] == "aiaca"]

    for ca in cas:
        node = _node(ca)
        cls = ca["object_class"]
        props = ca.get("properties", {}) or {}
        thumbs = set(props.get("cert_thumbprints", []) or [])

        if cls in ("rootca", "ntauthstore"):
            dom = (props.get("domainsid")
                   or _domain_sid_for_dn(ca["dn"], dc_suffix_to_sid)
                   or sole_domain)
            if dom and dom != node:
                graph[node].add((dom, "RootCAFor" if cls == "rootca"
                                 else "NTAuthStoreFor"))

        if cls == "pki" and thumbs:
            for store in ntauth:
                if thumbs & set((store.get("properties", {}) or {})
                                .get("trusted_thumbprints", []) or []):
                    graph[node].add((_node(store), "TrustedForNTAuth"))
            for aia in aiacas:
                if thumbs & set((aia.get("properties", {}) or {})
                                .get("cert_thumbprints", []) or []):
                    graph[node].add((_node(aia), "EnterpriseCAFor"))

        for sb in props.get("signed_by_thumbprints", []) or []:
            for issuer in thumb_to_node.get(sb, set()):
                if issuer != node:
                    graph[node].add((issuer, "IssuedSignedBy"))


def _smsa_dn_to_sid(objects: list[dict]) -> dict[str, str]:
    """lowercased-DN -> sid for standalone Managed Service Accounts."""
    idx: dict[str, str] = {}
    for o in objects:
        if o.get("object_class") == "smsa" and o.get("object_sid") and o.get("dn"):
            idx[o["dn"].lower()] = o["object_sid"]
    return idx


def _hosted_smsa_sids(computer: dict, smsa_dn_to_sid: dict[str, str]) -> set[str]:
    """SIDs of sMSAs a computer hosts, from either collection path.

    Live: ``msDS-HostServiceAccount`` holds a DN (str) or list of DNs, resolved
    via the sMSA DN index. Import: ``hosted_smsa_sids`` holds SIDs directly.
    """
    props = computer.get("properties", {}) or {}
    out: set[str] = set()
    raw = props.get("msDS-HostServiceAccount")
    if raw:
        for dn in (raw if isinstance(raw, list) else [raw]):
            if isinstance(dn, str) and dn:
                sid = smsa_dn_to_sid.get(dn.lower())
                if sid:
                    out.add(sid)
    for sid in props.get("hosted_smsa_sids", []) or []:
        if sid:
            out.add(sid)
    return out


def _add_smsa_edges(
    graph: dict[str, set[tuple[str, str]]], objects: list[dict],
    sid_names: dict[str, str],
) -> None:
    """DumpSMSAPassword: a computer hosting an sMSA -> that sMSA.

    The host computer is SYSTEM on the box the sMSA runs on and can dump its
    secret, so this is a traversable escalation edge (Computer -> sMSA) at the
    default weight. Sourced from msDS-HostServiceAccount (live) or
    hosted_smsa_sids (import). No edge when nothing resolves (safe no-op).
    """
    dn_to_sid = _smsa_dn_to_sid(objects)
    smsa_names = {o["object_sid"]: (o.get("name") or o.get("dn"))
                  for o in objects
                  if o.get("object_class") == "smsa" and o.get("object_sid")}
    for comp in objects:
        if comp.get("object_class") != "computer":
            continue
        comp_sid = comp.get("object_sid")
        if not comp_sid:
            continue
        for smsa_sid in _hosted_smsa_sids(comp, dn_to_sid):
            if smsa_sid == comp_sid:
                continue
            graph[comp_sid].add((smsa_sid, "DumpSMSAPassword"))
            sid_names.setdefault(smsa_sid, smsa_names.get(smsa_sid, smsa_sid))


def _build_attack_graph(
    objects: list[dict],
    sid_map: dict[str, str] | None = None,
    sessions: list[dict] | None = None,
    local_group_members: list[dict] | None = None,
    azure_edges: list[dict] | None = None,
    sql_admins: list[dict] | None = None,
    mssql_edges: list[dict] | None = None,
    sccm_edges: list[dict] | None = None,
) -> tuple[
    dict[str, set[tuple[str, str]]],   # forward graph: src -> {(dst, label)}
    dict[str, str],                     # sid -> display name
    dict[str, str],                     # dn_lower -> sid
]:
    """Build the directed attack graph used by both shortest-path and blast radius.

    Edge types: MemberOf, ACL, Owns, Delegation (constrained/RBCD),
    HasSession, AdminTo, CanRDP, ExecuteDCOM, CanPSRemote.

    The result is cached by input identity (see _GRAPH_CACHE): the graph is
    expensive to build on large collections and is rebuilt by every graph
    command (analyze / shortest / trace / find). Callers only read it, so
    returning the shared object is safe. Cleared on collection change via
    clear_graph_cache().
    """
    # Key on the inputs that shape the graph. sid_map is NOT one of them — the
    # graph/sid_names/dn_to_sid are derived from `objects` (+ session/local/azure
    # edges); sid_map only feeds name resolution that comes from the objects
    # themselves. Dropping it lets 'analyze' → 'shortest'/'trace'/'find' reuse the
    # graph even though each rebuilds its own sid_map.
    _ck = id(objects)
    _hit = _GRAPH_CACHE.get(_ck)
    if _hit is not None:
        _o, _se, _lg, _az, _sa, _me, _sc, _res = _hit
        if (_o is objects and _se is sessions
                and _lg is local_group_members and _az is azure_edges
                and _sa is sql_admins and _me is mssql_edges
                and _sc is sccm_edges):
            _GRAPH_CACHE.move_to_end(_ck)
            return _res

    graph: dict[str, set[tuple[str, str]]] = defaultdict(set)
    sid_names: dict[str, str] = {}

    for obj in objects:
        sid = obj.get("object_sid") or ""
        name = obj.get("name", obj.get("dn", ""))
        if sid:
            sid_names[sid] = name

    # Group membership edges
    member_of, _, dn_to_sid = _build_group_graph(objects)
    for sid, groups in member_of.items():
        for group_sid in groups:
            graph[sid].add((group_sid, "MemberOf"))

    # ACL edges
    for obj in objects:
        target_sid = obj.get("object_sid") or ""
        if not target_sid:
            continue
        owner_limited = _owner_rights_limited(obj)
        for ace in obj.get("dacl", []):
            if "ALLOWED" not in ace.get("ace_type", ""):
                continue
            trustee_sid = ace.get("trustee_sid", "")
            if not trustee_sid or trustee_sid == target_sid:
                continue

            mask = ace.get("access_mask", 0)
            object_type = ace.get("object_type")

            for label in _acl_edge_labels(mask, object_type):
                # Owner Rights (S-1-3-4) constrains a WriteOwner takeover.
                if label == "WriteOwner" and owner_limited:
                    label = "WriteOwnerLimitedRights"
                graph[trustee_sid].add((target_sid, label))

    # Ownership edges
    for obj in objects:
        owner_sid = obj.get("owner_sid")
        target_sid = obj.get("object_sid") or ""
        if owner_sid and target_sid and owner_sid != target_sid:
            label = "OwnsLimitedRights" if _owner_rights_limited(obj) else "Owns"
            graph[owner_sid].add((target_sid, label))

    # Constrained delegation edges: principal -> each SPN target
    # If a principal has msDS-AllowedToDelegateTo, they can impersonate
    # users to those services. Map SPN -> owning SID via dn_to_sid.
    spn_to_sid: dict[str, str] = {}
    for obj in objects:
        sid = obj.get("object_sid") or ""
        if not sid:
            continue
        spns = obj.get("properties", {}).get("servicePrincipalName", [])
        if isinstance(spns, str):
            spns = [spns]
        for spn in spns:
            # Extract hostname from SPN (e.g. "MSSQLSvc/srv01.corp.local:1433")
            host = spn.split("/", 1)[-1].split(":")[0].lower() if "/" in spn else ""
            if host:
                spn_to_sid[host] = sid
            spn_to_sid[spn.lower()] = sid

    for obj in objects:
        sid = obj.get("object_sid") or ""
        if not sid:
            continue
        props = obj.get("properties", {})
        uac_val = 0
        try:
            uac_val = int(props.get("userAccountControl", 0))
        except (ValueError, TypeError):
            pass
        if uac_val & UAC.ACCOUNT_DISABLE:
            continue

        # Constrained delegation targets
        delegate_to = props.get("msDS-AllowedToDelegateTo", [])
        if isinstance(delegate_to, str):
            delegate_to = [delegate_to]
        for target_spn in delegate_to:
            host = target_spn.split("/", 1)[-1].split(":")[0].lower() if "/" in target_spn else ""
            target_sid = spn_to_sid.get(target_spn.lower()) or spn_to_sid.get(host, "")
            if target_sid and target_sid != sid:
                label = "AllowedToDelegate"
                if uac_val & UAC.TRUSTED_TO_AUTH_FOR_DELEGATION:
                    label = "AllowedToDelegate+S4U"
                graph[sid].add((target_sid, label))

    # RBCD edges: principals listed in msDS-AllowedToActOnBehalfOfOtherIdentity
    # can impersonate users TO the target object
    for obj in objects:
        target_sid = obj.get("object_sid") or ""
        if not target_sid:
            continue
        rbcd_raw = obj.get("properties", {}).get("msDS-AllowedToActOnBehalfOfOtherIdentity")
        if not rbcd_raw:
            continue
        # rbcd_raw may be a list of SIDs or a serialized SD; handle both
        if isinstance(rbcd_raw, list):
            for actor_sid in rbcd_raw:
                if isinstance(actor_sid, str) and actor_sid != target_sid:
                    graph[actor_sid].add((target_sid, "AllowedToAct"))
        elif isinstance(rbcd_raw, str) and rbcd_raw.upper().startswith("S-1-"):
            if rbcd_raw != target_sid:
                graph[rbcd_raw].add((target_sid, "AllowedToAct"))

    # SID History edges: principal has SIDHistory -> SIDHistory target
    for obj in objects:
        sid = obj.get("object_sid") or ""
        if not sid:
            continue
        sid_history = obj.get("properties", {}).get("sIDHistory", [])
        if isinstance(sid_history, str):
            sid_history = [sid_history]
        for hist_sid in sid_history:
            if isinstance(hist_sid, str) and hist_sid != sid:
                graph[sid].add((hist_sid, "HasSIDHistory"))

    # GPLink edges: GPO -> OU (GPO controls the OU and its contents)
    # Contains edges: OU -> child objects
    dn_to_obj: dict[str, dict] = {}
    for obj in objects:
        dn = obj.get("dn", "")
        if dn:
            dn_to_obj[dn.lower()] = obj

    for obj in objects:
        dn = obj.get("dn", "")
        obj_sid = obj.get("object_sid") or ""

        # Contains: parent OU -> child object (enables OU takeover -> child control)
        if dn and obj_sid:
            parts = dn.split(",", 1)
            if len(parts) == 2:
                parent_dn = parts[1].lower()
                parent_obj = dn_to_obj.get(parent_dn)
                if parent_obj:
                    parent_sid = parent_obj.get("object_sid") or ""
                    if parent_sid and parent_sid != obj_sid:
                        graph[parent_sid].add((obj_sid, "Contains"))

        # GPLink: parse gPLink attribute on OUs/domains
        gplink = obj.get("properties", {}).get("gPLink", "")
        if gplink and obj_sid:
            for match in re.finditer(r"\[LDAP://([^;]+);(\d+)\]", gplink, re.IGNORECASE):
                flags = int(match.group(2))
                if flags & 1:  # bit 0 = link disabled, skip
                    continue
                gpo_dn = match.group(1).lower()
                gpo_obj = dn_to_obj.get(gpo_dn)
                if gpo_obj:
                    gpo_sid = gpo_obj.get("object_sid") or ""
                    if gpo_sid:
                        # GPO applies to the OU (GPO -> OU is the control direction)
                        graph[gpo_sid].add((obj_sid, "GPLink"))

    # Cross-forest trust edges: TrustedDomain objects -> domain
    # Enables multi-forest path traversal when multiple collections are loaded.
    # Determine the fallback local domain SID once, and a DC-suffix -> sid map
    # so each trust attaches to the domain that actually enumerated it (not the
    # first collected domain) when several domains are merged.
    local_domain_sid = ""
    dc_suffix_to_sid: dict[str, str] = {}
    for o in objects:
        if o.get("object_class") == "domain" and o.get("object_sid"):
            if not local_domain_sid:
                local_domain_sid = o["object_sid"]
            dn = (o.get("dn") or "").lower()
            suffix = ",".join(p.strip() for p in dn.split(",")
                              if p.strip().startswith("dc="))
            if suffix:
                dc_suffix_to_sid[suffix] = o["object_sid"]

    for obj in objects:
        if obj.get("object_class") != "trusteddomain":
            continue
        props = obj.get("properties", {})
        trust_sid = props.get("securityIdentifier", "")
        if not trust_sid:
            continue
        trust_name = obj.get("name", "")
        # Attribute this trust to its owning domain (from the trust object's DN
        # suffix); fall back to the first collected domain when unmatched.
        owner_sid = _domain_sid_for_dn(obj.get("dn", ""), dc_suffix_to_sid) \
            or local_domain_sid
        try:
            direction = int(props.get("trustDirection") or 0)
        except (ValueError, TypeError):
            direction = 0
        try:
            attrs = int(props.get("trustAttributes") or 0)
        except (ValueError, TypeError):
            attrs = 0
        # trustAttributes (MS-ADTS): WITHIN_FOREST 0x20, FILTER_SIDS/
        # QUARANTINED 0x04, CROSS_ORGANIZATION_NO_TGT_DELEGATION 0x0200.
        within_forest = bool(attrs & 0x20)
        sid_filtering = bool(attrs & 0x04)
        tgt_deleg_enabled = not (attrs & 0x0200)

        if not local_domain_sid:
            continue

        # Direction: 1=Inbound (they trust us), 2=Outbound (we trust them), 3=Bidirectional
        # Structural edge (BloodHound v7.4 — replaces TrustedBy): intra-forest
        # trusts are SameForestTrust, everything else CrossForestTrust.
        structural = "SameForestTrust" if within_forest else "CrossForestTrust"

        if direction in (2, 3):  # We trust them: foreign can authenticate into us
            graph[trust_sid].add((owner_sid, structural))
            sid_names.setdefault(trust_sid, trust_name)
            # Abuse edges run foreign -> local and only across a forest/external
            # boundary — never within a forest.
            if not within_forest:
                if not sid_filtering:
                    # SID filtering off -> inject SIDHistory to impersonate
                    # privileged principals in the trusting domain.
                    graph[trust_sid].add((owner_sid, "SpoofSIDHistory"))
                if tgt_deleg_enabled:
                    # TGT delegation enabled -> coerce/relay a TGT across the
                    # trust into the trusting domain.
                    graph[trust_sid].add((owner_sid, "AbuseTGTDelegation"))
        if direction in (1, 3):  # They trust us: we can access trusted domain
            graph[owner_sid].add((trust_sid, structural))
            sid_names.setdefault(trust_sid, trust_name)

    # Network-collected edges (HasSession, AdminTo, CanRDP, etc.)
    _add_network_edges(
        graph, sid_names, objects, sid_map or {},
        sessions=sessions,
        local_group_members=local_group_members,
    )

    _domain_sids = [o.get("object_sid") for o in objects
                    if o.get("object_class") == "domain" and o.get("object_sid")]
    _add_adcs_edges(graph, sid_names, objects, sid_map or {})
    _add_coercion_edges(graph, objects, _domain_sids)
    _add_esc8_edges(graph, objects, _domain_sids)
    _add_adcs_relay_edges(graph, objects, _domain_sids)
    _add_relay_edges(graph, objects, _domain_sids, local_group_members)
    _add_azure_edges(graph, azure_edges, objects)
    _add_mssql_edges(graph, mssql_edges, objects)
    _add_sccm_edges(graph, sccm_edges, objects)
    _add_intraforest_closure(graph, objects)
    _add_sqladmin_edges(graph, objects, sql_admins)
    _add_gpo_edges(graph, objects, sid_names, _domain_sids)
    _add_ca_host_edges(graph, objects, sid_names, _domain_sids)
    _add_adcs_structural_edges(graph, objects, sid_names, _domain_sids)
    _add_smsa_edges(graph, objects, sid_names)

    _res = (graph, sid_names, dn_to_sid)
    _GRAPH_CACHE[_ck] = (objects, sessions, local_group_members, azure_edges,
                         sql_admins, mssql_edges, sccm_edges, _res)
    _GRAPH_CACHE.move_to_end(_ck)
    while len(_GRAPH_CACHE) > _GRAPH_CACHE_MAX:
        _GRAPH_CACHE.popitem(last=False)
    return _res


def _resolve_owned_sids(
    owned_identifiers: list[str],
    objects: list[dict],
    sid_map: dict[str, str],
) -> set[str]:
    """Resolve --owned identifiers (names, SIDs, sAMAccountNames) to SIDs."""
    owned_sids: set[str] = set()

    # Build lookup maps
    name_to_sid: dict[str, str] = {}
    sam_to_sid: dict[str, str] = {}
    for obj in objects:
        sid = obj.get("object_sid") or ""
        if not sid:
            continue
        name = obj.get("name", "")
        sam = obj.get("properties", {}).get("sAMAccountName", "")
        if name:
            name_to_sid[name.lower()] = sid
        if sam:
            sam_to_sid[sam.lower()] = sid

    # Also allow reverse lookup via sid_map values
    name_from_map: dict[str, str] = {}
    for sid, name in sid_map.items():
        name_from_map[name.lower()] = sid

    for ident in owned_identifiers:
        ident_stripped = ident.strip()
        ident_lower = ident_stripped.lower()

        # Direct SID
        if ident_stripped.upper().startswith("S-1-"):
            owned_sids.add(ident_stripped)
            continue

        # Strip DOMAIN\ prefix if present
        if "\\" in ident_lower:
            ident_lower = ident_lower.split("\\", 1)[1]

        # Match by sAMAccountName (case-insensitive)
        if ident_lower in sam_to_sid:
            owned_sids.add(sam_to_sid[ident_lower])
            continue

        # Match by display name
        if ident_lower in name_to_sid:
            owned_sids.add(name_to_sid[ident_lower])
            continue

        # Match via sid_map
        if ident_lower in name_from_map:
            owned_sids.add(name_from_map[ident_lower])
            continue

        # Try with $ suffix for computer accounts
        if not ident_lower.endswith("$"):
            comp = ident_lower + "$"
            if comp in sam_to_sid:
                owned_sids.add(sam_to_sid[comp])
                continue

    return owned_sids


def _check_blast_radius(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
    *,
    owned_sids: set[str],
    sessions: list[dict] | None = None,
    local_group_members: list[dict] | None = None,
    azure_edges: list[dict] | None = None,
    sql_admins: list[dict] | None = None,
    mssql_edges: list[dict] | None = None,
    sccm_edges: list[dict] | None = None,
) -> list[Finding]:
    """Check 17: Blast radius analysis from owned/compromised principals.

    Forward BFS from owned nodes through the attack graph to find every
    reachable object, the hop count, and whether high-value targets are reached.
    """
    if not owned_sids:
        return []

    findings: list[Finding] = []
    graph, sid_names, _ = _build_attack_graph(
        objects, sid_map=sid_map,
        sessions=sessions,
        local_group_members=local_group_members,
        azure_edges=azure_edges,
        sql_admins=sql_admins,
        mssql_edges=mssql_edges,
        sccm_edges=sccm_edges,
    )

    # Merge sid_map into sid_names for resolution
    for sid, name in sid_map.items():
        if sid not in sid_names:
            sid_names[sid] = name

    def _name(sid: str) -> str:
        return sid_names.get(sid, _resolve_name(sid, sid_map, domain))

    # Run independent BFS per owned principal so each gets its own blast radius
    max_depth = BLAST_RADIUS_MAX_DEPTH

    # Per-owned BFS results
    per_owned_dist: dict[str, dict[str, int]] = {}  # owned_sid -> {reachable_sid -> depth}
    # owned_sid -> (state-keyed parent, best_state) for _walk_parents reconstruction
    per_owned_parent: dict[
        str,
        tuple[dict[tuple[str, bool], tuple[str, bool, str]], dict[str, bool]],
    ] = {}

    for o_sid in owned_sids:
        # Bounded forward BFS: crosses at most one forest boundary, so chained
        # forest trusts never over-expand the blast radius (_bounded_reach guard).
        dist, par, _, bstate = _bounded_reach(graph, {o_sid}, max_depth)

        per_owned_dist[o_sid] = dist
        per_owned_parent[o_sid] = (par, bstate)

    # Merge into combined view for finding generation
    by_origin: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for o_sid, dist in per_owned_dist.items():
        for sid, d in dist.items():
            if d == 0:
                continue
            by_origin[o_sid].append((sid, d))

    def _reconstruct_path(target_sid: str, owned_sid: str) -> list[tuple[str, str]]:
        """Return [(sid, edge_label), ...] from owned -> target."""
        par, bstate = per_owned_parent[owned_sid]
        path: list[tuple[str, str]] = [(target_sid, "")]
        path.extend(_walk_parents(target_sid, par, bstate))
        path.reverse()
        return path

    def _format_path(path: list[tuple[str, str]]) -> str:
        parts: list[str] = []
        for i, (sid, edge_label) in enumerate(path):
            name = _name(sid)
            if i == 0:
                parts.append(name)
            else:
                # edge_label in each tuple is the edge FROM this node TO the next;
                # use the previous tuple's edge_label as the edge arriving here.
                prev_edge = path[i - 1][1]
                parts.append(f"-[{prev_edge}]-> {name}")
        return " ".join(parts)

    # Generate per-owned-node summary + per-target findings
    for owned_sid in owned_sids:
        owned_name = _name(owned_sid)
        reachable = by_origin.get(owned_sid, [])
        if not reachable:
            continue

        reachable_sorted = sorted(reachable, key=lambda x: x[1])
        hv_targets = [(sid, d) for sid, d in reachable if _is_high_value(sid)]
        total_reachable = len(reachable)

        # Summary finding
        hv_desc = ""
        if hv_targets:
            hv_names = [f"{_name(s)} ({d} hops)" for s, d in sorted(hv_targets, key=lambda x: x[1])]
            hv_desc = f" — HIGH-VALUE TARGETS REACHABLE: {', '.join(hv_names[:5])}"
            if len(hv_names) > 5:
                hv_desc += f" ... and {len(hv_names) - 5} more"

        findings.append(Finding(
            category=Category.BLAST_RADIUS,
            severity=Severity.CRITICAL if hv_targets else Severity.HIGH,
            principal_sid=owned_sid,
            principal_name=owned_name,
            target_dn="",
            target_name=f"{total_reachable} objects reachable",
            target_class="summary",
            description=(
                f"Owned principal {owned_name} can transitively reach "
                f"{total_reachable} objects (max {max_depth} hops), "
                f"including {len(hv_targets)} high-value target(s){hv_desc}"
            ),
            details={
                "owned_sid": owned_sid,
                "total_reachable": total_reachable,
                "hv_count": len(hv_targets),
                "max_depth_reached": max(d for _, d in reachable) if reachable else 0,
                "by_depth": {
                    str(depth): len([s for s, dd in reachable if dd == depth])
                    for depth in sorted({d for _, d in reachable})
                },
            },
        ))

        # Individual path findings for high-value targets
        for hv_sid, hv_depth in sorted(hv_targets, key=lambda x: x[1]):
            path = _reconstruct_path(hv_sid, owned_sid)
            path_str = _format_path(path)

            findings.append(Finding(
                category=Category.BLAST_RADIUS,
                severity=Severity.CRITICAL,
                principal_sid=owned_sid,
                principal_name=owned_name,
                target_dn="",
                target_name=_name(hv_sid),
                target_class="high-value",
                description=f"Path to {_name(hv_sid)} ({hv_depth} hops): {path_str}",
                details={
                    "owned_sid": owned_sid,
                    "target_sid": hv_sid,
                    "depth": hv_depth,
                    "path_sids": [s for s, _ in path],
                    "path_names": [_name(s) for s, _ in path],
                    "path_edges": [e for _, e in path if e],
                },
            ))

        # Individual findings for non-HV reachable objects at <= 3 hops
        for r_sid, r_depth in reachable_sorted:
            if _is_high_value(r_sid):
                continue  # already reported above
            if r_depth > 3:
                continue  # only detail close neighbors

            path = _reconstruct_path(r_sid, owned_sid)
            path_str = _format_path(path)

            findings.append(Finding(
                category=Category.BLAST_RADIUS,
                severity=Severity.HIGH if r_depth == 1 else Severity.MEDIUM,
                principal_sid=owned_sid,
                principal_name=owned_name,
                target_dn="",
                target_name=_name(r_sid),
                target_class="reachable",
                description=f"{_name(r_sid)} ({r_depth} hops): {path_str}",
                details={
                    "owned_sid": owned_sid,
                    "target_sid": r_sid,
                    "depth": r_depth,
                    "path_sids": [s for s, _ in path],
                    "path_names": [_name(s) for s, _ in path],
                    "path_edges": [e for _, e in path if e],
                },
            ))

    return findings


# ---------------------------------------------------------------------------
# Cross-correlation
# ---------------------------------------------------------------------------
def _cross_correlate(findings: list[Finding]) -> list[Finding]:
    """Check 16: Cross-correlate findings to surface compound risks.

    Looks for principals that appear in multiple check categories and elevates
    the combined risk.
    """
    correlated: list[Finding] = []

    # Index findings by principal SID for quick lookup
    by_principal: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        if f.is_builtin:
            continue
        by_principal[f.principal_sid].append(f)

    # Index SIDs by category for target-side correlation
    kerberoastable_sids: set[str] = set()
    asrep_sids: set[str] = set()
    unconstrained_sids: set[str] = set()
    da_member_sids: set[str] = set()
    laps_read_sids: set[str] = set()
    gmsa_read_sids: set[str] = set()
    session_abuse_sids: set[str] = set()
    local_access_sids: set[str] = set()
    rbcd_sids: set[str] = set()
    ownership_sids: set[str] = set()
    gpo_abuse_sids: set[str] = set()
    ou_control_sids: set[str] = set()
    adcs_abuse_sids: set[str] = set()
    trust_abuse_sids: set[str] = set()
    dcsync_sids: set[str] = set()
    config_sids: set[str] = set()
    hybrid_sync_sids: set[str] = set()
    azure_priv_sids: set[str] = set()
    constrained_sids: set[str] = set()

    _category_sid_map = {
        Category.KERBEROAST: kerberoastable_sids,
        Category.ASREP_ROAST: asrep_sids,
        Category.UNCONSTRAINED_DELEG: unconstrained_sids,
        Category.GROUP_MEMBERSHIP: da_member_sids,
        Category.LAPS_READ: laps_read_sids,
        Category.GMSA_READ: gmsa_read_sids,
        Category.SESSION_ABUSE: session_abuse_sids,
        Category.LOCAL_ACCESS: local_access_sids,
        Category.RBCD: rbcd_sids,
        Category.OWNERSHIP: ownership_sids,
        Category.GPO_ABUSE: gpo_abuse_sids,
        Category.OU_CONTROL: ou_control_sids,
        Category.ADCS_ABUSE: adcs_abuse_sids,
        Category.TRUST_ABUSE: trust_abuse_sids,
        Category.DCSYNC: dcsync_sids,
        Category.DANGEROUS_CONFIG: config_sids,
        Category.HYBRID_SYNC: hybrid_sync_sids,
        Category.AZURE_PRIVILEGE: azure_priv_sids,
        Category.CONSTRAINED_DELEG: constrained_sids,
    }

    for f in findings:
        if f.is_builtin:
            continue
        sid_set = _category_sid_map.get(f.category)
        if sid_set is not None:
            sid_set.add(f.principal_sid)

    already_reported: set[tuple[str, str]] = set()

    def _add_correlated(sid: str, name: str, desc: str, severity: Severity, details: dict | None = None) -> None:
        key = (sid, desc)
        if key in already_reported:
            return
        already_reported.add(key)
        correlated.append(Finding(
            category=Category.CROSS_CORRELATION,
            severity=severity,
            principal_sid=sid,
            principal_name=name,
            target_dn="",
            target_name="(compound risk)",
            target_class="",
            description=desc,
            details=details or {},
        ))

    for sid, pfindings in by_principal.items():
        categories = {f.category for f in pfindings}
        name = pfindings[0].principal_name

        # Helper lists computed once per principal
        constrained_findings = [f for f in pfindings if f.category == Category.CONSTRAINED_DELEG]
        has_protocol_transition = any(f.details.get("protocol_transition") for f in constrained_findings)
        acl_targets = [f.target_name for f in pfindings if f.category == Category.ACL_ABUSE]

        # =================================================================
        # Kerberoasting compound paths
        # =================================================================

        # Kerberoastable + DA member
        if sid in kerberoastable_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND a member of a DA-equivalent group — roast for immediate DA access",
                Severity.CRITICAL,
                {"correlation_type": "kerberoast_da"},
            )

        # Kerberoastable + ACL abuse
        if sid in kerberoastable_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND has ACL abuse rights on: {', '.join(acl_targets[:3])} — roast → escalate",
                Severity.CRITICAL,
                {"correlation_type": "kerberoast_acl"},
            )

        # Kerberoastable + unconstrained delegation
        if sid in kerberoastable_sids and sid in unconstrained_sids:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND has unconstrained delegation — roast → capture TGTs",
                Severity.CRITICAL,
                {"correlation_type": "kerberoast_unconstrained"},
            )

        # Kerberoastable + constrained delegation (PT)
        if sid in kerberoastable_sids and constrained_findings and has_protocol_transition:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND has constrained delegation with protocol transition — roast → S4U2Self impersonation",
                Severity.CRITICAL,
                {"correlation_type": "kerberoast_constrained_pt"},
            )

        # Kerberoastable + RBCD
        if sid in kerberoastable_sids and sid in rbcd_sids:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND can configure RBCD — roast → resource-based delegation abuse",
                Severity.CRITICAL,
                {"correlation_type": "kerberoast_rbcd"},
            )

        # Kerberoastable + DCSync
        if sid in kerberoastable_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND has DCSync rights — roast → replicate all domain hashes",
                Severity.CRITICAL,
                {"correlation_type": "kerberoast_dcsync"},
            )

        # Kerberoastable + LAPS read
        if sid in kerberoastable_sids and sid in laps_read_sids:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND can read LAPS passwords — roast → local admin on managed hosts",
                Severity.CRITICAL,
                {"correlation_type": "kerberoast_laps"},
            )

        # Kerberoastable + gMSA read
        if sid in kerberoastable_sids and sid in gmsa_read_sids:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND can read gMSA passwords — roast → impersonate service account",
                Severity.CRITICAL,
                {"correlation_type": "kerberoast_gmsa"},
            )

        # Kerberoastable + GPO abuse
        if sid in kerberoastable_sids and sid in gpo_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND has GPO abuse rights — roast → deploy payload via group policy",
                Severity.CRITICAL,
                {"correlation_type": "kerberoast_gpo"},
            )

        # Kerberoastable + ownership
        if sid in kerberoastable_sids and sid in ownership_sids:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND owns high-value objects — roast → modify owned objects",
                Severity.HIGH,
                {"correlation_type": "kerberoast_ownership"},
            )

        # Kerberoastable + ADCS abuse
        if sid in kerberoastable_sids and sid in adcs_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND has ADCS abuse vectors — roast → certificate-based escalation",
                Severity.CRITICAL,
                {"correlation_type": "kerberoast_adcs"},
            )

        # Kerberoastable + local access
        if sid in kerberoastable_sids and sid in local_access_sids:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND has local admin/RDP/DCOM access — roast → lateral movement",
                Severity.HIGH,
                {"correlation_type": "kerberoast_local_access"},
            )

        # Kerberoastable + session abuse
        if sid in kerberoastable_sids and sid in session_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND has active sessions on target hosts — roast → credential theft",
                Severity.HIGH,
                {"correlation_type": "kerberoast_session"},
            )

        # Kerberoastable + trust abuse
        if sid in kerberoastable_sids and sid in trust_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND has trust abuse vectors — roast → cross-trust escalation",
                Severity.CRITICAL,
                {"correlation_type": "kerberoast_trust"},
            )

        # Kerberoastable + dangerous config
        if sid in kerberoastable_sids and sid in config_sids:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND has dangerous configuration (e.g., PASSWD_NOTREQD) — trivially roastable",
                Severity.CRITICAL,
                {"correlation_type": "kerberoast_config"},
            )

        # Kerberoastable + OU control
        if sid in kerberoastable_sids and sid in ou_control_sids:
            _add_correlated(
                sid, name,
                f"{name} is kerberoastable AND has OU control rights — roast → modify OU objects",
                Severity.HIGH,
                {"correlation_type": "kerberoast_ou"},
            )

        # =================================================================
        # AS-REP Roasting compound paths
        # =================================================================

        # AS-REP + ACL abuse
        if sid in asrep_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND has ACL abuse rights on: {', '.join(acl_targets[:3])} — crack offline → escalate",
                Severity.CRITICAL,
                {"correlation_type": "asrep_acl"},
            )

        # AS-REP + DA member
        if sid in asrep_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND a member of a DA-equivalent group — crack offline for DA",
                Severity.CRITICAL,
                {"correlation_type": "asrep_da"},
            )

        # AS-REP + unconstrained delegation
        if sid in asrep_sids and sid in unconstrained_sids:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND has unconstrained delegation — crack → capture TGTs",
                Severity.CRITICAL,
                {"correlation_type": "asrep_unconstrained"},
            )

        # AS-REP + constrained delegation (PT)
        if sid in asrep_sids and constrained_findings and has_protocol_transition:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND has constrained delegation with protocol transition — crack → S4U2Self impersonation",
                Severity.CRITICAL,
                {"correlation_type": "asrep_constrained_pt"},
            )

        # AS-REP + RBCD
        if sid in asrep_sids and sid in rbcd_sids:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND can configure RBCD — crack → resource-based delegation abuse",
                Severity.CRITICAL,
                {"correlation_type": "asrep_rbcd"},
            )

        # AS-REP + DCSync
        if sid in asrep_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND has DCSync rights — crack → replicate all domain hashes",
                Severity.CRITICAL,
                {"correlation_type": "asrep_dcsync"},
            )

        # AS-REP + LAPS read
        if sid in asrep_sids and sid in laps_read_sids:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND can read LAPS passwords — crack → local admin on managed hosts",
                Severity.CRITICAL,
                {"correlation_type": "asrep_laps"},
            )

        # AS-REP + gMSA read
        if sid in asrep_sids and sid in gmsa_read_sids:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND can read gMSA passwords — crack → impersonate service account",
                Severity.CRITICAL,
                {"correlation_type": "asrep_gmsa"},
            )

        # AS-REP + GPO abuse
        if sid in asrep_sids and sid in gpo_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND has GPO abuse rights — crack → deploy payload via group policy",
                Severity.CRITICAL,
                {"correlation_type": "asrep_gpo"},
            )

        # AS-REP + ownership
        if sid in asrep_sids and sid in ownership_sids:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND owns high-value objects — crack → modify owned objects",
                Severity.HIGH,
                {"correlation_type": "asrep_ownership"},
            )

        # AS-REP + ADCS abuse
        if sid in asrep_sids and sid in adcs_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND has ADCS abuse vectors — crack → certificate-based escalation",
                Severity.CRITICAL,
                {"correlation_type": "asrep_adcs"},
            )

        # AS-REP + local access
        if sid in asrep_sids and sid in local_access_sids:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND has local admin/RDP/DCOM access — crack → lateral movement",
                Severity.HIGH,
                {"correlation_type": "asrep_local_access"},
            )

        # AS-REP + session abuse
        if sid in asrep_sids and sid in session_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND has active sessions on target hosts — crack → credential theft",
                Severity.HIGH,
                {"correlation_type": "asrep_session"},
            )

        # AS-REP + trust abuse
        if sid in asrep_sids and sid in trust_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND has trust abuse vectors — crack → cross-trust escalation",
                Severity.CRITICAL,
                {"correlation_type": "asrep_trust"},
            )

        # AS-REP + dangerous config
        if sid in asrep_sids and sid in config_sids:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND has dangerous configuration — trivially crackable",
                Severity.CRITICAL,
                {"correlation_type": "asrep_config"},
            )

        # AS-REP + OU control
        if sid in asrep_sids and sid in ou_control_sids:
            _add_correlated(
                sid, name,
                f"{name} is AS-REP roastable AND has OU control rights — crack → modify OU objects",
                Severity.HIGH,
                {"correlation_type": "asrep_ou"},
            )

        # =================================================================
        # Unconstrained delegation compound paths
        # =================================================================

        # Unconstrained + ACL abuse
        if sid in unconstrained_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} has unconstrained delegation AND ACL abuse rights — coerce + capture TGT + escalate",
                Severity.CRITICAL,
                {"correlation_type": "unconstrained_acl"},
            )

        # Unconstrained + DA member
        if sid in unconstrained_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} has unconstrained delegation AND is a DA member — TGT capture for DA persistence",
                Severity.CRITICAL,
                {"correlation_type": "unconstrained_da"},
            )

        # Unconstrained + DCSync
        if sid in unconstrained_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} has unconstrained delegation AND DCSync rights — capture TGTs + replicate hashes",
                Severity.CRITICAL,
                {"correlation_type": "unconstrained_dcsync"},
            )

        # Unconstrained + LAPS read
        if sid in unconstrained_sids and sid in laps_read_sids:
            _add_correlated(
                sid, name,
                f"{name} has unconstrained delegation AND LAPS read — capture TGTs + read local admin passwords",
                Severity.CRITICAL,
                {"correlation_type": "unconstrained_laps"},
            )

        # Unconstrained + gMSA read
        if sid in unconstrained_sids and sid in gmsa_read_sids:
            _add_correlated(
                sid, name,
                f"{name} has unconstrained delegation AND gMSA read — capture TGTs + impersonate service accounts",
                Severity.CRITICAL,
                {"correlation_type": "unconstrained_gmsa"},
            )

        # Unconstrained + GPO abuse
        if sid in unconstrained_sids and sid in gpo_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has unconstrained delegation AND GPO abuse rights — capture TGTs + deploy via group policy",
                Severity.CRITICAL,
                {"correlation_type": "unconstrained_gpo"},
            )

        # Unconstrained + session abuse
        if sid in unconstrained_sids and sid in session_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has unconstrained delegation AND active sessions — TGT capture + credential theft",
                Severity.CRITICAL,
                {"correlation_type": "unconstrained_session"},
            )

        # Unconstrained + local access
        if sid in unconstrained_sids and sid in local_access_sids:
            _add_correlated(
                sid, name,
                f"{name} has unconstrained delegation AND local admin access — pivot → capture TGTs",
                Severity.HIGH,
                {"correlation_type": "unconstrained_local_access"},
            )

        # Unconstrained + ADCS abuse
        if sid in unconstrained_sids and sid in adcs_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has unconstrained delegation AND ADCS abuse vectors — TGT capture + certificate escalation",
                Severity.CRITICAL,
                {"correlation_type": "unconstrained_adcs"},
            )

        # Unconstrained + trust abuse
        if sid in unconstrained_sids and sid in trust_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has unconstrained delegation AND trust abuse vectors — TGT capture + cross-trust escalation",
                Severity.CRITICAL,
                {"correlation_type": "unconstrained_trust"},
            )

        # Unconstrained + ownership
        if sid in unconstrained_sids and sid in ownership_sids:
            _add_correlated(
                sid, name,
                f"{name} has unconstrained delegation AND owns high-value objects — TGT capture + object modification",
                Severity.HIGH,
                {"correlation_type": "unconstrained_ownership"},
            )

        # Unconstrained + RBCD
        if sid in unconstrained_sids and sid in rbcd_sids:
            _add_correlated(
                sid, name,
                f"{name} has unconstrained delegation AND RBCD configuration rights — dual delegation abuse",
                Severity.CRITICAL,
                {"correlation_type": "unconstrained_rbcd"},
            )

        # =================================================================
        # Constrained delegation (PT) compound paths
        # =================================================================

        # Constrained (PT) + ACL abuse
        if constrained_findings and has_protocol_transition and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} has constrained delegation with protocol transition AND ACL abuse rights — S4U2Self abuse chain",
                Severity.CRITICAL,
                {"correlation_type": "constrained_pt_acl"},
            )

        # Constrained (PT) + DA member
        if constrained_findings and has_protocol_transition and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} has constrained delegation with protocol transition AND is a DA member — S4U2Self for DA impersonation",
                Severity.CRITICAL,
                {"correlation_type": "constrained_pt_da"},
            )

        # Constrained (PT) + DCSync
        if constrained_findings and has_protocol_transition and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} has constrained delegation with protocol transition AND DCSync rights — S4U2Self + hash replication",
                Severity.CRITICAL,
                {"correlation_type": "constrained_pt_dcsync"},
            )

        # Constrained (PT) + LAPS read
        if constrained_findings and has_protocol_transition and sid in laps_read_sids:
            _add_correlated(
                sid, name,
                f"{name} has constrained delegation with protocol transition AND LAPS read — S4U2Self + local admin passwords",
                Severity.CRITICAL,
                {"correlation_type": "constrained_pt_laps"},
            )

        # Constrained (PT) + gMSA read
        if constrained_findings and has_protocol_transition and sid in gmsa_read_sids:
            _add_correlated(
                sid, name,
                f"{name} has constrained delegation with protocol transition AND gMSA read — S4U2Self + service account takeover",
                Severity.CRITICAL,
                {"correlation_type": "constrained_pt_gmsa"},
            )

        # Constrained (PT) + GPO abuse
        if constrained_findings and has_protocol_transition and sid in gpo_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has constrained delegation with protocol transition AND GPO abuse — S4U2Self + policy deployment",
                Severity.CRITICAL,
                {"correlation_type": "constrained_pt_gpo"},
            )

        # Constrained (PT) + ADCS abuse
        if constrained_findings and has_protocol_transition and sid in adcs_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has constrained delegation with protocol transition AND ADCS abuse — S4U2Self + certificate escalation",
                Severity.CRITICAL,
                {"correlation_type": "constrained_pt_adcs"},
            )

        # Constrained (PT) + ownership
        if constrained_findings and has_protocol_transition and sid in ownership_sids:
            _add_correlated(
                sid, name,
                f"{name} has constrained delegation with protocol transition AND owns high-value objects — S4U2Self + object takeover",
                Severity.HIGH,
                {"correlation_type": "constrained_pt_ownership"},
            )

        # Constrained (PT) + session abuse
        if constrained_findings and has_protocol_transition and sid in session_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has constrained delegation with protocol transition AND active sessions — S4U2Self + credential theft",
                Severity.CRITICAL,
                {"correlation_type": "constrained_pt_session"},
            )

        # Constrained (PT) + local access
        if constrained_findings and has_protocol_transition and sid in local_access_sids:
            _add_correlated(
                sid, name,
                f"{name} has constrained delegation with protocol transition AND local admin access — S4U2Self + lateral movement",
                Severity.HIGH,
                {"correlation_type": "constrained_pt_local_access"},
            )

        # Constrained (PT) + trust abuse
        if constrained_findings and has_protocol_transition and sid in trust_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has constrained delegation with protocol transition AND trust abuse vectors — S4U2Self + cross-trust escalation",
                Severity.CRITICAL,
                {"correlation_type": "constrained_pt_trust"},
            )

        # =================================================================
        # RBCD compound paths
        # =================================================================

        # RBCD + ACL abuse
        if sid in rbcd_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} can configure RBCD AND has ACL abuse rights — resource-based delegation + ACL escalation",
                Severity.CRITICAL,
                {"correlation_type": "rbcd_acl"},
            )

        # RBCD + DA member
        if sid in rbcd_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} can configure RBCD AND is a DA member — RBCD for DA persistence",
                Severity.CRITICAL,
                {"correlation_type": "rbcd_da"},
            )

        # RBCD + DCSync
        if sid in rbcd_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} can configure RBCD AND has DCSync rights — multiple domain compromise paths",
                Severity.CRITICAL,
                {"correlation_type": "rbcd_dcsync"},
            )

        # RBCD + session abuse
        if sid in rbcd_sids and sid in session_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} can configure RBCD AND has active sessions — delegation abuse + credential theft",
                Severity.HIGH,
                {"correlation_type": "rbcd_session"},
            )

        # RBCD + local access
        if sid in rbcd_sids and sid in local_access_sids:
            _add_correlated(
                sid, name,
                f"{name} can configure RBCD AND has local admin access — delegation abuse + lateral movement",
                Severity.HIGH,
                {"correlation_type": "rbcd_local_access"},
            )

        # RBCD + ADCS abuse
        if sid in rbcd_sids and sid in adcs_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} can configure RBCD AND has ADCS abuse vectors — delegation + certificate escalation",
                Severity.CRITICAL,
                {"correlation_type": "rbcd_adcs"},
            )

        # =================================================================
        # Targeted kerberoasting (ACL → write SPN)
        # =================================================================

        for f in pfindings:
            if f.category != Category.ACL_ABUSE:
                continue
            if any("serviceprincipalname" in r.lower() or "genericwrite" in r.lower()
                   or "genericall" in r.lower() or "writeallproperties" in r.lower()
                   for r in f.rights):
                if f.target_class == "user":
                    _add_correlated(
                        sid, name,
                        f"{name} can write SPN on {f.target_name} — targeted kerberoasting",
                        Severity.HIGH,
                        {"correlation_type": "targeted_kerberoast"},
                    )

        # =================================================================
        # GPO abuse compound paths
        # =================================================================

        # GPO abuse + DA member
        if sid in gpo_abuse_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} has GPO abuse rights AND is a DA member — can deploy persistence via GPO",
                Severity.CRITICAL,
                {"correlation_type": "gpo_da"},
            )

        # GPO abuse + ACL abuse
        if sid in gpo_abuse_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} has GPO abuse rights AND ACL abuse rights — GPO deployment + ACL escalation",
                Severity.CRITICAL,
                {"correlation_type": "gpo_acl"},
            )

        # GPO abuse + local access
        if sid in gpo_abuse_sids and sid in local_access_sids:
            _add_correlated(
                sid, name,
                f"{name} has GPO abuse rights AND local admin access — GPO deployment + lateral movement",
                Severity.HIGH,
                {"correlation_type": "gpo_local_access"},
            )

        # GPO abuse + session abuse
        if sid in gpo_abuse_sids and sid in session_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has GPO abuse rights AND active sessions — GPO deployment + credential theft",
                Severity.HIGH,
                {"correlation_type": "gpo_session"},
            )

        # GPO abuse + DCSync
        if sid in gpo_abuse_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} has GPO abuse rights AND DCSync rights — policy deployment + hash replication",
                Severity.CRITICAL,
                {"correlation_type": "gpo_dcsync"},
            )

        # GPO abuse + OU control
        if sid in gpo_abuse_sids and sid in ou_control_sids:
            _add_correlated(
                sid, name,
                f"{name} has GPO abuse rights AND OU control — link malicious GPO to controlled OU",
                Severity.CRITICAL,
                {"correlation_type": "gpo_ou"},
            )

        # GPO abuse + ADCS abuse
        if sid in gpo_abuse_sids and sid in adcs_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has GPO abuse rights AND ADCS abuse vectors — GPO deployment + certificate escalation",
                Severity.CRITICAL,
                {"correlation_type": "gpo_adcs"},
            )

        # =================================================================
        # OU control compound paths
        # =================================================================

        # OU control + ACL abuse
        if sid in ou_control_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} has OU control AND ACL abuse rights — OU modification + ACL escalation",
                Severity.HIGH,
                {"correlation_type": "ou_acl"},
            )

        # OU control + DA member
        if sid in ou_control_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} has OU control AND is a DA member — modify OU containing privileged accounts",
                Severity.CRITICAL,
                {"correlation_type": "ou_da"},
            )

        # OU control + DCSync
        if sid in ou_control_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} has OU control AND DCSync rights — OU takeover + domain hash replication",
                Severity.CRITICAL,
                {"correlation_type": "ou_dcsync"},
            )

        # =================================================================
        # DCSync compound paths
        # =================================================================

        if sid in dcsync_sids and len(categories) > 1:
            other_cats = categories - {Category.DCSYNC}
            _add_correlated(
                sid, name,
                f"{name} has DCSync rights AND {', '.join(c.value for c in other_cats)} — multiple escalation vectors",
                Severity.CRITICAL,
                {"correlation_type": "dcsync_multi"},
            )

        # =================================================================
        # Ownership compound paths
        # =================================================================

        # Ownership + ACL abuse
        if sid in ownership_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} owns high-value objects AND has ACL abuse rights — modify DACL + escalate",
                Severity.CRITICAL,
                {"correlation_type": "ownership_acl"},
            )

        # Ownership + DA member
        if sid in ownership_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} owns high-value objects AND is a DA member — object takeover for DA persistence",
                Severity.CRITICAL,
                {"correlation_type": "ownership_da"},
            )

        # Ownership + DCSync
        if sid in ownership_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} owns high-value objects AND has DCSync rights — object control + hash replication",
                Severity.CRITICAL,
                {"correlation_type": "ownership_dcsync"},
            )

        # Ownership + GPO abuse
        if sid in ownership_sids and sid in gpo_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} owns high-value objects AND has GPO abuse rights — object takeover + policy deployment",
                Severity.CRITICAL,
                {"correlation_type": "ownership_gpo"},
            )

        # Ownership + ADCS abuse
        if sid in ownership_sids and sid in adcs_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} owns high-value objects AND has ADCS abuse vectors — object control + certificate escalation",
                Severity.CRITICAL,
                {"correlation_type": "ownership_adcs"},
            )

        # =================================================================
        # LAPS read compound paths
        # =================================================================

        # LAPS + DA member
        if sid in laps_read_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} can read LAPS passwords AND is a DA member — local admin access as DA",
                Severity.CRITICAL,
                {"correlation_type": "laps_da"},
            )

        # LAPS + ACL abuse
        if sid in laps_read_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} can read LAPS passwords AND has ACL abuse rights — local admin → ACL escalation",
                Severity.CRITICAL,
                {"correlation_type": "laps_acl"},
            )

        # LAPS + session abuse
        if sid in laps_read_sids and sid in session_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} can read LAPS passwords AND has active sessions — local admin + credential theft",
                Severity.HIGH,
                {"correlation_type": "laps_session"},
            )

        # LAPS + local access
        if sid in laps_read_sids and sid in local_access_sids:
            _add_correlated(
                sid, name,
                f"{name} can read LAPS passwords AND has local admin access — multi-host local admin",
                Severity.HIGH,
                {"correlation_type": "laps_local_access"},
            )

        # LAPS + DCSync
        if sid in laps_read_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} can read LAPS passwords AND has DCSync rights — local admin + domain hash replication",
                Severity.CRITICAL,
                {"correlation_type": "laps_dcsync"},
            )

        # LAPS + GPO abuse
        if sid in laps_read_sids and sid in gpo_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} can read LAPS passwords AND has GPO abuse rights — local admin + GPO deployment",
                Severity.CRITICAL,
                {"correlation_type": "laps_gpo"},
            )

        # =================================================================
        # gMSA read compound paths
        # =================================================================

        # gMSA + DA member
        if sid in gmsa_read_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} can read gMSA passwords AND is a DA member — service account takeover as DA",
                Severity.CRITICAL,
                {"correlation_type": "gmsa_da"},
            )

        # gMSA + ACL abuse
        if sid in gmsa_read_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} can read gMSA passwords AND has ACL abuse rights — service account + ACL escalation",
                Severity.CRITICAL,
                {"correlation_type": "gmsa_acl"},
            )

        # gMSA + DCSync
        if sid in gmsa_read_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} can read gMSA passwords AND has DCSync rights — service account + hash replication",
                Severity.CRITICAL,
                {"correlation_type": "gmsa_dcsync"},
            )

        # gMSA + unconstrained delegation
        if sid in gmsa_read_sids and sid in unconstrained_sids:
            _add_correlated(
                sid, name,
                f"{name} can read gMSA passwords AND has unconstrained delegation — service impersonation + TGT capture",
                Severity.CRITICAL,
                {"correlation_type": "gmsa_unconstrained"},
            )

        # gMSA + session abuse
        if sid in gmsa_read_sids and sid in session_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} can read gMSA passwords AND has active sessions — service account + credential theft",
                Severity.HIGH,
                {"correlation_type": "gmsa_session"},
            )

        # gMSA + ADCS abuse
        if sid in gmsa_read_sids and sid in adcs_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} can read gMSA passwords AND has ADCS abuse vectors — service account + certificate escalation",
                Severity.CRITICAL,
                {"correlation_type": "gmsa_adcs"},
            )

        # =================================================================
        # Session abuse compound paths
        # =================================================================

        # Session + DA member
        if sid in session_abuse_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} has sessions on target hosts AND is a DA member — steal DA credentials from session",
                Severity.CRITICAL,
                {"correlation_type": "session_da"},
            )

        # Session + ACL abuse
        if sid in session_abuse_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} has sessions on target hosts AND ACL abuse rights — credential theft → ACL escalation",
                Severity.CRITICAL,
                {"correlation_type": "session_acl"},
            )

        # Session + DCSync
        if sid in session_abuse_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} has sessions on target hosts AND DCSync rights — credential theft + hash replication",
                Severity.CRITICAL,
                {"correlation_type": "session_dcsync"},
            )

        # Session + ADCS abuse
        if sid in session_abuse_sids and sid in adcs_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has sessions on target hosts AND ADCS abuse vectors — credential theft + certificate escalation",
                Severity.CRITICAL,
                {"correlation_type": "session_adcs"},
            )

        # =================================================================
        # Local access compound paths
        # =================================================================

        # Local access + DA member
        if sid in local_access_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} has local admin/RDP/DCOM access AND is a DA member — lateral movement as DA",
                Severity.CRITICAL,
                {"correlation_type": "local_access_da"},
            )

        # Local access + ACL abuse
        if sid in local_access_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} has local admin/RDP/DCOM access AND ACL abuse rights — lateral movement → ACL escalation",
                Severity.HIGH,
                {"correlation_type": "local_access_acl"},
            )

        # Local access + DCSync
        if sid in local_access_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} has local admin/RDP/DCOM access AND DCSync rights — lateral movement + hash replication",
                Severity.CRITICAL,
                {"correlation_type": "local_access_dcsync"},
            )

        # Local access + session abuse
        if sid in local_access_sids and sid in session_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has local admin/RDP/DCOM access AND active sessions — pivot + credential theft",
                Severity.HIGH,
                {"correlation_type": "local_access_session"},
            )

        # Local access + ADCS abuse
        if sid in local_access_sids and sid in adcs_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has local admin/RDP/DCOM access AND ADCS abuse vectors — lateral movement + certificate escalation",
                Severity.CRITICAL,
                {"correlation_type": "local_access_adcs"},
            )

        # =================================================================
        # ADCS abuse compound paths
        # =================================================================

        # ADCS + DA member
        if sid in adcs_abuse_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} has ADCS abuse vectors AND is a DA member — certificate abuse for DA persistence",
                Severity.CRITICAL,
                {"correlation_type": "adcs_da"},
            )

        # ADCS + ACL abuse
        if sid in adcs_abuse_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} has ADCS abuse vectors AND ACL abuse rights — certificate + ACL escalation",
                Severity.CRITICAL,
                {"correlation_type": "adcs_acl"},
            )

        # ADCS + DCSync
        if sid in adcs_abuse_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} has ADCS abuse vectors AND DCSync rights — certificate abuse + hash replication",
                Severity.CRITICAL,
                {"correlation_type": "adcs_dcsync"},
            )

        # ADCS + ownership
        if sid in adcs_abuse_sids and sid in ownership_sids:
            _add_correlated(
                sid, name,
                f"{name} has ADCS abuse vectors AND owns high-value objects — certificate + object takeover",
                Severity.CRITICAL,
                {"correlation_type": "adcs_ownership"},
            )

        # ADCS + trust abuse
        if sid in adcs_abuse_sids and sid in trust_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has ADCS abuse vectors AND trust abuse vectors — certificate + cross-trust escalation",
                Severity.CRITICAL,
                {"correlation_type": "adcs_trust"},
            )

        # =================================================================
        # Trust abuse compound paths
        # =================================================================

        # Trust + DA member
        if sid in trust_abuse_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} has trust abuse vectors AND is a DA member — cross-trust DA escalation",
                Severity.CRITICAL,
                {"correlation_type": "trust_da"},
            )

        # Trust + ACL abuse
        if sid in trust_abuse_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} has trust abuse vectors AND ACL abuse rights — cross-trust + ACL escalation",
                Severity.CRITICAL,
                {"correlation_type": "trust_acl"},
            )

        # Trust + DCSync
        if sid in trust_abuse_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} has trust abuse vectors AND DCSync rights — cross-trust + hash replication",
                Severity.CRITICAL,
                {"correlation_type": "trust_dcsync"},
            )

        # Trust + ownership
        if sid in trust_abuse_sids and sid in ownership_sids:
            _add_correlated(
                sid, name,
                f"{name} has trust abuse vectors AND owns high-value objects — cross-trust + object control",
                Severity.CRITICAL,
                {"correlation_type": "trust_ownership"},
            )

        # Trust + session abuse
        if sid in trust_abuse_sids and sid in session_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has trust abuse vectors AND active sessions — cross-trust + credential theft",
                Severity.CRITICAL,
                {"correlation_type": "trust_session"},
            )

        # Trust + GPO abuse
        if sid in trust_abuse_sids and sid in gpo_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has trust abuse vectors AND GPO abuse rights — cross-trust + policy deployment",
                Severity.CRITICAL,
                {"correlation_type": "trust_gpo"},
            )

        # =================================================================
        # Dangerous configuration compound paths
        # =================================================================

        # Config + ACL abuse
        if sid in config_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} has dangerous configuration AND ACL abuse rights — weak config + ACL escalation",
                Severity.HIGH,
                {"correlation_type": "config_acl"},
            )

        # Config + DA member
        if sid in config_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} has dangerous configuration AND is a DA member — misconfigured DA account",
                Severity.CRITICAL,
                {"correlation_type": "config_da"},
            )

        # Config + unconstrained delegation
        if sid in config_sids and sid in unconstrained_sids:
            _add_correlated(
                sid, name,
                f"{name} has dangerous configuration AND unconstrained delegation — weak config + TGT capture",
                Severity.CRITICAL,
                {"correlation_type": "config_unconstrained"},
            )

        # Config + DCSync
        if sid in config_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} has dangerous configuration AND DCSync rights — weak config + hash replication",
                Severity.CRITICAL,
                {"correlation_type": "config_dcsync"},
            )

        # Config + session abuse
        if sid in config_sids and sid in session_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has dangerous configuration AND active sessions — weak config + credential theft",
                Severity.HIGH,
                {"correlation_type": "config_session"},
            )

        # Config + ADCS abuse
        if sid in config_sids and sid in adcs_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has dangerous configuration AND ADCS abuse vectors — weak config + certificate escalation",
                Severity.CRITICAL,
                {"correlation_type": "config_adcs"},
            )

        # =================================================================
        # Hybrid / Azure compound paths
        # =================================================================

        # Hybrid sync + ACL abuse
        if sid in hybrid_sync_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} is synced to Entra ID AND has ACL abuse rights — cloud sync + on-prem ACL escalation",
                Severity.CRITICAL,
                {"correlation_type": "hybrid_acl"},
            )

        # Hybrid sync + kerberoastable
        if sid in hybrid_sync_sids and sid in kerberoastable_sids:
            _add_correlated(
                sid, name,
                f"{name} is synced to Entra ID AND kerberoastable — roast → cloud admin access",
                Severity.CRITICAL,
                {"correlation_type": "hybrid_kerberoast"},
            )

        # Hybrid sync + AS-REP
        if sid in hybrid_sync_sids and sid in asrep_sids:
            _add_correlated(
                sid, name,
                f"{name} is synced to Entra ID AND AS-REP roastable — crack → cloud admin access",
                Severity.CRITICAL,
                {"correlation_type": "hybrid_asrep"},
            )

        # Hybrid sync + DA member
        if sid in hybrid_sync_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} is synced to Entra ID AND is a DA member — DA with cloud admin access",
                Severity.CRITICAL,
                {"correlation_type": "hybrid_da"},
            )

        # Hybrid sync + DCSync
        if sid in hybrid_sync_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} is synced to Entra ID AND has DCSync rights — cloud sync + domain hash replication",
                Severity.CRITICAL,
                {"correlation_type": "hybrid_dcsync"},
            )

        # Hybrid sync + session abuse
        if sid in hybrid_sync_sids and sid in session_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} is synced to Entra ID AND has active sessions — cloud sync + credential theft",
                Severity.HIGH,
                {"correlation_type": "hybrid_session"},
            )

        # Hybrid sync + unconstrained delegation
        if sid in hybrid_sync_sids and sid in unconstrained_sids:
            _add_correlated(
                sid, name,
                f"{name} is synced to Entra ID AND has unconstrained delegation — cloud sync + TGT capture",
                Severity.CRITICAL,
                {"correlation_type": "hybrid_unconstrained"},
            )

        # Azure privilege + ACL abuse
        if sid in azure_priv_sids and Category.ACL_ABUSE in categories:
            _add_correlated(
                sid, name,
                f"{name} has Azure/Entra privilege AND on-prem ACL abuse rights — cloud admin + on-prem escalation",
                Severity.CRITICAL,
                {"correlation_type": "azure_acl"},
            )

        # Azure privilege + kerberoastable
        if sid in azure_priv_sids and sid in kerberoastable_sids:
            _add_correlated(
                sid, name,
                f"{name} has Azure/Entra privilege AND is kerberoastable — roast → cloud + on-prem compromise",
                Severity.CRITICAL,
                {"correlation_type": "azure_kerberoast"},
            )

        # Azure privilege + DA member
        if sid in azure_priv_sids and sid in da_member_sids:
            _add_correlated(
                sid, name,
                f"{name} has Azure/Entra privilege AND is a DA member — dual cloud + on-prem admin",
                Severity.CRITICAL,
                {"correlation_type": "azure_da"},
            )

        # Azure privilege + DCSync
        if sid in azure_priv_sids and sid in dcsync_sids:
            _add_correlated(
                sid, name,
                f"{name} has Azure/Entra privilege AND DCSync rights — cloud admin + domain hash replication",
                Severity.CRITICAL,
                {"correlation_type": "azure_dcsync"},
            )

        # Azure privilege + session abuse
        if sid in azure_priv_sids and sid in session_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has Azure/Entra privilege AND active sessions — cloud admin + credential theft",
                Severity.HIGH,
                {"correlation_type": "azure_session"},
            )

        # Azure privilege + unconstrained delegation
        if sid in azure_priv_sids and sid in unconstrained_sids:
            _add_correlated(
                sid, name,
                f"{name} has Azure/Entra privilege AND unconstrained delegation — cloud admin + TGT capture",
                Severity.CRITICAL,
                {"correlation_type": "azure_unconstrained"},
            )

        # Azure privilege + ADCS abuse
        if sid in azure_priv_sids and sid in adcs_abuse_sids:
            _add_correlated(
                sid, name,
                f"{name} has Azure/Entra privilege AND ADCS abuse vectors — cloud admin + certificate escalation",
                Severity.CRITICAL,
                {"correlation_type": "azure_adcs"},
            )


    return correlated


# ---------------------------------------------------------------------------
# Hybrid / Entra ID checks
# ---------------------------------------------------------------------------
def _check_hybrid_sync(
    objects: list[dict], sid_map: dict, domain: str, **kwargs: object,
) -> list[Finding]:
    """Identify synced AD users whose Entra identity holds high-value roles.

    This is the most critical hybrid attack path: compromising an on-prem AD
    account whose synced Entra identity is a Global Administrator (or similar)
    grants full tenant takeover without ever touching the cloud directly.
    """
    data = kwargs.get("_full_data")
    if not data:
        return []

    azure_edges = data.get("azure_edges", []) or []
    hybrid_edges = data.get("hybrid_edges", []) or []

    if not hybrid_edges:
        return []

    from ..utils_pkg.azure_ingestor import entra_role_info

    # Build map: entra_id → list of (role_template_id, role_name) high-value roles
    hv_roles: dict[str, list[tuple[str, str]]] = {}
    for edge in azure_edges:
        if edge.get("edge_type") not in ("AZHasRole", "AZPIMEligible"):
            continue
        props = edge.get("properties", {})
        if props.get("isHighValue"):
            template_id = props.get("roleTemplateId", "")
            role_name = props.get("roleName", "Unknown Role")
            hv_roles.setdefault(edge.get("source_id", ""), []).append(
                (template_id, role_name))

    findings: list[Finding] = []
    for edge in hybrid_edges:
        if edge.get("edge_type") != "SyncedToEntraUser":
            continue
        entra_id = edge.get("target_id", "")
        if not entra_id or entra_id not in hv_roles:
            continue

        eprops = edge.get("properties", {})
        ad_name = eprops.get("ad_name", "")
        entra_name = eprops.get("entra_name", "")
        ad_sid = edge.get("source_id", "")

        for template_id, role_name in hv_roles[entra_id]:
            role, impact = entra_role_info(template_id, role_name)
            findings.append(Finding(
                category=Category.HYBRID_SYNC,
                severity=Severity.CRITICAL,
                principal_sid=ad_sid,
                principal_name=ad_name,
                target_dn=f"AZ://aad_user/{entra_id}",
                target_name=entra_name,
                target_class="aad_user",
                description=(
                    f"AD user {ad_name} is synced to Entra user {entra_name}, "
                    f"who holds the '{role}' role — which {impact}. Compromising "
                    f"the on-prem AD account therefore yields that Entra access."
                ),
                rights=[role],
                details={
                    "attack_type": "hybrid_sync_privilege_escalation",
                    "ad_sid": ad_sid,
                    "entra_id": entra_id,
                    "role": role,
                    "role_template_id": template_id,
                },
            ))

    return findings


def _check_azure_globaladmin(
    objects: list[dict], sid_map: dict, domain: str, **kwargs: object,
) -> list[Finding]:
    """Identify all principals with Global Administrator or equivalent roles.

    Reports both synced and cloud-only principals holding dangerous Entra
    directory roles, plus any eligible-but-not-active PIM assignments.
    """
    data = kwargs.get("_full_data")
    if not data:
        return []

    azure_edges = data.get("azure_edges", []) or []
    if not azure_edges:
        return []

    from ..utils_pkg.azure_ingestor import _HIGHVALUE_ENTRA_ROLES, entra_role_info

    findings: list[Finding] = []
    for edge in azure_edges:
        if edge.get("edge_type") not in ("AZHasRole", "AZPIMEligible"):
            continue
        props = edge.get("properties", {})
        template_id = props.get("roleTemplateId", "")
        if template_id not in _HIGHVALUE_ENTRA_ROLES:
            continue

        principal_id = edge.get("source_id", "")
        principal_name = sid_map.get(principal_id, principal_id)
        role_name, impact = entra_role_info(template_id, props.get("roleName", ""))
        is_pim = edge.get("edge_type") == "AZPIMEligible"

        severity = Severity.HIGH if is_pim else Severity.CRITICAL
        assignment = "eligible (PIM)" if is_pim else "active"

        findings.append(Finding(
            category=Category.AZURE_PRIVILEGE,
            severity=severity,
            principal_sid=principal_id,
            principal_name=principal_name,
            target_dn="",
            target_name=role_name,
            target_class="entra_role",
            description=(
                f"{principal_name} has an {assignment} assignment to "
                f"'{role_name}', which {impact}."
            ),
            rights=[role_name],
            details={
                "attack_type": "azure_high_privilege_role",
                "role_template_id": template_id,
                "assignment_type": assignment,
            },
        ))

    return findings


def _check_azure_app_abuse(
    objects: list[dict], sid_map: dict, domain: str, **kwargs: object,
) -> list[Finding]:
    """Identify app/service principal ownership abuse paths.

    If a non-admin user owns an application or service principal, they can
    add credentials to it and authenticate as it.  This is dangerous when
    the service principal itself has high-privilege role assignments.
    """
    data = kwargs.get("_full_data")
    if not data:
        return []

    azure_edges = data.get("azure_edges", []) or []
    if not azure_edges:
        return []

    # Collect high-privilege service principal IDs
    sp_roles: dict[str, list[str]] = {}
    for edge in azure_edges:
        if edge.get("edge_type") not in ("AZHasRole", "AZPIMEligible"):
            continue
        props = edge.get("properties", {})
        if props.get("isHighValue"):
            sp_roles.setdefault(edge.get("source_id", ""), []).append(
                props.get("roleName", "Unknown Role")
            )

    # Check ownership edges targeting privileged SPs/Apps
    findings: list[Finding] = []
    for edge in azure_edges:
        if edge.get("edge_type") != "AZOwns":
            continue
        target_id = edge.get("target_id", "")
        if not target_id or target_id not in sp_roles:
            continue

        owner_id = edge.get("source_id", "")
        owner_name = sid_map.get(owner_id, owner_id)
        target_name = sid_map.get(target_id, target_id)
        roles = sp_roles[target_id]

        findings.append(Finding(
            category=Category.AZURE_PRIVILEGE,
            severity=Severity.HIGH,
            principal_sid=owner_id,
            principal_name=owner_name,
            target_dn=f"AZ://aad_sp/{target_id}",
            target_name=target_name,
            target_class="aad_sp",
            description=(
                f"{owner_name} owns {target_name} which has "
                f"[{', '.join(roles)}] role(s). The owner can add secrets "
                f"and authenticate as this privileged service principal."
            ),
            rights=["AZOwns"] + roles,
            details={
                "attack_type": "azure_app_ownership_abuse",
                "roles": roles,
            },
        ))

    return findings


# Concrete escalation per high-risk Graph app-role primitive (for finding copy).
_GRAPH_APPROLE_ESCALATION = {
    "AZMGGrantRole": "self-grant Global Administrator — tenant takeover",
    "AZMGGrantAppRoles": ("self-grant RoleManagement.ReadWrite.Directory, then "
                          "Global Administrator — tenant takeover"),
    "AZMGAddSecret": ("add credentials to a privileged app/service principal and "
                      "authenticate as it"),
    "AZMGAddMember": ("add itself to a role-assignable group and inherit that "
                      "group's directory role"),
}


def _check_azure_graph_app_roles(
    objects: list[dict], sid_map: dict, domain: str, **kwargs: object,
) -> list[Finding]:
    """Service principals holding high-risk Microsoft Graph app-roles.

    A grant of RoleManagement.ReadWrite.Directory, AppRoleAssignment.ReadWrite.All
    or Application.ReadWrite.All (to the MS Graph resource) lets the holder escalate
    to tenant takeover — directly or in one self-grant hop. Matched by appRoleId
    GUID, so detection does not depend on the MS Graph SP object being collected.
    One CRITICAL finding per offending service principal, deduped across grants.
    """
    data = kwargs.get("_full_data")
    if not data:
        return []
    azure_edges = data.get("azure_edges", []) or []
    if not azure_edges:
        return []

    from ..utils_pkg.azure_ingestor import (
        _HIGHVALUE_ENTRA_ROLES, classify_graph_approle)

    # AZMGAddMember only escalates if a role-assignable group actually holds a
    # privileged role (same precondition as the attack-graph edge); without one
    # there is no vector, so it must not raise a CRITICAL. Detect such groups.
    group_sids = {o.get("object_sid") for o in objects
                  if o.get("object_class") == "aad_group" and o.get("object_sid")}
    has_high_value_group = any(
        e.get("edge_type") in ("AZHasRole", "AZPIMEligible")
        and e.get("source_id") in group_sids
        and ((e.get("properties") or {}).get("isHighValue")
             or (e.get("properties") or {}).get("roleTemplateId") in _HIGHVALUE_ENTRA_ROLES)
        for e in azure_edges)

    # principal sid -> {permission: primitive}, deduped per distinct permission
    holders: dict[str, dict[str, str]] = {}
    for edge in azure_edges:
        if edge.get("edge_type") != "AZAppRoleAssignment":
            continue
        src = edge.get("source_id", "")
        if not src:
            continue
        info = classify_graph_approle((edge.get("properties") or {}).get("appRoleId", ""))
        if not info:
            continue
        if info["kind"] == "addmember" and not has_high_value_group:
            continue  # no role-assignable privileged group → no escalation vector
        holders.setdefault(src, {})[info["permission"]] = info["primitive"]

    findings: list[Finding] = []
    for src, perms in holders.items():
        name = sid_map.get(src, src)
        lines = [
            f"{prim} ({perm}): {_GRAPH_APPROLE_ESCALATION.get(prim, 'tenant escalation')}"
            for perm, prim in sorted(perms.items())
        ]
        findings.append(Finding(
            category=Category.AZURE_PRIVILEGE,
            severity=Severity.CRITICAL,
            principal_sid=src,
            principal_name=name,
            target_dn=f"AZ://aad_sp/{src}",
            target_name=name,
            target_class="aad_sp",
            description=(
                f"{name} holds high-risk Microsoft Graph app-role(s) — "
                + "; ".join(lines) +
                ". Remove or scope these application permissions to least privilege."
            ),
            rights=sorted(set(perms.values())),
            details={
                "attack_type": "azure_graph_approle_escalation",
                "permissions": sorted(perms.keys()),
                "primitives": sorted(set(perms.values())),
            },
        ))
    return findings


# AzureRM RBAC edge labels that make a managed identity a high-value escalation
# target (0.5.5.3). Generic "AZRoleAssignment" (unknown GUID) is deliberately
# excluded — an unrecognised role is not assumed privileged.
_HIGHVALUE_ARM_LABELS = {
    "AZOwner", "AZContributor", "AZUserAccessAdministrator", "AZVMContributor",
    "AZKeyVaultAdministrator", "AZKeyVaultContributor", "AZVMAdminLogin",
    "AZAvereContributor",
    # Data-plane reads: a vault secret/key/cert is frequently a credential.
    "AZGetSecrets", "AZGetKeys", "AZGetCertificates",
    # Intune admin -> SYSTEM on managed endpoints.
    "AZExecuteCommand",
}

# Data-plane read edge -> the noun named in the finding.
_KV_DATAPLANE_EDGE_NOUN = {
    "AZGetSecrets": "secrets",
    "AZGetKeys": "keys",
    "AZGetCertificates": "certificates",
}


def _check_azure_managed_identity(
    objects: list[dict], sid_map: dict, domain: str, **kwargs: object,
) -> list[Finding]:
    """Managed-identity abuse paths.

    A managed identity (or an app's backing SP) that holds a high-privilege
    Entra/Azure role is an escalation target: whoever controls the resource
    it is attached to — a VM, Function/App Service, Automation account —
    can request that identity's token and inherit the role. Reports the
    resource -> privileged-identity edges (AZManagedIdentity / AZRunsAs).
    """
    data = kwargs.get("_full_data")
    if not data:
        return []
    azure_edges = data.get("azure_edges", []) or []
    if not azure_edges:
        return []

    # Identities (SP / managed identity) that hold a high-value role — either an
    # Entra directory role (AZHasRole/AZPIMEligible, isHighValue) or a high-value
    # AzureRM RBAC role (0.5.5.3: Contributor/Owner on a subscription, etc.).
    identity_roles: dict[str, list[str]] = {}
    for edge in azure_edges:
        etype = edge.get("edge_type")
        if etype in ("AZHasRole", "AZPIMEligible"):
            props = edge.get("properties", {}) or {}
            if props.get("isHighValue"):
                identity_roles.setdefault(edge.get("source_id", ""), []).append(
                    props.get("roleName", "Unknown Role"))
        elif etype in _HIGHVALUE_ARM_LABELS:
            identity_roles.setdefault(edge.get("source_id", ""), []).append(
                etype[2:] if etype.startswith("AZ") else etype)

    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for edge in azure_edges:
        etype = edge.get("edge_type")
        if etype not in ("AZManagedIdentity", "AZRunsAs"):
            continue
        identity_id = edge.get("target_id", "")
        if identity_id not in identity_roles:
            continue
        resource_id = edge.get("source_id", "")
        key = (resource_id, identity_id)
        if key in seen:
            continue
        seen.add(key)
        # Dedup: a high-value label that fans out one edge per target (e.g.
        # AZExecuteCommand, one per managed device) must not repeat the role.
        roles = sorted(set(identity_roles[identity_id]))
        resource_name = sid_map.get(resource_id, resource_id)
        identity_name = sid_map.get(identity_id, identity_id)
        mechanism = ("runs as" if etype == "AZRunsAs"
                     else "has an attached managed identity")
        findings.append(Finding(
            category=Category.AZURE_PRIVILEGE,
            severity=Severity.HIGH,
            principal_sid=resource_id,
            principal_name=resource_name,
            target_dn=f"AZ://aad_sp/{identity_id}",
            target_name=identity_name,
            target_class="aad_sp",
            description=(
                f"{resource_name} {mechanism} {identity_name}, which holds "
                f"[{', '.join(roles)}] — controlling the resource yields a token "
                "for this privileged identity"
            ),
            rights=[etype] + roles,
            details={"attack_type": "azure_managed_identity_abuse",
                     "edge_type": etype, "roles": roles},
        ))

    return findings


def _check_azure_keyvault_dataplane(
    objects: list[dict], sid_map: dict, domain: str, **kwargs: object,
) -> list[Finding]:
    """Principals with Key Vault data-plane read access.

    AZGetSecrets/AZGetKeys/AZGetCertificates mean the principal can read the
    vault's secret values / private keys / certificates — frequently a stored
    credential for another identity. One CRITICAL finding per (principal, vault),
    listing which data types they can read.
    """
    data = kwargs.get("_full_data")
    if not data:
        return []
    azure_edges = data.get("azure_edges", []) or []
    if not azure_edges:
        return []

    name_by_id = {o.get("object_sid", ""): o.get("name", "") for o in objects}

    # (principal, vault) -> set of capability nouns
    grants: dict[tuple[str, str], set[str]] = {}
    for edge in azure_edges:
        noun = _KV_DATAPLANE_EDGE_NOUN.get(edge.get("edge_type", ""))
        if not noun:
            continue
        src = edge.get("source_id", "")
        vault = edge.get("target_id", "")
        if src and vault:
            grants.setdefault((src, vault), set()).add(noun)

    findings: list[Finding] = []
    for (src, vault), nouns in grants.items():
        pname = sid_map.get(src, src)
        vname = name_by_id.get(vault) or vault.rsplit("/", 1)[-1]
        caps = sorted(nouns)
        findings.append(Finding(
            category=Category.AZURE_PRIVILEGE,
            severity=Severity.CRITICAL,
            principal_sid=src,
            principal_name=pname,
            target_dn=f"AZ://azure_kv/{vault}",
            target_name=vname,
            target_class="azure_kv",
            description=(
                f"{pname} has Key Vault data-plane read on {vname}: "
                f"{', '.join(caps)}. A stored {caps[0]} value is often a "
                "credential for another identity — scope data-plane access to "
                "least privilege and prefer RBAC with just-in-time grants."
            ),
            rights=sorted(f"AZGet{n.capitalize()}" for n in nouns),
            details={"attack_type": "azure_keyvault_dataplane",
                     "capabilities": caps, "vault": vault},
        ))
    return findings


def _check_azure_execute_command(
    objects: list[dict], sid_map: dict, domain: str, **kwargs: object,
) -> list[Finding]:
    """Intune Administrators with SYSTEM code execution on managed devices.

    An AZExecuteCommand edge means the principal holds Intune Administrator and
    can push a PowerShell script / proactive-remediation to an Intune-managed
    device, running as SYSTEM. One HIGH finding per holder, naming the number
    of managed endpoints reachable. Cross-correlation elevates when the holder
    is non-Tier-0 or a device hosts a privileged principal.
    """
    data = kwargs.get("_full_data")
    if not data:
        return []
    azure_edges = data.get("azure_edges", []) or []
    if not azure_edges:
        return []

    # holder -> set of managed device ids
    by_holder: dict[str, set[str]] = {}
    for edge in azure_edges:
        if edge.get("edge_type") != "AZExecuteCommand":
            continue
        src = edge.get("source_id", "")
        dev = edge.get("target_id", "")
        if src and dev:
            by_holder.setdefault(src, set()).add(dev)

    findings: list[Finding] = []
    for holder, devices in by_holder.items():
        pname = sid_map.get(holder, holder)
        n = len(devices)
        findings.append(Finding(
            category=Category.AZURE_PRIVILEGE,
            severity=Severity.HIGH,
            principal_sid=holder,
            principal_name=pname,
            target_dn="",
            target_name=f"{n} managed device(s)",
            target_class="aad_device",
            description=(
                f"{pname} holds Intune Administrator and can run commands as "
                f"SYSTEM on {n} Intune-managed device(s) by pushing a script / "
                "proactive-remediation — endpoint takeover and lateral movement. "
                "Scope the Intune Administrator role, require PIM/just-in-time "
                "activation, and restrict who can author remediations."
            ),
            rights=["AZExecuteCommand"],
            details={"attack_type": "azure_execute_command",
                     "device_count": n, "devices": sorted(devices)},
        ))
    return findings


def _check_mssql_sqladmin(
    objects: list[dict], sid_map: dict, domain: str, **kwargs: object,
) -> list[Finding]:
    """MSSQL sysadmins — code execution on the host as the SQL service account.

    A member of the server ``sysadmin`` role can enable and run xp_cmdshell,
    executing OS commands as the account the SQL Server service runs under
    (often a privileged domain service account or LocalSystem). One HIGH
    finding per (principal, host). Cross-correlation elevates when the sysadmin
    is also kerberoastable or otherwise reachable.
    """
    data = kwargs.get("_full_data")
    if not data:
        return []
    sql_admins = data.get("sql_admins", []) or []
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for admin in sql_admins:
        psid = admin.get("principal_sid", "")
        host = admin.get("host", "")
        if not psid or not host or (psid, host) in seen:
            continue
        seen.add((psid, host))
        pname = sid_map.get(psid, admin.get("login_name") or psid)
        findings.append(Finding(
            category=Category.LOCAL_ACCESS,
            severity=Severity.HIGH,
            principal_sid=psid,
            principal_name=pname,
            target_dn="",
            target_name=host,
            target_class="computer",
            description=(
                f"{pname} is a member of the MSSQL sysadmin role on {host} and "
                "can execute OS commands as the SQL Server service account via "
                "xp_cmdshell — host code execution and lateral movement. "
                "Remove unnecessary sysadmin logins, run SQL Server under a "
                "low-privileged account, and keep xp_cmdshell disabled."
            ),
            details={"attack_type": "mssql_sqladmin", "host": host,
                     "login_name": admin.get("login_name", "")},
        ))
    return findings


def _check_mssql_abuse(
    objects: list[dict], sid_map: dict, domain: str, **kwargs: object,
) -> list[Finding]:
    """MSSQL plane abuse — impersonation, linked-server admin, coerce+relay,
    and login→server control that cashes out as host code execution.

    Reads the first-class ``mssql_edges`` (native TDS collector or MSSQLHound
    ingestor, identically), so chains compose in ``analyze paths``. Base
    severity HIGH; elevated to CRITICAL when the computer the primitive
    ultimately reaches (the SQL host, or the remote host of a linked server) is
    Tier Zero.
    """
    data = kwargs.get("_full_data")
    if not data:
        return []
    mssql_edges = data.get("mssql_edges") or []
    if not mssql_edges:
        return []

    by_sid = {(o.get("object_sid") or "").upper(): o
              for o in objects if o.get("object_sid")}

    # server_id -> host computer SID, from the anchoring edges (fallback to the
    # SID embedded in the server id).
    server_host: dict[str, str] = {}
    for e in mssql_edges:
        if e.get("edge_type") == "MSSQL_HostFor":        # computer -> server
            server_host[e.get("target_id", "")] = e.get("source_id", "")
        elif e.get("edge_type") == "MSSQL_ExecuteOnHost":  # server -> computer
            server_host[e.get("source_id", "")] = e.get("target_id", "")

    def _server_of(node_id: str) -> str:
        if "@" in node_id:
            return node_id.split("@", 1)[1]
        if ":" in node_id:
            return node_id
        return ""

    def _host_of(server_id: str) -> str:
        if not server_id:
            return ""
        return server_host.get(server_id) or server_id.rsplit(":", 1)[0]

    def _host_is_tz(comp: str) -> bool:
        if not comp:
            return False
        if is_tier_zero_sid(comp) or _is_high_value(comp):
            return True
        obj = by_sid.get(comp.upper())
        return obj is not None and is_tier_zero_object(obj)

    def _hostname(comp: str) -> str:
        obj = by_sid.get(comp.upper())
        if obj:
            return obj.get("name") or _resolve_name(comp, sid_map, domain)
        return _resolve_name(comp, sid_map, domain)

    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()

    def _emit(attack_type, psid, pname, host_comp, desc):
        sev = Severity.CRITICAL if _host_is_tz(host_comp) else Severity.HIGH
        findings.append(Finding(
            category=Category.MSSQL_ABUSE,
            severity=sev,
            principal_sid=psid,
            principal_name=pname,
            target_dn="",
            target_name=_hostname(host_comp) if host_comp else "",
            target_class="computer",
            description=desc,
            details={"attack_type": attack_type, "host_sid": host_comp},
        ))

    for e in mssql_edges:
        et = e.get("edge_type", "")
        src = e.get("source_id", "")
        dst = e.get("target_id", "")
        if not src or not dst:
            continue
        key = (et, src, dst)
        if key in seen:
            continue
        seen.add(key)

        if et in ("MSSQL_ExecuteAs", "MSSQL_ImpersonateAnyLogin"):
            server = _server_of(src) or _server_of(dst)
            host = _host_of(server)
            _emit("mssql_impersonation", src, src, host, (
                f"MSSQL login {src} can impersonate {dst} (EXECUTE AS / "
                "IMPERSONATE) — assume that login's rights on the instance; "
                "chains toward sysadmin and host code execution. Revoke the "
                "IMPERSONATE grant."))
        elif et == "MSSQL_LinkedAsAdmin":
            host = _host_of(dst)
            _emit("mssql_linked_admin", src, src, host, (
                f"MSSQL server {src} is linked to {dst} with a login mapped to "
                "high privilege — RPC/OPENQUERY runs commands on the remote "
                "instance, reaching sysadmin and code execution on its host. "
                "Remove the privileged linked-login mapping."))
        elif et == "CoerceAndRelayToMSSQL":
            server = _server_of(dst)
            host = _host_of(server)
            pname = _resolve_name(src, sid_map, domain)
            _emit("mssql_coerce_relay", src, pname, host, (
                f"{pname} can be coerced and NTLM-relayed to {dst} (Extended "
                "Protection off) — the relayed machine/user authenticates as a "
                "sysadmin, yielding host code execution. Enable Extended "
                "Protection / channel binding and require TLS on the instance."))
        elif et == "MSSQL_ControlServer":
            host = _host_of(dst)
            _emit("mssql_control_server", src, src, host, (
                f"MSSQL login {src} controls server {dst} (sysadmin / CONTROL "
                "SERVER) — can enable xp_cmdshell and execute OS commands as "
                "the SQL service account. Remove the role/permission and run "
                "SQL Server under a low-privileged account."))

    return findings


# Entra user attributes an attacker (or self-service / helpdesk) can influence,
# which a dynamic-membership rule keying on them turns into a join primitive.
_ATTACKER_INFLUENCEABLE_ATTRS = (
    "userprincipalname", "mail", "othermails", "displayname", "department",
    "jobtitle", "city", "country", "companyname", "employeeid", "givenname",
    "surname", "physicaldeliveryofficename", "streetaddress", "state",
    "postalcode", "telephonenumber", "mobilephone", "preferredlanguage",
)


def _check_azure_dynamic_group(
    objects: list[dict], sid_map: dict, domain: str, **kwargs: object,
) -> list[Finding]:
    """Dynamic-group privilege abuse.

    A group with dynamic membership (groupTypes contains 'DynamicMembership')
    admits any principal that satisfies its membershipRule. If such a group
    holds a high-value Entra role and the rule keys on an attacker-influenceable
    attribute (UPN, mail, department, ...), a principal who can set that
    attribute joins the group and inherits the role.
    """
    data = kwargs.get("_full_data")
    if not data:
        return []
    azure_edges = data.get("azure_edges", []) or []
    if not azure_edges:
        return []

    group_roles: dict[str, list[str]] = {}
    for edge in azure_edges:
        if edge.get("edge_type") not in ("AZHasRole", "AZPIMEligible"):
            continue
        props = edge.get("properties", {}) or {}
        if props.get("isHighValue"):
            group_roles.setdefault(edge.get("source_id", ""), []).append(
                props.get("roleName", "Unknown Role"))

    findings: list[Finding] = []
    for obj in objects:
        if obj.get("object_class") != "aad_group":
            continue
        gid = obj.get("object_sid", "")
        if gid not in group_roles:
            continue
        props = obj.get("properties", {})
        group_types = props.get("groupTypes", []) or []
        if isinstance(group_types, str):
            group_types = [group_types]
        if not any("dynamicmembership" in str(t).lower() for t in group_types):
            continue

        rule = str(props.get("membershipRule", "") or "")
        rule_l = rule.lower()
        influenceable = [a for a in _ATTACKER_INFLUENCEABLE_ATTRS if a in rule_l]
        roles = group_roles[gid]
        name = obj.get("name", gid)
        if influenceable:
            sev = Severity.HIGH
            why = (f"its rule keys on attacker-influenceable attribute(s) "
                   f"({', '.join(influenceable)}) — a principal who can set one "
                   "joins the group and inherits the role")
        else:
            sev = Severity.MEDIUM
            why = ("membership is rule-based — any principal that satisfies the "
                   "rule inherits the role")
        findings.append(Finding(
            category=Category.AZURE_PRIVILEGE,
            severity=sev,
            principal_sid=gid,
            principal_name=name,
            target_dn=f"AZ://aad_group/{gid}",
            target_name=name,
            target_class="aad_group",
            description=(
                f"Dynamic group '{name}' holds [{', '.join(roles)}] and {why}"
            ),
            rights=["DynamicMembership"] + roles,
            details={"attack_type": "azure_dynamic_group_abuse",
                     "roles": roles, "membership_rule": rule,
                     "influenceable_attrs": influenceable},
        ))

    return findings


def _ca_users_cond(pol_props: dict) -> dict:
    conds = pol_props.get("conditions", {}) or {}
    return conds.get("users", {}) or {}


def _ca_targets_all_users(pol_props: dict) -> bool:
    inc = _ca_users_cond(pol_props).get("includeUsers", []) or []
    if isinstance(inc, str):
        inc = [inc]
    return any(str(u).lower() == "all" for u in inc)


def _ca_grants(pol_props: dict) -> list[str]:
    gc = pol_props.get("grantControls", {}) or {}
    built = gc.get("builtInControls", []) or []
    if isinstance(built, str):
        built = [built]
    return [str(b).lower() for b in built]


def _check_azure_conditional_access(
    objects: list[dict], sid_map: dict, domain: str, **kwargs: object,
) -> list[Finding]:
    """Conditional Access posture gaps.

    Assesses collected CA policies (requires Policy.Read.All at collection) for
    common bypasses: policies that aren't enforced (disabled / report-only),
    exclusions that let privileged principals skip enforcement, legacy
    authentication not being blocked, and no tenant-wide MFA requirement.
    """
    policies = [o for o in objects if o.get("object_class") == "aad_ca_policy"]
    if not policies:
        return []   # no CA policies collected — cannot assess

    findings: list[Finding] = []
    tenant = domain or "tenant"
    any_blocks_legacy = False
    any_mfa_all = False

    for pol in policies:
        props = pol.get("properties", {})
        name = pol.get("name", props.get("displayName", "policy"))
        pid = pol.get("object_sid", "")
        state = str(props.get("state", "")).lower()
        grants = _ca_grants(props)
        enforcing_control = "mfa" in grants or "block" in grants

        if state == "disabled":
            findings.append(Finding(
                category=Category.AZURE_PRIVILEGE, severity=Severity.INFO,
                principal_sid=pid, principal_name=name,
                target_dn=f"AZ://aad_ca_policy/{pid}", target_name=name,
                target_class="aad_ca_policy",
                description=f"Conditional Access policy '{name}' is disabled — its control is not enforced",
                details={"attack_type": "azure_ca_gap", "gap": "disabled"},
            ))
            continue
        if state in ("enabledforreportingbutnotenforced", "reportonly"):
            findings.append(Finding(
                category=Category.AZURE_PRIVILEGE, severity=Severity.INFO,
                principal_sid=pid, principal_name=name,
                target_dn=f"AZ://aad_ca_policy/{pid}", target_name=name,
                target_class="aad_ca_policy",
                description=f"Conditional Access policy '{name}' is report-only — not enforced",
                details={"attack_type": "azure_ca_gap", "gap": "report_only"},
            ))
            continue

        # state == enabled below
        users = _ca_users_cond(props)
        client_types = props.get("conditions", {}).get("clientAppTypes", []) or []
        if isinstance(client_types, str):
            client_types = [client_types]
        client_types_l = {str(c).lower() for c in client_types}

        # Track tenant-wide protections
        if "block" in grants and _ca_targets_all_users(props) and (
                client_types_l & {"exchangeactivesync", "other"} or "all" in client_types_l):
            any_blocks_legacy = True
        if "mfa" in grants and _ca_targets_all_users(props):
            any_mfa_all = True

        # Exclusions on an enforcing policy = a bypass surface
        if enforcing_control:
            excl_roles = users.get("excludeRoles", []) or []
            excl_users = users.get("excludeUsers", []) or []
            excl_groups = users.get("excludeGroups", []) or []
            if excl_roles:
                findings.append(Finding(
                    category=Category.AZURE_PRIVILEGE, severity=Severity.HIGH,
                    principal_sid=pid, principal_name=name,
                    target_dn=f"AZ://aad_ca_policy/{pid}", target_name=name,
                    target_class="aad_ca_policy",
                    description=(
                        f"Enabled CA policy '{name}' excludes {len(excl_roles)} directory "
                        "role(s) from enforcement — excluded (often privileged) roles bypass "
                        f"its {'/'.join(grants)} control"
                    ),
                    details={"attack_type": "azure_ca_gap", "gap": "role_exclusion",
                             "excluded_roles": excl_roles},
                ))
            elif excl_users or excl_groups:
                findings.append(Finding(
                    category=Category.AZURE_PRIVILEGE, severity=Severity.MEDIUM,
                    principal_sid=pid, principal_name=name,
                    target_dn=f"AZ://aad_ca_policy/{pid}", target_name=name,
                    target_class="aad_ca_policy",
                    description=(
                        f"Enabled CA policy '{name}' excludes "
                        f"{len(excl_users) + len(excl_groups)} principal(s)/group(s) from its "
                        f"{'/'.join(grants)} control — verify none are privileged"
                    ),
                    details={"attack_type": "azure_ca_gap", "gap": "principal_exclusion"},
                ))

    if not any_blocks_legacy:
        findings.append(Finding(
            category=Category.AZURE_PRIVILEGE, severity=Severity.HIGH,
            principal_sid=tenant, principal_name=tenant,
            target_dn="", target_name=tenant, target_class="azure_tenant",
            description=(
                "Legacy authentication is not blocked by any enabled Conditional Access "
                "policy — legacy protocols bypass MFA (password spray / credential stuffing)"
            ),
            details={"attack_type": "azure_ca_gap", "gap": "legacy_auth_allowed"},
        ))
    if not any_mfa_all:
        findings.append(Finding(
            category=Category.AZURE_PRIVILEGE, severity=Severity.MEDIUM,
            principal_sid=tenant, principal_name=tenant,
            target_dn="", target_name=tenant, target_class="azure_tenant",
            description=(
                "No enabled Conditional Access policy requires MFA for all users — "
                "accounts without MFA are exposed to credential attacks"
            ),
            details={"attack_type": "azure_ca_gap", "gap": "no_mfa_all_users"},
        ))

    return findings


def _check_azure_federation(
    objects: list[dict], sid_map: dict, domain: str, **kwargs: object,
) -> list[Finding]:
    """Federated-domain / Golden SAML exposure.

    A verified domain with authenticationType 'Federated' trusts an external
    IdP (typically AD FS) to issue tokens. Whoever can steal that IdP's
    token-signing certificate can mint SAML tokens for any user — including
    Global Administrator — bypassing MFA and Conditional Access (Golden SAML).
    """
    findings: list[Finding] = []
    for obj in objects:
        if obj.get("object_class") != "aad_domain":
            continue
        props = obj.get("properties", {})
        if str(props.get("authenticationType", "")).lower() != "federated":
            continue
        name = obj.get("name", obj.get("object_sid", "domain"))
        findings.append(Finding(
            category=Category.AZURE_PRIVILEGE,
            severity=Severity.HIGH,
            principal_sid=obj.get("object_sid", name),
            principal_name=name,
            target_dn=f"AZ://aad_domain/{obj.get('object_sid', name)}",
            target_name=name,
            target_class="aad_domain",
            description=(
                f"Domain '{name}' is federated — an external IdP (e.g. AD FS) issues "
                "tokens. Theft of its token-signing certificate enables Golden SAML: "
                "forge tokens for any user (incl. Global Admin), bypassing MFA/CA"
            ),
            details={"attack_type": "azure_federation",
                     "authentication_type": "Federated"},
        ))
    return findings


def _check_seamless_sso(
    objects: list[dict], sid_map: dict, domain: str, **kwargs: object,
) -> list[Finding]:
    """Entra Seamless SSO (AZUREADSSOACC$) exposure.

    Seamless SSO is backed by the on-prem computer account AZUREADSSOACC$. Its
    Kerberos decryption key, if not rotated regularly, lets an attacker who has
    extracted it forge Silver Tickets to impersonate any user to Entra ID.
    Flags the account's presence so key rotation can be verified.
    """
    findings: list[Finding] = []
    for obj in objects:
        if obj.get("object_class") != "computer":
            continue
        sam = str(obj.get("name", "")).upper().rstrip("$")
        props = obj.get("properties", {})
        sam2 = str(props.get("sAMAccountName", "")).upper().rstrip("$")
        if "AZUREADSSOACC" not in (sam, sam2):
            continue
        findings.append(Finding(
            category=Category.HYBRID_SYNC,
            severity=Severity.MEDIUM,
            principal_sid=obj.get("object_sid", ""),
            principal_name="AZUREADSSOACC$",
            target_dn=obj.get("dn", ""),
            target_name="AZUREADSSOACC$",
            target_class="computer",
            description=(
                "Entra Seamless SSO is enabled (AZUREADSSOACC$ present). If its "
                "Kerberos key is not rotated regularly, an attacker who extracts it "
                "can forge Silver Tickets to impersonate any user to Entra ID — "
                "verify the key is rolled on a schedule"
            ),
            details={"attack_type": "seamless_sso",
                     "pwdLastSet": props.get("pwdLastSet", "")},
        ))
    return findings


def _check_azure_cross_tenant_sync(
    objects: list[dict], sid_map: dict, domain: str, **kwargs: object,
) -> list[Finding]:
    """Inbound cross-tenant synchronization abuse.

    A cross-tenant access partner with inbound user synchronization enabled lets
    the partner tenant provision (and update) users in this tenant. A compromised
    or malicious partner can create backdoor accounts or take over synced users.
    """
    findings: list[Finding] = []
    for obj in objects:
        if obj.get("object_class") != "aad_xtenant_partner":
            continue
        props = obj.get("properties", {})
        sync = props.get("identitySynchronization", {}) or {}
        inbound = sync.get("userSyncInbound", {}) or {}
        if not inbound.get("isSyncAllowed"):
            continue
        partner = props.get("tenantId", "") or obj.get("name", "partner")
        findings.append(Finding(
            category=Category.AZURE_PRIVILEGE,
            severity=Severity.HIGH,
            principal_sid=partner,
            principal_name=partner,
            target_dn="", target_name=domain or "tenant",
            target_class="azure_tenant",
            description=(
                f"Inbound cross-tenant sync is enabled from partner tenant {partner} — "
                "a compromised or malicious partner can provision backdoor users or take "
                "over synced accounts in this tenant"
            ),
            details={"attack_type": "azure_cross_tenant_sync", "partner_tenant": partner},
        ))
    return findings


def _check_azure_admin_units(
    objects: list[dict], sid_map: dict, domain: str, **kwargs: object,
) -> list[Finding]:
    """Administrative-unit-scoped privileged roles.

    A high-value directory role scoped to an administrative unit administers
    every member of that AU. If Tier-Zero or otherwise sensitive objects are
    placed in the AU, the AU-scoped admin can take them over (e.g. an AU-scoped
    Privileged Authentication Administrator resetting an admin's password).
    """
    data = kwargs.get("_full_data")
    if not data:
        return []
    azure_edges = data.get("azure_edges", []) or []
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for edge in azure_edges:
        if edge.get("edge_type") not in ("AZHasRole", "AZPIMEligible"):
            continue
        props = edge.get("properties", {}) or {}
        if not props.get("isHighValue"):
            continue
        scope = str(edge.get("target_id", ""))
        if not scope.lower().startswith("/administrativeunits/"):
            continue
        principal_id = edge.get("source_id", "")
        au = scope.split("/administrativeUnits/", 1)[-1] if "/administrativeUnits/" in scope \
            else scope.rsplit("/", 1)[-1]
        key = (principal_id, scope)
        if key in seen:
            continue
        seen.add(key)
        pname = sid_map.get(principal_id, principal_id)
        role = props.get("roleName", "a privileged role")
        findings.append(Finding(
            category=Category.AZURE_PRIVILEGE,
            severity=Severity.MEDIUM,
            principal_sid=principal_id,
            principal_name=pname,
            target_dn=f"AZ://administrativeUnit/{au}",
            target_name=au,
            target_class="aad_admin_unit",
            description=(
                f"{pname} holds {role} scoped to administrative unit {au} — administers "
                "every member of that AU; dangerous if sensitive/Tier-Zero objects are in it"
            ),
            rights=[role],
            details={"attack_type": "azure_admin_unit_scoped_role",
                     "role": role, "administrative_unit": au},
        ))
    return findings


# ---------------------------------------------------------------------------
# Weighted Dijkstra and edge-filtered path queries (public API)
# ---------------------------------------------------------------------------

def dijkstra_shortest_paths(
    graph: dict[str, set[tuple[str, str]]],
    sources: set[str],
    targets: set[str],
    max_cost: float = 30.0,
    include_edges: set[str] | None = None,
    exclude_edges: set[str] | None = None,
) -> list[dict]:
    """Find weighted shortest paths from sources to targets using Dijkstra.

    Args:
        graph: Forward attack graph (src -> set of (dst, edge_label)).
        sources: Starting SIDs.
        targets: Goal SIDs.
        max_cost: Maximum cumulative path cost.
        include_edges: If set, only traverse edges with these labels.
        exclude_edges: If set, skip edges with these labels.

    Returns:
        List of dicts with keys: source, target, cost, path_sids, path_edges.
    """
    import heapq

    inc_lower = {e.lower() for e in include_edges} if include_edges is not None else None
    exc_lower = {e.lower() for e in exclude_edges} if exclude_edges is not None else None

    def _edge_allowed(label: str) -> bool:
        ll = label.lower()
        base = ll.split(":")[0]
        # ADCS hierarchy edges are definitional, not escalations: never traverse
        # them unless a caller explicitly asks for them by name via include_edges.
        if label in _STRUCTURAL_ONLY_EDGES and (
                inc_lower is None or (ll not in inc_lower and base not in inc_lower)):
            return False
        if inc_lower is not None:
            if ll not in inc_lower and base not in inc_lower:
                return False
        if exc_lower is not None:
            if ll in exc_lower or base in exc_lower:
                return False
        return True

    results: list[dict] = []

    for src in sources:
        # (cost, counter, node, path_sids, path_edges) — counter breaks ties
        counter = 0
        heap: list[tuple[float, int, str, list[str], list[str]]] = [
            (0.0, counter, src, [src], [])
        ]
        visited: dict[str, float] = {}

        while heap:
            cost, _, node, path, edges = heapq.heappop(heap)

            if cost > max_cost:
                break

            if node in visited and visited[node] <= cost:
                continue
            visited[node] = cost

            if node in targets and node != src:
                results.append({
                    "source": src,
                    "target": node,
                    "cost": round(cost, 2),
                    "path_sids": list(path),
                    "path_edges": list(edges),
                })
                # Don't stop expanding — this target may be on the path to
                # another target, so fall through to neighbor expansion.

            for neighbor, label in graph.get(node, set()):
                if not _edge_allowed(label):
                    continue
                w = get_edge_weight(label)
                new_cost = cost + w
                if new_cost > max_cost:
                    continue
                if neighbor in visited and visited[neighbor] <= new_cost:
                    continue
                counter += 1
                heapq.heappush(
                    heap,
                    (new_cost, counter, neighbor, path + [neighbor], edges + [label]),
                )

    return sorted(results, key=lambda r: r["cost"])


def filtered_bfs(
    graph: dict[str, set[tuple[str, str]]],
    sources: set[str],
    max_depth: int = 10,
    include_edges: set[str] | None = None,
    exclude_edges: set[str] | None = None,
) -> dict[str, dict]:
    """BFS with edge-type filtering. Returns reachable nodes with path info.

    Args:
        graph: Forward attack graph.
        sources: Starting SIDs.
        max_depth: Maximum hop count.
        include_edges: If set, only traverse these edge types.
        exclude_edges: If set, skip these edge types.

    Returns:
        Dict of sid -> {depth, parent_sid, edge_label, source_sid}.
    """
    inc_lower = {e.lower() for e in include_edges} if include_edges is not None else None
    exc_lower = {e.lower() for e in exclude_edges} if exclude_edges is not None else None

    def _edge_allowed(label: str) -> bool:
        ll = label.lower()
        base = ll.split(":")[0]
        # ADCS hierarchy edges are definitional, not escalations: never traverse
        # them unless a caller explicitly asks for them by name via include_edges.
        if label in _STRUCTURAL_ONLY_EDGES and (
                inc_lower is None or (ll not in inc_lower and base not in inc_lower)):
            return False
        if inc_lower is not None:
            if ll not in inc_lower and base not in inc_lower:
                return False
        if exc_lower is not None:
            if ll in exc_lower or base in exc_lower:
                return False
        return True

    result: dict[str, dict] = {}
    queue: deque[tuple[str, int, str]] = deque()  # (sid, depth, source_sid)

    for src in sources:
        result[src] = {"depth": 0, "parent_sid": "", "edge_label": "", "source_sid": src}
        queue.append((src, 0, src))

    while queue:
        current, d, src_sid = queue.popleft()
        if d >= max_depth:
            continue
        for neighbor, label in graph.get(current, set()):
            if not _edge_allowed(label):
                continue
            if neighbor in result:
                continue
            result[neighbor] = {
                "depth": d + 1,
                "parent_sid": current,
                "edge_label": label,
                "source_sid": src_sid,
            }
            queue.append((neighbor, d + 1, src_sid))

    return result


def _domain_maq(objects: list[dict]) -> int:
    """MachineAccountQuota for the collection (>0 => any user can create computers)."""
    for obj in objects:
        if obj.get("object_class") == "domain":
            try:
                return int(obj.get("properties", {}).get("ms-DS-MachineAccountQuota", 0) or 0)
            except (ValueError, TypeError):
                return 0
    return 0


# Trustees broad enough that "any authenticated user" effectively holds the right.
_BROAD_ENROLL_RIDS = ("-513", "-515", "-545")   # Domain Users, Domain Computers, Users
_BROAD_ENROLL_SIDS = {"S-1-5-11", "S-1-1-0", "S-1-5-32-545"}


def _is_broad_trustee(sid: str) -> bool:
    return sid in _BROAD_ENROLL_SIDS or any(sid.endswith(r) for r in _BROAD_ENROLL_RIDS)


def _check_certifried(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """Certifried (CVE-2022-26923).

    A machine-enrollable client-auth template that builds its SAN from the
    account's dNSHostName lets an attacker who can create a computer (MAQ>0)
    spoof that computer's dNSHostName to a DC and enroll for a DC certificate.
    Detected as a precondition: MAQ>0 + such a template. (An unpatched CA —
    pre-May-2022 — makes it directly exploitable; a patched CA needs the
    template to also lack the security extension, i.e. combine with ESC9/16.)
    """
    findings: list[Finding] = []
    maq = _domain_maq(objects)
    if maq <= 0:
        return findings  # no cheap way to create the machine account

    # name-flag bits
    SUPPLIES_SUBJECT = 0x00000001
    SAN_REQUIRE_DNS = 0x08000000
    SAN_REQUIRE_DOMAIN_DNS = 0x00400000

    for tmpl in (o for o in objects if o.get("object_class") == "certtemplate"):
        props = tmpl.get("properties", {})
        name = tmpl.get("name", tmpl.get("dn", ""))
        try:
            name_flag = int(props.get("msPKI-Certificate-Name-Flag", 0) or 0)
        except (ValueError, TypeError):
            name_flag = 0
        try:
            enroll_flag = int(props.get("msPKI-Enrollment-Flag", 0) or 0)
        except (ValueError, TypeError):
            enroll_flag = 0
        try:
            ra_sig = int(props.get("msPKI-RA-Signature", 0) or 0)
        except (ValueError, TypeError):
            ra_sig = 0

        ekus = props.get("pKIExtendedKeyUsage", [])
        if isinstance(ekus, str):
            ekus = [ekus]
        auth_capable = (
            "1.3.6.1.5.5.7.3.2" in ekus         # Client Authentication
            or "1.3.6.1.4.1.311.20.2.2" in ekus  # Smart Card Logon
            or "2.5.29.37.0" in ekus             # Any Purpose
            or len(ekus) == 0                    # no EKU
        )
        auto_san_from_dns = bool(name_flag & (SAN_REQUIRE_DNS | SAN_REQUIRE_DOMAIN_DNS))
        supplies_subject = bool(name_flag & SUPPLIES_SUBJECT)   # that would be ESC1
        manager_approval = bool(enroll_flag & 0x00000002)

        if not (auth_capable and auto_san_from_dns and not supplies_subject):
            continue
        if manager_approval or ra_sig != 0:
            continue

        # Machine-enrollable by a broad principal?
        for ace in tmpl.get("dacl", []):
            trustee_sid = ace.get("trustee_sid", "")
            if not trustee_sid or not _can_enroll(ace):
                continue
            if not _is_broad_trustee(trustee_sid):
                continue
            trustee_name = _resolve_name(trustee_sid, sid_map, domain)
            findings.append(Finding(
                category=Category.ADCS_ABUSE,
                severity=Severity.HIGH,
                principal_sid=trustee_sid,
                principal_name=trustee_name,
                target_dn=tmpl.get("dn", ""),
                target_name=name,
                target_class="certtemplate",
                description=(
                    f"Certifried (CVE-2022-26923): template '{name}' is enrollable by "
                    f"{trustee_name} and builds its SAN from dNSHostName — with "
                    f"MachineAccountQuota={maq}>0 any user can create a computer, set its "
                    "dNSHostName to a DC, and obtain a DC certificate"
                ),
                rights=["Enroll"],
                is_builtin=_is_builtin(trustee_sid),
                details={"esc_type": "Certifried", "cve": "CVE-2022-26923",
                         "template": name, "machine_account_quota": maq},
            ))
            break   # one finding per template is enough

    return findings


# msDS access-mask bits used for "can weaponize this object"
_MASK_GENERIC_ALL = 0x10000000
_MASK_GENERIC_WRITE = 0x40000000
_MASK_WRITE_PROP = 0x00000020
_MASK_WRITE_DACL = 0x00040000
_MASK_WRITE_OWNER = 0x00080000
_DMSA_WEAPONIZE_MASK = (
    _MASK_GENERIC_ALL | _MASK_GENERIC_WRITE | _MASK_WRITE_PROP
    | _MASK_WRITE_DACL | _MASK_WRITE_OWNER
)


def _is_dmsa(obj: dict) -> bool:
    cls = str(obj.get("object_class", "")).lower()
    return cls == "dmsa" or "delegatedmanagedservice" in cls


def _check_dmsa_badsuccessor(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
) -> list[Finding]:
    """dMSA takeover / BadSuccessor (Windows Server 2025).

    A delegated Managed Service Account (dMSA) can be configured to *succeed*
    another account via msDS-ManagedAccountPrecededByLink, inheriting that
    account's privileges. Anyone who can create a dMSA or write that link on
    one can escalate to any principal — including Tier Zero — hence
    "BadSuccessor". Detects (a) dMSAs already superseding a privileged account,
    and (b) principals with write control over an existing dMSA.
    """
    findings: list[Finding] = []
    dmsas = [o for o in objects if _is_dmsa(o)]
    if not dmsas:
        return findings   # no dMSA objects collected (pre-Server-2025 / not gathered)

    by_dn = {str(o.get("dn", "")).lower(): o for o in objects if o.get("dn")}

    for dmsa in dmsas:
        props = dmsa.get("properties", {})
        name = dmsa.get("name", dmsa.get("dn", ""))
        dn = dmsa.get("dn", "")

        # (a) Already superseding a predecessor — critical if that account is privileged.
        pred = (props.get("msDS-ManagedAccountPrecededByLink")
                or props.get("msds-managedaccountprecededbylink") or "")
        if isinstance(pred, list):
            pred = pred[0] if pred else ""
        if pred:
            pred_obj = by_dn.get(str(pred).lower())
            pred_sid = pred_obj.get("object_sid", "") if pred_obj else ""
            pred_name = _resolve_name(pred_sid, sid_map, domain) if pred_sid else str(pred)
            # Privileged predecessor = well-known Tier Zero, or AdminSDHolder-protected
            # (adminCount=1, which AD stamps on DA/EA/etc. members).
            try:
                pred_admincount = int((pred_obj or {}).get("properties", {}).get("adminCount", 0) or 0)
            except (ValueError, TypeError):
                pred_admincount = 0
            if pred_sid and (_is_high_value(pred_sid) or pred_admincount == 1):
                findings.append(Finding(
                    category=Category.DMSA_ABUSE,
                    severity=Severity.CRITICAL,
                    principal_sid=dmsa.get("object_sid", ""),
                    principal_name=name,
                    target_dn=dn,
                    target_name=pred_name,
                    target_class="msds-delegatedmanagedserviceaccount",
                    description=(
                        f"dMSA '{name}' supersedes privileged account {pred_name} "
                        "(msDS-ManagedAccountPrecededByLink) — inherits its privileges "
                        "(BadSuccessor)"
                    ),
                    details={"attack": "BadSuccessor", "predecessor": pred_name},
                ))

        # (b) Who can weaponize this dMSA (write the succession link / full control)?
        for ace in dmsa.get("dacl", []):
            trustee_sid = ace.get("trustee_sid", "")
            if not trustee_sid or _is_builtin(trustee_sid) or _is_high_value(trustee_sid):
                continue
            try:
                mask = int(ace.get("access_mask", 0) or 0)
            except (ValueError, TypeError):
                mask = 0
            if not (mask & _DMSA_WEAPONIZE_MASK):
                continue
            trustee_name = _resolve_name(trustee_sid, sid_map, domain)
            findings.append(Finding(
                category=Category.DMSA_ABUSE,
                severity=Severity.HIGH,
                principal_sid=trustee_sid,
                principal_name=trustee_name,
                target_dn=dn,
                target_name=name,
                target_class="msds-delegatedmanagedserviceaccount",
                description=(
                    f"{trustee_name} has write control over dMSA '{name}' — can set its "
                    "succession link (msDS-ManagedAccountPrecededByLink) to any account "
                    "and escalate (BadSuccessor)"
                ),
                rights=["WriteProperty"],
                details={"attack": "BadSuccessor", "dmsa": name},
            ))

    return findings


# ---------------------------------------------------------------------------
# Check registry
# ---------------------------------------------------------------------------

def _sccm_plane_findings(
    sccm_edges: list[dict], objects: list[dict],
    sid_map: dict[str, str], domain: str,
) -> list[Finding]:
    """Emit takeover findings from the first-class SCCM plane edges."""
    by_sid = {(o.get("object_sid") or "").upper(): o
              for o in objects if o.get("object_sid")}
    site_names = {o.get("object_sid"): o.get("name") or o.get("object_sid")
                  for o in objects if o.get("object_class") == "sccm_site"}

    def _pname(nid: str) -> str:
        if nid in site_names:
            return site_names[nid]
        if "\\" in nid and "@" in nid:            # MSSQL DB-scoped id
            return nid
        obj = by_sid.get(nid.upper())
        if obj:
            return obj.get("name") or nid
        return _resolve_name(nid, sid_map, domain) if nid.startswith("S-1-") else nid

    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for e in sccm_edges:
        et = e.get("edge_type", "")
        src = e.get("source_id", "")
        dst = e.get("target_id", "")
        if not src or not dst or (et, src, dst) in seen:
            continue
        seen.add((et, src, dst))
        pname = _pname(src)
        tname = _pname(dst)
        if et in ("SCCM_AssignAllPermissions", "SCCM_AllPermissions"):
            sev, atk, desc = (Severity.CRITICAL, "sccm_site_takeover",
                f"{pname} can assign all SCCM security permissions over site "
                f"{tname} — full site takeover, i.e. SYSTEM code execution on "
                "every managed client and domain-wide compromise.")
        elif et == "SCCM_FullAdministrator":
            sev, atk, desc = (Severity.CRITICAL, "sccm_full_administrator",
                f"{pname} holds the SCCM Full Administrator role over {tname} "
                "— unrestricted control of the hierarchy, deploying code as "
                "SYSTEM to managed clients (domain-wide compromise).")
        elif et == "SCCM_AdminsReplicatedTo":
            sev, atk, desc = (Severity.CRITICAL, "sccm_hierarchy_replication",
                f"SCCM site {pname} replicates administrators to site {tname} "
                "— compromising one site takes over the other (CAS/primary "
                "hierarchy takeover).")
        elif et in ("SCCM_CoerceAndRelayToSMB",
                    "SCCM_CoerceAndRelayToAdminService"):
            tgt = ("the SCCM AdminService" if et.endswith("AdminService")
                   else tname)
            sev, atk, desc = (Severity.HIGH, "sccm_coerce_relay",
                f"{pname} can coerce authentication and relay it to {tgt} "
                "— SCCM site/client takeover via NTLM relay.")
        else:
            continue
        host_sid = dst if dst.startswith("S-1-") else ""
        findings.append(Finding(
            category=Category.SCCM_ABUSE, severity=sev,
            principal_sid=src if src.startswith("S-1-") else "",
            principal_name=pname, target_dn="", target_name=tname,
            target_class="sccm_site" if dst in site_names else "sccm",
            description=desc,
            details={"attack_type": atk, "sccm_edge": et, "host_sid": host_sid},
        ))
    return findings


def _check_sccm(
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
    **kwargs: object,
) -> list[Finding]:
    """SCCM: identify the primary site server (Tier Zero), flag dangerous write
    to the System Management container, and surface SCCM-plane takeover paths.

    F1 (MEDIUM): a corroborated primary site server — controlling it = SYSTEM
    code execution on every managed client. F2 (CRITICAL): a non-privileged
    principal with write on the publishing container, excluding the site server
    itself and already-Tier-Zero principals (the expected publishers).

    F3 (plane): from the first-class ``sccm_edges`` (native collector or the
    ConfigManBearPig ingestor, identically) — RBAC site takeover
    (AssignAllPermissions / AllPermissions → CRITICAL), Full Administrator
    (CRITICAL), hierarchy replication (AdminsReplicatedTo → CRITICAL), and
    coerce+relay (HIGH). These compose in ``analyze paths``; the keystone
    (a SQL foothold on the site database reaching a ``MSSQL_Database`` source of
    an AssignAllPermissions edge) traverses through the MSSQL plane.
    """
    from .sccm_collect import container_writers

    findings: list[Finding] = []

    # F3 — SCCM-plane takeover findings (independent of sccm_ objects, so they
    # fire even on an edges-only collection).
    data = kwargs.get("_full_data")
    sccm_edges = (data or {}).get("sccm_edges") or [] if isinstance(data, dict) else []
    if sccm_edges:
        findings.extend(_sccm_plane_findings(sccm_edges, objects, sid_map, domain))

    if not any(o.get("object_class", "").startswith("sccm_") for o in objects):
        return findings

    by_sid = {(o.get("object_sid") or "").upper(): o
              for o in objects if o.get("object_sid")}
    site_code = ""
    for o in objects:
        if o.get("object_class") == "sccm_site":
            site_code = (o.get("properties") or {}).get("mSSMSSiteCode") or site_code

    # F1 — primary site server(s), Tier Zero equivalent.
    for o in objects:
        if o.get("object_class") != "computer":
            continue
        if (o.get("properties") or {}).get("sccm_role") != "primary_site_server":
            continue
        name = o.get("name", o.get("dn", ""))
        findings.append(Finding(
            category=Category.SCCM_ABUSE,
            severity=Severity.MEDIUM,
            principal_sid=o.get("object_sid") or "",
            principal_name=name,
            target_dn=o.get("dn", ""),
            target_name=name,
            target_class="computer",
            description=(
                f"{name} is an SCCM primary site server"
                + (f" (site {site_code})" if site_code else "")
                + " — controlling it deploys code as SYSTEM to every managed "
                "client, i.e. domain-wide compromise. Treated as Tier Zero."
            ),
            details={"sccm_role": "primary_site_server", "site_code": site_code},
        ))

    # F2 — dangerous write to the System Management container.
    for sid_u, rights in container_writers(objects).items():
        obj = by_sid.get(sid_u)
        if obj is not None and (obj.get("properties") or {}).get("sccm_role") == "primary_site_server":
            continue  # the site server itself — reported as F1, expected publisher
        if is_tier_zero_sid(sid_u) or (obj is not None and is_tier_zero_object(obj)):
            continue  # already Tier Zero (Domain Admins, etc.) — expected
        name = _resolve_name(sid_u, sid_map, domain)
        findings.append(Finding(
            category=Category.SCCM_ABUSE,
            severity=Severity.CRITICAL,
            principal_sid=sid_u,
            principal_name=name,
            target_dn="",
            target_name="System Management",
            target_class="container",
            description=(
                f"{name} has {', '.join(sorted(rights))} on the SCCM System "
                "Management container — can poison published client policy "
                "(Network Access Account / client settings) for SYSTEM code "
                "execution on SCCM clients, up to domain compromise. If this is "
                "an uncorroborated primary site server (split-role deployment "
                "where the management point is a separate host), it is the site "
                "server itself and is Tier Zero; otherwise it is an unexpected "
                "writer and a direct escalation path."
            ),
            rights=sorted(rights),
            details={"sccm_container_write": True},
        ))

    return findings


_CHECK_REGISTRY: list[CheckDef] = [
    CheckDef("acl", "ACL-based privilege escalation (GenericAll, WriteDACL, WriteOwner, extended rights, WriteProperty)", _check_acl_abuse),
    CheckDef("kerberoast", "Kerberoastable user accounts (SPN set on non-computer accounts)", _check_kerberoastable),
    CheckDef("asrep", "AS-REP roastable users (pre-authentication not required)", _check_asrep_roastable),
    CheckDef("unconstrained", "Unconstrained delegation (TGT capture risk)", _check_unconstrained_delegation),
    CheckDef("constrained", "Constrained delegation (S4U2Proxy / protocol transition)", _check_constrained_delegation),
    CheckDef("rbcd", "Resource-based constrained delegation (S4U2Self/S4U2Proxy)", _check_rbcd),
    CheckDef("membership", "Nested group membership paths to DA-equivalent groups", _check_nested_da_membership),
    CheckDef("config", "Dangerous configurations (PASSWD_NOTREQD, orphaned adminCount, MAQ)", _check_dangerous_config),
    CheckDef("ownership", "Object ownership abuse on high-value targets", _check_ownership),
    CheckDef("gpo", "GPO abuse paths (modification rights, linking, inheritance)", _check_gpo_abuse),
    CheckDef("ou", "OU control and AdminSDHolder abuse", _check_ou_control),
    CheckDef("dcsync", "DCSync / replication rights (GetChanges + GetChangesAll)", _check_dcsync),
    CheckDef("laps", "LAPS password read access (ms-Mcs-AdmPwd, ms-LAPS-Password)", _check_laps_read),
    CheckDef("gmsa", "gMSA managed password read access (msDS-ManagedPassword)", _check_gmsa_read),
    CheckDef("smsa", "sMSA password dump via hosting computer (DumpSMSAPassword)", _check_smsa_dump),
    CheckDef("adcs", "ADCS certificate abuse (ESC1-ESC13, GoldenCert, WritePKI)", _check_adcs),
    CheckDef("certifried", "Certifried (CVE-2022-26923) — dNSHostName SAN cert abuse via MAQ", _check_certifried),
    CheckDef("dmsa", "dMSA takeover / BadSuccessor (Server 2025 delegated MSA succession)", _check_dmsa_badsuccessor),
    CheckDef("trust", "Trust and forest trust abuse paths (SIDHistory, SID filtering)", _check_trust_abuse),
    CheckDef("ntlm-relay", "Coerce-and-relay to SMB/LDAP/LDAPS (signing/channel-binding not enforced)", _check_ntlm_relay),
    CheckDef("sccm", "SCCM site takeover (primary site server Tier Zero, System Management container write)", _check_sccm),
    CheckDef("sessions", "Session abuse — high-value users with active sessions (credential theft risk)", _check_session_abuse),
    CheckDef("local-access", "Local group access — AdminTo, CanRDP, ExecuteDCOM, CanPSRemote edges", _check_local_access),
    CheckDef("shortest-path", "Shortest attack paths to high-value targets via graph analysis", _check_shortest_paths),
    CheckDef("blast-radius", "Blast radius from owned/compromised principals (requires --owned)", _check_blast_radius),
    CheckDef("correlation", "Cross-correlated compound risks from multiple findings", _cross_correlate, is_meta=True),
    # Hybrid / Azure checks (only produce findings when azure data is present)
    CheckDef("hybrid-sync", "Synced AD users with high-value Entra roles (hybrid attack paths)", _check_hybrid_sync, category="hybrid"),
    CheckDef("azure-globaladmin", "Principals with Global Admin or equivalent Entra roles", _check_azure_globaladmin, category="azure"),
    CheckDef("azure-app-abuse", "App/SP ownership abuse paths to high-privilege roles", _check_azure_app_abuse, category="azure"),
    CheckDef("azure-graph-approles", "Service principals with high-risk Microsoft Graph app-roles (tenant-takeover: add-secret / grant-role)", _check_azure_graph_app_roles, category="azure"),
    CheckDef("azure-managed-identity", "Managed-identity abuse — resources running as privileged identities", _check_azure_managed_identity, category="azure"),
    CheckDef("azure-keyvault-dataplane", "Key Vault data-plane read access (secrets/keys/certificates — stored credentials)", _check_azure_keyvault_dataplane, category="azure"),
    CheckDef("azure-execute-command", "Intune Administrators with SYSTEM code execution on managed devices (AZExecuteCommand)", _check_azure_execute_command, category="azure"),
    CheckDef("mssql-sqladmin", "MSSQL sysadmins with host code execution via xp_cmdshell (SQLAdmin)", _check_mssql_sqladmin, category="local-access"),
    CheckDef("mssql", "MSSQL plane abuse — impersonation, linked-server admin, coerce+relay, server control to host RCE", _check_mssql_abuse, category="mssql"),
    CheckDef("azure-dynamic-group", "Dynamic-group privilege abuse (rule-based membership to a privileged role)", _check_azure_dynamic_group, category="azure"),
    CheckDef("azure-conditional-access", "Conditional Access posture gaps (unenforced policies, exclusions, legacy auth, MFA)", _check_azure_conditional_access, category="azure"),
    CheckDef("azure-federation", "Federated-domain / Golden SAML exposure (external IdP token-signing)", _check_azure_federation, category="azure"),
    CheckDef("seamless-sso", "Entra Seamless SSO (AZUREADSSOACC$) Silver-ticket-to-cloud exposure", _check_seamless_sso, category="hybrid"),
    CheckDef("azure-cross-tenant-sync", "Inbound cross-tenant synchronization abuse (partner-tenant provisioning)", _check_azure_cross_tenant_sync, category="azure"),
    CheckDef("azure-admin-units", "Administrative-unit-scoped privileged roles", _check_azure_admin_units, category="azure"),
]


def list_checks() -> list[CheckDef]:
    """Return the full check registry for display."""
    return list(_CHECK_REGISTRY)


def get_active_checks(
    include: set[str] | None = None,
    exclude: set[str] | None = None,
    categories: set[str] | None = None,
) -> list[CheckDef]:
    """Filter the check registry based on include/exclude/category sets.

    If *include* is provided, only those checks (plus 'correlation') are run.
    If *exclude* is provided, those checks are skipped.
    If *categories* is provided, only checks in those categories are run
    (plus 'correlation' meta-check).
    All filters can be combined: include → categories → exclude.
    """
    checks = list(_CHECK_REGISTRY)

    if include:
        # Always keep correlation meta-check unless explicitly excluded
        include_with_meta = include | {"correlation"}
        checks = [c for c in checks if c.name in include_with_meta]

    if categories:
        # Filter by category tag, always keep meta checks
        cat_set = {c.lower() for c in categories}
        checks = [
            c for c in checks
            if c.is_meta or _CHECK_CATEGORIES.get(c.name, "") in cat_set
        ]

    if exclude:
        checks = [c for c in checks if c.name not in exclude]

    return checks


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
# Whether to hide findings whose ACTOR (trustee/owner) is itself Tier Zero.
# Such principals are already maximally privileged, so "Tier Zero can do X" is
# not an escalation path (same rationale as excluding Tier-Zero shortest-path
# sources). Shown by default; hide with set_show_tier_zero_actors(False)
# (the analyze menu's `run --notier0`).
_HIDE_TIER_ZERO_ACTORS = False

# Categories whose principal_sid is an ACTOR (someone exercising a right),
# not a victim/target — so a Tier-Zero principal_sid means "no escalation".
_ACTOR_CATEGORIES = {
    Category.ACL_ABUSE,
    Category.GPO_ABUSE,
    Category.OU_CONTROL,
    Category.DCSYNC,
    Category.LAPS_READ,
    Category.GMSA_READ,
    Category.OWNERSHIP,
}

# Human verb per actor category, for effective-via-membership descriptions.
_ACTOR_VERB = {
    Category.ACL_ABUSE: "control (ACL)",
    Category.GPO_ABUSE: "GPO control",
    Category.OU_CONTROL: "OU control",
    Category.DCSYNC: "DCSync",
    Category.LAPS_READ: "LAPS read",
    Category.GMSA_READ: "gMSA read",
    Category.OWNERSHIP: "ownership",
}

_SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.INFO]


def _actor_group_findings(
    findings: list[Finding],
    obj_class: dict[str, str],
    skip_slugs: set[str] | None,
) -> dict[str, list[Finding]]:
    """Actor-category findings whose principal is a GROUP, grouped by the
    group's SID. Skips already-effective findings and any category in
    ``skip_slugs`` (categories being aggregated are not re-expanded)."""
    by_group: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        if f.category not in _ACTOR_CATEGORIES:
            continue
        if skip_slugs and f.category.slug in skip_slugs:
            continue
        if (f.details or {}).get("effective"):
            continue
        if obj_class.get(f.principal_sid) != "group":
            continue
        by_group[f.principal_sid].append(f)
    return by_group


def _project_expansion_size(
    by_group: dict[str, list[Finding]],
    group_to_members: dict[str, set[str]],
    obj_class: dict[str, str],
    cap: int,
) -> int:
    """Conservative upper bound on the number of per-member effective findings
    expansion would emit: for each group, its transitive-member count times the
    number of findings it holds. Holds at most one group's members at a time
    (the walk itself caps at ``_GROUP_MEMBER_CAP``), so it never inflates memory.
    Over-counts (ignores cross-finding dedup), so it never *under*-estimates.
    Early-exits once the running total exceeds a nonzero ``cap``."""
    total = 0
    for gsid, gfindings in by_group.items():
        n = len(_transitive_leaf_members(
            gsid, group_to_members, obj_class, _GROUP_MEMBER_CAP))
        total += n * len(gfindings)
        if cap and total > cap:
            return total
    return total


def _expand_per_member(by_group, group_to_members, obj_class, direct, _name, _rank):
    """One effective Finding per (member, category, target). Walks each holder
    group once (one group's members resident at a time)."""
    best: dict[tuple, tuple] = {}
    for gsid, gfindings in by_group.items():
        members = _transitive_leaf_members(
            gsid, group_to_members, obj_class, _GROUP_MEMBER_CAP)
        for f in gfindings:
            rank = _rank(f.severity)
            tkey = f.target_dn or f.target_name
            for msid, chain in members.items():
                key = (msid, f.category, tkey)
                if key in direct:
                    continue
                cand = (rank, len(chain), f, chain, gsid)
                prev = best.get(key)
                if prev is None or cand[:2] < prev[:2]:
                    best[key] = cand
    out: list[Finding] = []
    for (msid, cat, _t), (_r, _cl, src, chain, top_sid) in best.items():
        member_name = _name(msid)
        top_name = _name(top_sid)
        chain_names = [_name(g) for g in chain]
        det = dict(src.details or {})
        det.update({"effective": True, "via_group": top_name, "via_group_sid": top_sid,
                    "path_names": [member_name] + chain_names + [src.target_name]})
        verb = _ACTOR_VERB.get(cat, "privileged access")
        out.append(Finding(
            category=cat, severity=src.severity,
            principal_sid=msid, principal_name=member_name,
            target_dn=src.target_dn, target_name=src.target_name,
            target_class=src.target_class,
            description=(f"{member_name} has effective {verb} on {src.target_name} "
                        f"via membership in {top_name}"),
            rights=list(src.rights), is_builtin=_is_builtin(msid), details=det,
        ))
    return out


def _expand_rolled_up(by_group, group_to_members, obj_class, direct, _name, _rank):
    """One effective Finding per (member, category, rights, target-class) with a
    count + sample — the bounded-memory mode for very large forests. Memory
    ceiling = unique (member, right, class); one group's members resident at a
    time."""
    agg: dict[tuple, dict] = {}
    for gsid, gfindings in by_group.items():
        members = _transitive_leaf_members(
            gsid, group_to_members, obj_class, _GROUP_MEMBER_CAP)
        for f in gfindings:
            rank = _rank(f.severity)
            tkey = f.target_dn or f.target_name
            rights = tuple(sorted(f.rights))
            for msid, chain in members.items():
                if (msid, f.category, tkey) in direct:
                    continue
                akey = (msid, f.category, rights, f.target_class)
                roll = agg.get(akey)
                if roll is None:
                    agg[akey] = {"count": 1, "rank": rank, "sev": f.severity,
                                 "chain": chain, "top_sid": gsid,
                                 "targets": ([f.target_name] if f.target_name else []),
                                 "rights": list(f.rights)}
                else:
                    roll["count"] += 1
                    if f.target_name and len(roll["targets"]) < 25:
                        roll["targets"].append(f.target_name)
                    if rank < roll["rank"] or (
                            rank == roll["rank"] and len(chain) < len(roll["chain"])):
                        roll.update({"rank": rank, "sev": f.severity,
                                     "chain": chain, "top_sid": gsid})
    out: list[Finding] = []
    for (msid, cat, _rk, tclass), roll in agg.items():
        member_name = _name(msid)
        top_name = _name(roll["top_sid"])
        chain_names = [_name(g) for g in roll["chain"]]
        verb = _ACTOR_VERB.get(cat, "privileged access")
        noun = tclass or "object"
        sample = ", ".join(roll["targets"][:5]) + ("…" if roll["count"] > 5 else "")
        out.append(Finding(
            category=cat, severity=roll["sev"],
            principal_sid=msid, principal_name=member_name,
            target_dn="", target_name=f"{roll['count']} {noun}s", target_class=tclass,
            description=(f"{member_name} has effective {verb} on {roll['count']} "
                        f"{noun}(s) via membership in {top_name}"
                        + (f" (e.g. {sample})" if sample else "")),
            rights=list(roll["rights"]), is_builtin=_is_builtin(msid),
            details={"effective": True, "via_group": top_name,
                     "via_group_sid": roll["top_sid"], "aggregated": True,
                     "count": roll["count"], "targets_sample": roll["targets"][:25],
                     "path_names": [member_name] + chain_names + [f"{roll['count']} {noun}s"]},
        ))
    return out


def _expand_actor_findings(
    findings: list[Finding],
    objects: list[dict],
    sid_map: dict[str, str],
    domain: str,
    *,
    skip_slugs: set[str] | None = None,
    cap: int = _DEFAULT_EXPAND_CAP,
    stats: dict | None = None,
) -> list[Finding]:
    """For every actor-category finding whose principal is a GROUP, emit findings
    for the group's transitive members — they hold the privilege via membership.

    Two modes, chosen by a projected effective-finding count vs ``cap``
    (0 disables rollup): below the cap, one finding per (member, right, target)
    as before (highest severity then shortest chain wins, principals already
    reported directly are skipped); above it, a bounded rolled-up finding per
    (member, right, target-class) with a count. ``skip_slugs`` categories are not
    expanded (expanding contradicts a roll-up and re-explodes them). ``stats``
    (if a dict) is filled with ``{"projected", "cap", "rolled_up"}``.
    """
    member_of, sid_names, _ = _build_group_graph(objects)
    group_to_members: dict[str, set[str]] = defaultdict(set)
    for msid, groups in member_of.items():
        for g in groups:
            group_to_members[g].add(msid)
    obj_class = {o.get("object_sid", ""): (o.get("object_class") or "")
                 for o in objects}

    def _name(sid: str) -> str:
        return sid_names.get(sid) or _resolve_name(sid, sid_map, domain)

    def _rank(sev: Severity) -> int:
        return _SEVERITY_ORDER.index(sev) if sev in _SEVERITY_ORDER else len(_SEVERITY_ORDER)

    direct = {(f.principal_sid, f.category, f.target_dn or f.target_name)
              for f in findings}
    by_group = _actor_group_findings(findings, obj_class, skip_slugs)

    projected = _project_expansion_size(by_group, group_to_members, obj_class, cap)
    rolled_up = bool(cap) and projected > cap
    if stats is not None:
        stats.update({"projected": projected, "cap": cap, "rolled_up": rolled_up})

    if rolled_up:
        return _expand_rolled_up(by_group, group_to_members, obj_class, direct, _name, _rank)
    return _expand_per_member(by_group, group_to_members, obj_class, direct, _name, _rank)


# Attacker-controllable principal classes valid as a shortest-path SOURCE
# (on-prem AD + Entra identity principals).
_PRINCIPAL_CLASSES = {
    "user", "group", "computer",
    "aad_user", "aad_group", "aad_sp", "aad_app", "aad_device",
}

# Exchange system/service objects that are never meaningful escalation targets
# (health mailboxes, system mailboxes, arbitration/migration mailboxes, etc.).
# Control over these is by-design Exchange-tier management, not an attack path.
_EXCHANGE_NOISE_PREFIXES = (
    "HEALTHMAILBOX", "SM_", "SYSTEMMAILBOX", "DISCOVERYSEARCHMAILBOX",
    "MIGRATION.", "$",
)


def _is_exchange_system_object(name: str | None) -> bool:
    """True if the object name is an Exchange system/service mailbox (noise)."""
    if not name:
        return False
    return name.upper().lstrip().startswith(_EXCHANGE_NOISE_PREFIXES)


def set_show_tier_zero_actors(show: bool) -> None:
    """Show (True) or hide (False, default) low-signal findings: Tier-Zero
    principals acting, and ACL noise targeting Exchange system objects."""
    global _HIDE_TIER_ZERO_ACTORS
    _HIDE_TIER_ZERO_ACTORS = not show


def extend_high_value_rids(rids: set[int]) -> None:
    """Add custom RIDs to the high-value target set.

    Useful for marking custom tier-0 groups as high-value without
    modifying source code.
    """
    global HIGH_VALUE_RIDS
    HIGH_VALUE_RIDS = HIGH_VALUE_RIDS | rids


def set_graph_depth_limits(
    shortest_path: int | None = None,
    blast_radius: int | None = None,
) -> None:
    """Override BFS depth limits for shortest-path and blast-radius checks."""
    global SHORTEST_PATH_MAX_DEPTH, BLAST_RADIUS_MAX_DEPTH
    if shortest_path is not None:
        SHORTEST_PATH_MAX_DEPTH = shortest_path
    if blast_radius is not None:
        BLAST_RADIUS_MAX_DEPTH = blast_radius


def load_collection(path: str | Path) -> dict:
    """Load and validate a collection JSON file.

    Raises ``ValueError`` if required top-level keys are missing.
    """
    with open(path) as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError(f"Collection file must contain a JSON object, got {type(data).__name__}")
    missing = [k for k in ("meta", "objects", "sid_map") if k not in data]
    if missing:
        raise ValueError(
            f"Collection file is missing required key(s): {', '.join(missing)}. "
            "Ensure the file was produced by 'lazyhound collect'."
        )
    if not isinstance(data["objects"], list):
        raise ValueError("'objects' must be a JSON array")
    if not isinstance(data["sid_map"], dict):
        raise ValueError("'sid_map' must be a JSON object")
    return data


# Path/meta categories are inherently on-path — never pruned.
_PRUNE_KEEP_CATEGORIES = {
    Category.SHORTEST_PATH, Category.BLAST_RADIUS, Category.CROSS_CORRELATION,
}


def _reachable_to_tier_zero(
    objects: list[dict], sid_map: dict[str, str], *,
    sessions=None, local_group_members=None, azure_edges=None, sql_admins=None,
    mssql_edges=None,
    sccm_edges=None,
) -> set[str]:
    """SIDs that can reach any Tier-Zero target — reverse BFS over the full
    attack graph (O(V+E)). Used by ``analyze(prune=True)`` to drop findings
    whose principal leads nowhere. Includes the Tier-Zero targets themselves."""
    graph, _sid_names, _ = _build_attack_graph(
        objects, sid_map=sid_map, sessions=sessions,
        local_group_members=local_group_members, azure_edges=azure_edges,
        sql_admins=sql_admins, mssql_edges=mssql_edges, sccm_edges=sccm_edges)
    obj_class = {o.get("object_sid", ""): (o.get("object_class") or "").lower()
                 for o in objects if o.get("object_sid")}
    hv = _high_value_target_sids(objects, graph, obj_class)
    reverse: dict[str, set[str]] = defaultdict(set)
    for src, edges in graph.items():
        for tgt, _label in edges:
            reverse[tgt].add(src)
    reachable: set[str] = set(hv)
    queue: deque[str] = deque(hv)
    while queue:
        cur = queue.popleft()
        for pred in reverse.get(cur, ()):
            if pred not in reachable:
                reachable.add(pred)
                queue.append(pred)
    return reachable


def prune_findings(findings: list[Finding], reachable: set[str]) -> list[Finding]:
    """Keep only findings whose principal is on a path to Tier Zero (plus the
    path/meta findings, which are inherently on-path)."""
    return [f for f in findings
            if f.category in _PRUNE_KEEP_CATEGORIES
            or not f.principal_sid
            or f.principal_sid in reachable]


def aggregate_findings(findings: list[Finding], slugs: set[str]) -> list[Finding]:
    """Collapse findings in the given finding-category slugs by
    (principal, rights, target-class) into one finding with a count + sample.
    Findings in other categories pass through unchanged."""
    slugs = {s.lower() for s in slugs}
    if not slugs:
        return findings
    passthrough: list[Finding] = []
    groups: dict[tuple, list[Finding]] = {}
    for f in findings:
        if f.category.slug not in slugs:
            passthrough.append(f)
            continue
        key = (f.principal_sid, f.category, tuple(sorted(f.rights)), f.target_class)
        groups.setdefault(key, []).append(f)
    out = list(passthrough)
    for (psid, cat, rights, tclass), fs in groups.items():
        if len(fs) == 1:
            out.append(fs[0])
            continue
        rep = fs[0]
        def _sev_rank(f):
            return _SEVERITY_ORDER.index(f.severity) if f.severity in _SEVERITY_ORDER else len(_SEVERITY_ORDER)
        worst = min(fs, key=_sev_rank).severity
        targets = [x.target_name for x in fs if x.target_name]
        sample = ", ".join(targets[:5]) + ("…" if len(targets) > 5 else "")
        rlabel = "/".join(rights) if rights else cat.value
        noun = tclass or "object"
        out.append(Finding(
            category=cat, severity=worst,
            principal_sid=psid, principal_name=rep.principal_name,
            target_dn="", target_name=f"{len(fs)} {noun}s", target_class=tclass,
            description=(f"{rep.principal_name} has {rlabel} on {len(fs)} "
                         f"{noun}(s)" + (f" (e.g. {sample})" if sample else "")),
            rights=list(rights),
            details={"aggregated": True, "count": len(fs), "targets_sample": targets[:25]},
        ))
    return out


def analyze(
    data: dict,
    checks: set[str] | None = None,
    exclude: set[str] | None = None,
    owned: list[str] | None = None,
    categories: set[str] | None = None,
    progress_callback: "Callable[[str, int, int], None] | None" = None,
    aggregate: set[str] | None = None,
    prune: bool = False,
    expand: bool = True,
    expand_cap: int = _DEFAULT_EXPAND_CAP,
    collection_id: str = "",
) -> AnalysisResult:
    """Run attack path checks and return combined results with cross-correlation.

    Args:
        data: Parsed collection JSON.
        checks: If provided, only run these named checks (plus correlation).
        exclude: If provided, skip these named checks.
        owned: List of owned/compromised principal identifiers (names, SIDs,
            or sAMAccountNames). When provided, the blast-radius check runs
            automatically and shortest-path is scoped to owned principals.
        categories: If provided, only run checks in these categories
            (e.g. {"acl", "kerberos", "delegation"}).
        aggregate: Finding-category slugs (e.g. {"acl_abuse", "dcsync"}) to
            collapse — many per-object findings become one per
            (principal, right, target-class) with a count + sample. Opt-in;
            other categories are untouched.
        prune: When True, drop findings whose principal cannot reach a
            Tier-Zero target (keeps only the reachable subgraph). Opt-in.
        expand: When True (default), explode each group-held finding into a
            finding per transitive member. Set False (--noexpand) to skip that
            phase entirely — attack paths are unaffected (they come from the
            graph BFS, not expansion), only the per-member effective findings
            are omitted. The biggest single cost at large scale.
        expand_cap: Projected effective-finding count above which expansion
            rolls up to per-(member, right, class) counts (default 250k). 0
            disables rollup (force per-member). When ``prune`` is set,
            expansion input is first restricted to the Tier-Zero-reachable set.
    """
    sid_map = dict(data.get("sid_map", {}))  # copy so we don't mutate input
    meta = data.get("meta", {})
    domain = meta.get("domain", "unknown")
    source = meta.get("dc", "unknown")
    objects = data.get("objects", [])

    # Network collection data (sessions and local group memberships)
    sessions = data.get("sessions")
    local_group_members = data.get("local_group_members")
    azure_edges = data.get("azure_edges")
    sql_admins = data.get("sql_admins")
    mssql_edges = data.get("mssql_edges")
    sccm_edges = data.get("sccm_edges")

    # Supplement sid_map with names from all collected objects so that
    # trustee SIDs referencing collected principals always resolve.
    for obj in objects:
        sid = obj.get("object_sid")
        name = obj.get("name") or obj.get("dn", "")
        if sid and name and sid not in sid_map:
            sid_map[sid] = name

    # Resolve owned identifiers to SIDs
    owned_sids: set[str] = set()
    if owned:
        owned_sids = _resolve_owned_sids(owned, objects, sid_map)

    result = AnalysisResult(
        domain=domain, source_file=source, collection_id=collection_id,
        owned_sids=owned_sids, total_objects=len(objects),
    )

    active = get_active_checks(checks, exclude, categories=categories)

    # If --owned is provided, ensure blast-radius runs — but only when
    # running the full suite (no category filter) or the 'paths' category.
    if owned_sids:
        if categories is None or "paths" in categories:
            active_names = {c.name for c in active}
            if "blast-radius" not in active_names:
                for c in _CHECK_REGISTRY:
                    if c.name == "blast-radius":
                        active.insert(-1, c)  # before correlation
                        break
        else:
            import sys
            active_cat_names = {c.name for c in active if not c.is_meta}
            _OWNED_RELEVANT = {"blast-radius", "shortest-path", "acl", "paths"}
            if not (active_cat_names & _OWNED_RELEVANT):
                print(
                    f"Warning: --owned has no effect on category "
                    f"{', '.join(sorted(categories))}; blast-radius "
                    f"only runs with 'paths' or the full analysis.",
                    file=sys.stderr,
                )

    # Checks that need the full data dict (hybrid/azure checks)
    _HYBRID_CHECKS = {"hybrid-sync", "azure-globaladmin", "azure-app-abuse",
                      "azure-graph-approles",
                      "azure-managed-identity", "azure-dynamic-group",
                      "azure-conditional-access", "azure-admin-units",
                      "azure-execute-command", "azure-keyvault-dataplane",
                      "mssql-sqladmin", "mssql", "sccm"}

    # Run object-level checks first
    non_meta = [c for c in active if not c.is_meta]
    meta_checks = [c for c in active if c.is_meta]
    total_checks = len(non_meta) + len(meta_checks)
    completed = 0

    for check in non_meta:
        if progress_callback:
            progress_callback(check.name, completed, total_checks)
        if check.name == "blast-radius":
            result.findings.extend(
                check.func(
                    objects, sid_map, domain, owned_sids=owned_sids,
                    sessions=sessions, local_group_members=local_group_members,
                    azure_edges=azure_edges, sql_admins=sql_admins,
                    mssql_edges=mssql_edges,
                    sccm_edges=sccm_edges,
                )
            )
        elif check.name == "sessions":
            result.findings.extend(
                check.func(objects, sid_map, domain, sessions=sessions)
            )
        elif check.name == "local-access":
            result.findings.extend(
                check.func(objects, sid_map, domain, local_group_members=local_group_members)
            )
        elif check.name == "ntlm-relay":
            result.findings.extend(
                check.func(objects, sid_map, domain, local_group_members=local_group_members)
            )
        elif check.name == "shortest-path":
            result.findings.extend(
                check.func(
                    objects, sid_map, domain,
                    sessions=sessions, local_group_members=local_group_members,
                    azure_edges=azure_edges, sql_admins=sql_admins,
                    mssql_edges=mssql_edges,
                    sccm_edges=sccm_edges,
                )
            )
        elif check.name in _HYBRID_CHECKS:
            result.findings.extend(
                check.func(objects, sid_map, domain, _full_data=data)
            )
        elif check.name == "acl":
            # --aggregate acl_abuse rolls up inline (bounded peak memory).
            result.findings.extend(
                check.func(objects, sid_map, domain, aggregate=aggregate)
            )
        else:
            result.findings.extend(check.func(objects, sid_map, domain))
        completed += 1

    # A group that holds a dangerous right grants it to its transitive members.
    # Surface those effective holders as their own findings (with the membership
    # path) across every actor category — before suppression, so a member via a
    # Tier-Zero group is hidden by default and a member via a custom group shows.
    # A category being aggregated is being deliberately rolled up; re-exploding
    # it into per-member findings contradicts that (and is the dominant cost at
    # scale), so those categories are skipped from expansion.
    # When pruning, restrict to the Tier-Zero-reachable subgraph BEFORE
    # expanding, so only holder groups that actually reach Tier Zero explode
    # into members (the expensive part). The reachable set is reused for a
    # cheap post-meta filter below (no second BFS).
    reachable: set[str] | None = None
    if prune:
        if progress_callback:
            progress_callback("prune (reachability)", completed, total_checks)
        reachable = _reachable_to_tier_zero(
            objects, sid_map, sessions=sessions,
            local_group_members=local_group_members, azure_edges=azure_edges,
            sql_admins=sql_admins, mssql_edges=mssql_edges, sccm_edges=sccm_edges)
        result.findings = prune_findings(result.findings, reachable)

    if expand:
        if progress_callback:
            progress_callback("expand group members", completed, total_checks)
        _exp_stats: dict = {}
        result.findings.extend(_expand_actor_findings(
            result.findings, objects, sid_map, domain,
            skip_slugs=aggregate, cap=expand_cap, stats=_exp_stats))
        result.expansion_rolled_up = _exp_stats.get("rolled_up", False)
        result.expansion_projected = _exp_stats.get("projected", 0)
        result.expansion_cap = _exp_stats.get("cap", expand_cap)

    # Suppress low-signal findings (default), before correlation so compound
    # risks don't re-introduce the noise:
    #   - actor (trustee/owner) is already Tier Zero, or
    #   - an ACL-family finding targets an Exchange system object.
    if _HIDE_TIER_ZERO_ACTORS:
        def _is_noise(f: Finding) -> bool:
            if f.category not in _ACTOR_CATEGORIES:
                return False
            if _is_high_value(f.principal_sid) or _is_exchange_system_object(f.target_name):
                return True
            # An effective-via-membership finding (e.g. DCSync inherited through a
            # group) is noise when the GROUP it comes through is itself Tier Zero
            # — a Domain Admin "having" DCSync isn't an escalation. Members via a
            # non-Tier-Zero custom group (the high-signal case) are kept.
            if f.details.get("effective") and _is_high_value(f.details.get("via_group_sid", "")):
                return True
            return False

        kept = [f for f in result.findings if not _is_noise(f)]
        result.tier_zero_suppressed = len(result.findings) - len(kept)
        result.findings = kept

    # Then run meta checks (correlation operates on existing findings)
    for check in meta_checks:
        if progress_callback:
            progress_callback(check.name, completed, total_checks)
        result.findings.extend(check.func(result.findings))
        completed += 1

    # Opt-in scale controls (default off — behaviour is unchanged without them).
    # prune first (drop principals that lead nowhere), then aggregate the rest.
    if prune and reachable is not None:
        # Cheap post-filter: drop any meta/correlation finding whose principal
        # is off-path. Expanded members are reachable by construction.
        result.findings = prune_findings(result.findings, reachable)
    if aggregate:
        result.findings = aggregate_findings(result.findings, aggregate)

    if progress_callback:
        progress_callback("done", total_checks, total_checks)

    return result


def analyze_write_dacl(data: dict) -> AnalysisResult:
    """Legacy API: run full analysis (backward compatible).

    The original function only checked WriteDACL. The new version runs all
    checks. Callers that only want ACL findings can filter by category.
    """
    return analyze(data)
