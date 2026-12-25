"""Entra ID posture/hygiene checks (collection-backed).

These checks read the loaded collection via ScanContext's Entra accessors and
make no network calls. They complement the azure-* *analyze* checks (which find
attack paths) by reporting posture/hygiene with remediation and scoring. Each
check no-ops (returns []) when the collection has no Entra data.
"""

from __future__ import annotations

from .registry import register_check
from lazyhound.finder.finder_models import (
    CheckCategory, Finding, MitreAttack, Remediation, Severity,
)

# Thresholds (named constants; tune in one place).
_MAX_STANDING_GA = 5       # recommended standing Global Administrators ceiling
_MIN_GA = 2                # at least two (break-glass) standing GAs
_MAX_CRED_DAYS = 730       # app/SP credential lifetime beyond this is "long-lived"


def _privileged_principal_ids(ctx) -> set[str]:
    """Principal ids holding any high-value Entra directory role (active or PIM)."""
    ids: set[str] = set()
    for r in ctx.get_entra_role_assignments(high_value_only=True):
        ids.add(r["principal_id"])
    for r in ctx.get_entra_pim_eligible(high_value_only=True):
        ids.add(r["principal_id"])
    return ids


# ── entra_priv_001: standing (permanent) privileged role assignments ─────────


@register_check(
    check_id="entra_priv_001",
    name="Standing Privileged Role Assignments",
    category=CheckCategory.ENTRA_PRIVILEGE,
    description="High-value Entra roles held via permanent assignment rather than PIM-eligible",
    protocols=["entra"],
    tags=["privilege_escalation", "entra", "pim"],
)
def check_standing_roles(ctx) -> list[Finding]:
    active = ctx.get_entra_role_assignments(high_value_only=True)
    if not active:
        return []
    # A principal eligible for the same role is PIM-governed: their active edge is
    # an activation, not a standing grant. Key on (principal, role identity).
    # Key on role identity, not scope: directory-role edges carry the role in
    # roleName and set target_id/scope to the directoryScopeId ("/", tenant-wide),
    # so keying on scope would let eligibility for ANY role suppress every standing
    # role a principal holds.
    eligible = {(r["principal_id"], r["role_name"]) for r in ctx.get_entra_pim_eligible()}
    standing = [r for r in active if (r["principal_id"], r["role_name"]) not in eligible]
    if not standing:
        return []
    affected = sorted({r["principal_name"] or r["principal_id"] for r in standing})
    roles = sorted({r["role_name"] for r in standing})
    return [Finding(
        title=f"Standing privileged role assignments ({len(standing)})",
        description=(
            f"{len(standing)} high-value Entra role assignment(s) are permanent "
            f"(not PIM-eligible): roles {', '.join(roles)}. Standing admin access "
            "widens the window for compromise; privileged roles should be just-in-time."
        ),
        severity=Severity.HIGH,
        category=CheckCategory.ENTRA_PRIVILEGE,
        check_id="entra_priv_001",
        affected_objects=affected,
        details={"roles": roles, "count": len(standing)},
        mitre=MitreAttack("T1098.003", "Additional Cloud Roles", "Persistence",
                          url="https://attack.mitre.org/techniques/T1098/003/"),
        remediation=Remediation(
            "Convert standing privileged role assignments to PIM-eligible (just-in-time) "
            "with approval and time-bound activation.",
            reference_url="https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-configure",
        ),
    )]


# ── entra_priv_002: Global Administrator count out of range ──────────────────


@register_check(
    check_id="entra_priv_002",
    name="Global Administrator Count",
    category=CheckCategory.ENTRA_PRIVILEGE,
    description="Too many standing Global Administrators, or too few break-glass accounts",
    protocols=["entra"],
    tags=["privilege_escalation", "entra"],
)
def check_global_admin_count(ctx) -> list[Finding]:
    gas = {r["principal_id"] for r in ctx.get_entra_role_assignments()
           if r["role_name"] == "Global Administrator"}
    n = len(gas)
    if n == 0:
        return []
    if n > _MAX_STANDING_GA:
        desc = (f"{n} standing Global Administrators — Microsoft recommends keeping "
                f"this to {_MAX_STANDING_GA} or fewer.")
    elif n < _MIN_GA:
        desc = (f"Only {n} standing Global Administrator — keep at least {_MIN_GA} "
                "(break-glass) to avoid lockout.")
    else:
        return []
    return [Finding(
        title=f"Global Administrator count out of recommended range ({n})",
        description=desc,
        severity=Severity.MEDIUM,
        category=CheckCategory.ENTRA_PRIVILEGE,
        check_id="entra_priv_002",
        affected_objects=sorted(gas),
        details={"global_admin_count": n},
        remediation=Remediation(
            "Keep 2-5 Global Administrators; delegate with least-privilege roles and PIM.",
            reference_url="https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices",
        ),
    )]


# ── entra_priv_003: privileged roles held by guest/external users ────────────


@register_check(
    check_id="entra_priv_003",
    name="Privileged Roles Held by Guests",
    category=CheckCategory.ENTRA_PRIVILEGE,
    description="Guest/external users holding high-value Entra directory roles",
    protocols=["entra"],
    tags=["privilege_escalation", "entra", "guest"],
)
def check_privileged_guests(ctx) -> list[Finding]:
    guest_ids = {u.get("object_sid") for u in ctx.get_entra_users()
                 if str((u.get("properties") or {}).get("userType", "")).lower() == "guest"}
    if not guest_ids:
        return []
    priv = _privileged_principal_ids(ctx)
    offenders = sorted(guest_ids & priv)
    if not offenders:
        return []
    return [Finding(
        title=f"Privileged roles held by guest users ({len(offenders)})",
        description=(
            f"{len(offenders)} guest/external user(s) hold a high-value Entra directory "
            "role. External identities with privileged access are a common takeover path."
        ),
        severity=Severity.HIGH,
        category=CheckCategory.ENTRA_PRIVILEGE,
        check_id="entra_priv_003",
        affected_objects=offenders,
        details={"count": len(offenders)},
        mitre=MitreAttack("T1098.003", "Additional Cloud Roles", "Persistence",
                          url="https://attack.mitre.org/techniques/T1098/003/"),
        remediation=Remediation(
            "Remove privileged roles from guest accounts; if unavoidable, require PIM, "
            "Conditional Access, and regular access reviews for external identities.",
            reference_url="https://learn.microsoft.com/entra/identity/users/users-restrict-guest-permissions",
        ),
    )]


# ── entra_apps: service-principal / app-registration hygiene ─────────────────

def _tenant_id(ctx) -> str:
    t = ctx.get_entra_tenant()
    if not t:
        return ""
    return t.get("object_sid") or (t.get("properties") or {}).get("id") or ""


def _tenant_application_sps(ctx) -> list[dict]:
    """SPs that are tenant-owned application SPs — excludes managed identities and
    first-party/Microsoft SPs (which legitimately lack owners / managed creds)."""
    tid = _tenant_id(ctx)
    out = []
    for sp in ctx.get_entra_service_principals():
        props = sp.get("properties") or {}
        if props.get("servicePrincipalType") == "ManagedIdentity":
            continue
        owner_org = props.get("appOwnerOrganizationId")
        if tid and owner_org and owner_org != tid:
            continue  # first-party / other-tenant SP
        out.append(sp)
    return out


def _import_datetime():
    from datetime import datetime, timezone
    return datetime, timezone


def _parse_graph_dt(value):
    """Parse a Graph timestamp to a tz-aware UTC datetime, or None if unparseable.

    Graph normally returns 'Z'-suffixed UTC, but a naive value (no 'Z'/offset) must
    not later raise TypeError on naive-vs-aware subtraction: coerce naive to UTC.
    """
    datetime, timezone = _import_datetime()
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _cred_is_long_lived(cred: dict) -> bool:
    """True if a credential never expires or expires more than _MAX_CRED_DAYS out."""
    end = cred.get("endDateTime")
    if not end:
        return True  # no expiry
    datetime, timezone = _import_datetime()
    dt = _parse_graph_dt(end)
    if dt is None:
        return False
    delta = dt - datetime.now(timezone.utc)
    return delta.days > _MAX_CRED_DAYS


def _has_long_lived_cred(props: dict) -> bool:
    for field in ("passwordCredentials", "keyCredentials"):
        for cred in (props.get(field) or []):
            if _cred_is_long_lived(cred):
                return True
    return False


@register_check(
    check_id="entra_app_001",
    name="Long-Lived or Non-Expiring App Credentials",
    category=CheckCategory.ENTRA_APPS,
    description="App registrations / service principals with non-expiring or very long-lived secrets or certificates",
    protocols=["entra"],
    tags=["credential_access", "entra"],
)
def check_long_lived_credentials(ctx) -> list[Finding]:
    offenders: list[str] = []
    # Tenant application SPs (filtered) + app registrations (always tenant-owned).
    for sp in _tenant_application_sps(ctx):
        if _has_long_lived_cred(sp.get("properties") or {}):
            offenders.append(sp.get("object_sid") or sp.get("name", "?"))
    for app in ctx.get_entra_apps():
        if _has_long_lived_cred(app.get("properties") or {}):
            offenders.append(app.get("object_sid") or app.get("name", "?"))
    offenders = sorted(set(offenders))
    if not offenders:
        return []
    return [Finding(
        title=f"Long-lived or non-expiring app credentials ({len(offenders)})",
        description=(
            f"{len(offenders)} application(s)/service principal(s) have a secret or "
            f"certificate that never expires or is valid for more than {_MAX_CRED_DAYS} "
            "days. Long-lived credentials are prime targets for theft and replay."
        ),
        severity=Severity.HIGH,
        category=CheckCategory.ENTRA_APPS,
        check_id="entra_app_001",
        affected_objects=offenders,
        details={"count": len(offenders), "max_days": _MAX_CRED_DAYS},
        mitre=MitreAttack("T1552.004", "Private Keys", "Credential Access",
                          url="https://attack.mitre.org/techniques/T1552/004/"),
        remediation=Remediation(
            "Rotate to short-lived credentials; prefer workload identity federation or "
            "managed identities over long-lived secrets/certs.",
            reference_url="https://learn.microsoft.com/entra/workload-id/workload-identity-federation",
        ),
    )]


@register_check(
    check_id="entra_app_002",
    name="Service Principals Without an Owner",
    category=CheckCategory.ENTRA_APPS,
    description="Tenant application service principals with no assigned owner",
    protocols=["entra"],
    tags=["access_control", "entra"],
)
def check_unowned_service_principals(ctx) -> list[Finding]:
    owned = ctx.get_entra_owned_ids()
    offenders = sorted({sp.get("object_sid") or sp.get("name", "?")
                        for sp in _tenant_application_sps(ctx)
                        if (sp.get("object_sid") or sp.get("name")) not in owned})
    if not offenders:
        return []
    return [Finding(
        title=f"Service principals without an owner ({len(offenders)})",
        description=(
            f"{len(offenders)} tenant application service principal(s) have no assigned "
            "owner. Unowned SPs lack accountability and are easy to overlook when stale "
            "or over-privileged."
        ),
        severity=Severity.MEDIUM,
        category=CheckCategory.ENTRA_APPS,
        check_id="entra_app_002",
        affected_objects=offenders,
        details={"count": len(offenders)},
        remediation=Remediation(
            "Assign an accountable owner to each application service principal; review and "
            "remove unused ones.",
            reference_url="https://learn.microsoft.com/entra/identity/enterprise-apps/assign-app-owners",
        ),
    )]


@register_check(
    check_id="entra_app_003",
    name="High-Risk Microsoft Graph App-Roles",
    category=CheckCategory.ENTRA_APPS,
    description="Service principals holding Microsoft Graph application permissions that enable tenant takeover",
    protocols=["entra"],
    tags=["privilege_escalation", "credential_access", "entra"],
)
def check_graph_approle_escalation(ctx) -> list[Finding]:
    from lazyhound.finder.utils_pkg.azure_ingestor import classify_graph_approle
    edges = (ctx.collection or {}).get("azure_edges", []) or []
    holders: dict[str, set[str]] = {}
    for e in edges:
        if e.get("edge_type") != "AZAppRoleAssignment":
            continue
        src = e.get("source_id", "")
        if not src:
            continue
        info = classify_graph_approle((e.get("properties") or {}).get("appRoleId", ""))
        if info:
            holders.setdefault(src, set()).add(info["permission"])
    if not holders:
        return []
    offenders = sorted(holders)
    perms = sorted({p for ps in holders.values() for p in ps})
    return [Finding(
        title=f"Service principals with high-risk Microsoft Graph app-roles ({len(offenders)})",
        description=(
            f"{len(offenders)} service principal(s) hold Microsoft Graph application "
            f"permission(s) that enable tenant takeover: {', '.join(perms)}. A compromised "
            "holder (leaked secret, owned app, supply chain) can self-grant Global "
            "Administrator or add credentials to a privileged app and authenticate as it."
        ),
        severity=Severity.CRITICAL,
        category=CheckCategory.ENTRA_APPS,
        check_id="entra_app_003",
        affected_objects=offenders,
        details={"count": len(offenders), "permissions": perms},
        mitre=MitreAttack("T1098.003", "Additional Cloud Roles", "Privilege Escalation",
                          url="https://attack.mitre.org/techniques/T1098/003/"),
        remediation=Remediation(
            "Remove these Microsoft Graph application permissions or scope them to least "
            "privilege; require admin consent for high-risk Graph permissions and review "
            "existing app grants.",
            reference_url="https://learn.microsoft.com/entra/identity/enterprise-apps/manage-application-permissions",
        ),
    )]


# ── entra_hygiene: disabled/dormant privileged account hygiene ───────────────

_DORMANT_DAYS = 90


def _privileged_users(ctx) -> list[dict]:
    """User objects whose id holds a high-value role."""
    priv = _privileged_principal_ids(ctx)
    return [u for u in ctx.get_entra_users() if u.get("object_sid") in priv]


@register_check(
    check_id="entra_hygiene_001",
    name="Disabled Accounts Holding Privileged Roles",
    category=CheckCategory.ENTRA_HYGIENE,
    description="Accounts with accountEnabled=false that still hold high-value Entra roles",
    protocols=["entra"],
    tags=["access_control", "entra"],
)
def check_disabled_privileged(ctx) -> list[Finding]:
    offenders = sorted({u.get("object_sid") or u.get("name", "?")
                        for u in _privileged_users(ctx)
                        if (u.get("properties") or {}).get("accountEnabled") is False})
    if not offenders:
        return []
    return [Finding(
        title=f"Disabled accounts still holding privileged roles ({len(offenders)})",
        description=(
            f"{len(offenders)} disabled account(s) still hold a high-value Entra directory "
            "role. A disabled account can be re-enabled and inherit its standing privilege."
        ),
        severity=Severity.MEDIUM,
        category=CheckCategory.ENTRA_HYGIENE,
        check_id="entra_hygiene_001",
        affected_objects=offenders,
        details={"count": len(offenders)},
        remediation=Remediation(
            "Remove privileged role assignments from disabled accounts; delete or review "
            "accounts no longer in use.",
            reference_url="https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices",
        ),
    )]


@register_check(
    check_id="entra_hygiene_002",
    name="Dormant Privileged Accounts",
    category=CheckCategory.ENTRA_HYGIENE,
    description="Privileged accounts with no recent interactive sign-in",
    protocols=["entra"],
    tags=["account_hygiene", "entra"],
)
def check_dormant_privileged(ctx) -> list[Finding]:
    priv_users = _privileged_users(ctx)
    if not priv_users:
        return []
    # signInActivity is premium/AuditLog.Read.All-gated. If no privileged user
    # carries it, the data is unavailable — emit an INFO note and flag no one
    # (never a false "dormant" on missing data).
    have_signin = [u for u in priv_users
                   if (u.get("properties") or {}).get("signInActivity")]
    if not have_signin:
        return [Finding(
            title="Dormant privileged account check unavailable",
            description=(
                "Sign-in activity was not collected (requires AuditLog.Read.All and an "
                "Entra ID P1/P2 licence), so dormant privileged accounts cannot be assessed."
            ),
            severity=Severity.INFO,
            category=CheckCategory.ENTRA_HYGIENE,
            check_id="entra_hygiene_002",
            affected_objects=[],
            details={"reason": "signInActivity unavailable"},
        )]

    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    offenders: list[str] = []
    for u in have_signin:
        sia = (u.get("properties") or {}).get("signInActivity") or {}
        last = sia.get("lastSignInDateTime")
        name = u.get("object_sid") or u.get("name", "?")
        if not last:
            offenders.append(name)  # signInActivity present but never signed in
            continue
        dt = _parse_graph_dt(last)
        if dt is None:
            continue
        if (now - dt).days > _DORMANT_DAYS:
            offenders.append(name)
    offenders = sorted(set(offenders))
    if not offenders:
        return []
    return [Finding(
        title=f"Dormant privileged accounts ({len(offenders)})",
        description=(
            f"{len(offenders)} privileged account(s) have not signed in for more than "
            f"{_DORMANT_DAYS} days (or never). Dormant privileged accounts are prime "
            "targets and should be reviewed or removed."
        ),
        severity=Severity.MEDIUM,
        category=CheckCategory.ENTRA_HYGIENE,
        check_id="entra_hygiene_002",
        affected_objects=offenders,
        details={"count": len(offenders), "dormant_days": _DORMANT_DAYS},
        remediation=Remediation(
            "Review dormant privileged accounts; remove standing roles or disable/delete "
            "accounts no longer needed.",
            reference_url="https://learn.microsoft.com/entra/id-governance/access-reviews-overview",
        ),
    )]
