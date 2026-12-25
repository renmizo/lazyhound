"""GPO application closure — which principals a GPO actually applies to.

Resolves, for each GPO, the set of computers and users it applies to, from
already-collected data: the OU link chain (``gPLink`` up each principal's
container ancestry) narrowed by **Apply Group Policy** security filtering
(the GPO's DACL). This is what turns "an attacker controls a GPO" into "the
attacker gets code execution on *these* machines" — and, decisively, whether
a Domain Controller is in scope.

Documented approximations (inputs not collected): block inheritance
(``gPOptions``) and WMI filters (``gPCWQLFilter``) are not modelled, and sites
are not considered. These only ever *widen* the set, so a real DC-in-scope
case is never hidden. The enforced link bit is captured but inert without
block inheritance; the disabled link bit is honored.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..security import GUID_APPLY_GROUP_POLICY, UAC

_GPLINK_RE = re.compile(r"\[LDAP://([^;]+);(\d+)\]", re.IGNORECASE)
_EVERYONE = "S-1-1-0"
_AUTH_USERS = "S-1-5-11"
_DC_PRIMARY_GROUP = 516  # Domain Controllers


@dataclass
class GpoScope:
    affected_computers: set[str] = field(default_factory=set)
    affected_users: set[str] = field(default_factory=set)
    dc_sids: set[str] = field(default_factory=set)
    linked_ous: list[str] = field(default_factory=list)
    filtered: bool = False  # True when Apply-GP filtering narrowed below scope-all


def _ancestor_dns(dn: str) -> list[str]:
    """Container DNs above *dn*, immediate parent first, lowercased."""
    out: list[str] = []
    rest = dn
    while "," in rest:
        rest = rest.split(",", 1)[1]
        out.append(rest.lower())
    return out


def _transitive_groups(member_of: dict[str, set[str]], sid: str) -> set[str]:
    seen: set[str] = set()
    stack = [sid]
    while stack:
        cur = stack.pop()
        for grp in member_of.get(cur, ()):
            if grp not in seen:
                seen.add(grp)
                stack.append(grp)
    return seen


def _is_dc(obj: dict) -> bool:
    props = obj.get("properties", {}) or {}
    uac = props.get("userAccountControl", 0)
    try:
        uac = int(uac)
    except (ValueError, TypeError):
        uac = 0
    if uac & UAC.SERVER_TRUST:
        return True
    try:
        return int(props.get("primaryGroupID", 0)) == _DC_PRIMARY_GROUP
    except (ValueError, TypeError):
        return False


def _apply_gp_sets(dacl: list[dict]) -> tuple[set[str], set[str], bool]:
    """Return (allow, deny, has_ace): trustee SIDs granted/denied the Apply
    Group Policy extended right, and whether any such ACE was present."""
    allow: set[str] = set()
    deny: set[str] = set()
    has_ace = False
    for ace in dacl or []:
        if (ace.get("object_type") or "").lower() != GUID_APPLY_GROUP_POLICY:
            continue
        sid = ace.get("trustee_sid", "")
        if not sid:
            continue
        atype = ace.get("ace_type", "")
        if "ALLOWED" in atype:
            has_ace = True
            allow.add(sid)
        elif "DENIED" in atype:
            has_ace = True
            deny.add(sid)
    return allow, deny, has_ace


def compute_gpo_closure(
    objects: list[dict], member_of: dict[str, set[str]],
) -> dict[str, GpoScope]:
    """Map lowercased GPO DN -> GpoScope of the principals it applies to."""
    # GPOs by DN; links keyed by container DN.
    gpos: dict[str, dict] = {}
    links: dict[str, list[tuple[str, bool]]] = {}  # container_dn -> [(gpo_dn, enforced)]
    for obj in objects:
        dn = (obj.get("dn") or "").lower()
        if obj.get("object_class") == "gpo" and dn:
            gpos[dn] = obj
        gplink = (obj.get("properties", {}) or {}).get("gPLink", "")
        if gplink and dn:
            for m in _GPLINK_RE.finditer(str(gplink)):
                flags = int(m.group(2))
                if flags & 1:  # bit 0 = link disabled
                    continue
                links.setdefault(dn, []).append((m.group(1).lower(), bool(flags & 2)))

    if not links:
        return {}

    # Precompute each GPO's Apply-GP allow/deny sets.
    gpo_filter: dict[str, tuple[set[str], set[str], bool]] = {
        gdn: _apply_gp_sets(g.get("dacl", [])) for gdn, g in gpos.items()
    }

    scopes: dict[str, GpoScope] = {gdn: GpoScope() for gdn in gpos}
    # filtered = a real Apply-Group-Policy ACE was read for this GPO (the
    # affected set reflects the DACL), as opposed to the scope-all fallback.
    for gdn, (_allow, _deny, has_ace) in gpo_filter.items():
        scopes[gdn].filtered = has_ace
    # Track which OUs link each GPO (for the finding's secondary detail).
    for cdn, linked in links.items():
        for gdn, _enforced in linked:
            if gdn in scopes and cdn not in scopes[gdn].linked_ous:
                scopes[gdn].linked_ous.append(cdn)

    for obj in objects:
        cls = obj.get("object_class")
        if cls not in ("computer", "user"):
            continue
        sid = obj.get("object_sid")
        dn = obj.get("dn")
        if not sid or not dn:
            continue

        # GPOs in scope = those linked on any ancestor container.
        in_scope: list[str] = []
        for anc in _ancestor_dns(dn):
            for gdn, _enforced in links.get(anc, ()):
                if gdn not in in_scope:
                    in_scope.append(gdn)
        if not in_scope:
            continue

        # Principal's identity set for security filtering.
        dom_sid = sid.rsplit("-", 1)[0]
        principal_set = {sid, _EVERYONE, _AUTH_USERS}
        principal_set |= _transitive_groups(member_of, sid)
        if cls == "computer":
            principal_set.add(f"{dom_sid}-515")  # Domain Computers
        else:
            principal_set.add(f"{dom_sid}-513")  # Domain Users
        # DC = UAC SERVER_TRUST / primaryGroupID 516, OR membership in the
        # Domain Controllers group (catches a writable DC whose UAC wasn't
        # collected). RODCs (pgid 521) are intentionally not elevated — an
        # RODC in GPO scope is not full domain compromise.
        is_dc = cls == "computer" and (
            _is_dc(obj) or f"{dom_sid}-516" in principal_set)

        for gdn in in_scope:
            scope = scopes.get(gdn)
            if scope is None:
                continue
            allow, deny, has_ace = gpo_filter.get(gdn, (set(), set(), False))
            if has_ace:
                applies = bool(allow & principal_set) and not (deny & principal_set)
            else:
                applies = True  # no Apply-GP ACE readable → scope-all fallback
            if not applies:
                continue
            if cls == "computer":
                scope.affected_computers.add(sid)
                if is_dc:
                    scope.dc_sids.add(sid)
            else:
                scope.affected_users.add(sid)

    return scopes
