"""Native Entra (Microsoft Graph) collection.

Authenticates with a bearer token (see azure_auth) and pulls Entra objects and
relationships, emitting them as AzureHound-format ``{kind, data}`` entries — the
exact shape lazyhound's AzureHoundIngestor already parses. This is the live
equivalent of ``collect azure <file>`` import: it actively connects to Graph and
pulls a collection.

Vertical slice (service-principal auth): tenant, users, groups + memberships,
service principals, and Entra directory-role assignments. AzureRM (subscriptions
/ VMs / Key Vaults) and the remaining object/edge types layer on as later work.
"""
from __future__ import annotations

import logging
import re

import requests

logger = logging.getLogger(__name__)

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
ARM_BASE = "https://management.azure.com"
_ARM_DEFAULT_API = "2022-04-01"
_TIMEOUT = 60


class AzureCollectError(Exception):
    """Raised when a Graph request fails."""


class GraphClient:
    """Minimal paginating Microsoft Graph client."""

    def __init__(self, token: str, session=None, base: str = GRAPH_BASE):
        self.token = token
        self.sess = session or requests
        self.base = base

    def get_all(self, path: str, params: dict | None = None) -> list[dict]:
        """GET a Graph collection, following ``@odata.nextLink`` to the end."""
        url = path if path.startswith("http") else f"{self.base}/{path}"
        headers = {"Authorization": f"Bearer {self.token}",
                   "ConsistencyLevel": "eventual"}
        out: list[dict] = []
        while url:
            resp = self.sess.get(url, headers=headers, params=params,
                                 timeout=_TIMEOUT)
            params = None  # only the first request carries query params
            if resp.status_code != 200:
                body = _safe_json(resp)
                err = body.get("error", {})
                msg = err.get("message", f"HTTP {resp.status_code}") \
                    if isinstance(err, dict) else str(err)
                raise AzureCollectError(f"Graph {url}: {msg}")
            body = resp.json()
            out.extend(body.get("value", []))
            url = body.get("@odata.nextLink")
        return out


class ArmClient:
    """Minimal paginating Azure Resource Manager client (management.azure.com).

    Mirrors GraphClient, but injects an ``api-version`` query param (required by
    ARM) and follows the ARM ``nextLink`` (not ``@odata.nextLink``)."""

    def __init__(self, token: str, session=None, base: str = ARM_BASE):
        self.token = token
        self.sess = session or requests
        self.base = base

    def get_all(self, path: str, params: dict | None = None,
                api_version: str = _ARM_DEFAULT_API) -> list[dict]:
        """GET an ARM collection, following ``nextLink`` to the end. The first
        request carries ``api-version`` + any ``params``; the nextLink already
        embeds its own query string."""
        url = path if path.startswith("http") else f"{self.base}/{path}"
        headers = {"Authorization": f"Bearer {self.token}"}
        query = dict(params or {})
        query["api-version"] = api_version
        out: list[dict] = []
        while url:
            resp = self.sess.get(url, headers=headers, params=query,
                                 timeout=_TIMEOUT)
            query = None  # only the first request carries query params
            if resp.status_code != 200:
                body = _safe_json(resp)
                err = body.get("error", {})
                msg = err.get("message", f"HTTP {resp.status_code}") \
                    if isinstance(err, dict) else str(err)
                raise AzureCollectError(f"ARM {url}: {msg}")
            body = resp.json()
            out.extend(body.get("value", []))
            url = body.get("nextLink")
        return out

    def get_one(self, path: str, params: dict | None = None,
                api_version: str = _ARM_DEFAULT_API) -> dict:
        """GET a single ARM resource (not a ``value`` collection) and return
        the JSON object. Used for the management-group detail/``$expand``."""
        url = path if path.startswith("http") else f"{self.base}/{path}"
        query = dict(params or {})
        query["api-version"] = api_version
        resp = self.sess.get(url, headers={"Authorization": f"Bearer {self.token}"},
                             params=query, timeout=_TIMEOUT)
        if resp.status_code != 200:
            body = _safe_json(resp)
            err = body.get("error", {})
            msg = err.get("message", f"HTTP {resp.status_code}") \
                if isinstance(err, dict) else str(err)
            raise AzureCollectError(f"ARM {url}: {msg}")
        return resp.json()


def _safe_json(resp) -> dict:
    try:
        return resp.json()
    except Exception:  # pragma: no cover - defensive
        return {}


_USER_SELECT_BASE = ("id,displayName,userPrincipalName,accountEnabled,"
                     "onPremisesSyncEnabled,onPremisesSecurityIdentifier,"
                     "userType,createdDateTime")
# signInActivity needs AuditLog.Read.All + an Entra ID P1/P2 licence; requested
# best-effort and dropped (with a warning) if the tenant refuses it.
_USER_SELECT = _USER_SELECT_BASE + ",signInActivity"


def collect_entra(gc: GraphClient) -> list[dict]:
    """Collect the Entra core and return AzureHound-format entries."""
    entries: list[dict] = []

    for org in gc.get_all("organization"):
        entries.append({"kind": "AZTenant", "data": org})

    try:
        users = gc.get_all("users", params={"$select": _USER_SELECT})
    except AzureCollectError as exc:
        logger.warning("User signInActivity not collected (%s); retrying without it "
                       "(dormant-account checks will be unavailable)", exc)
        users = gc.get_all("users", params={"$select": _USER_SELECT_BASE})
    for user in users:
        entries.append({"kind": "AZUser", "data": user})

    for group in gc.get_all("groups"):
        entries.append({"kind": "AZGroup", "data": group})
        members = gc.get_all(f"groups/{group['id']}/members",
                             params={"$select": "id"})
        if members:
            entries.append({"kind": "AZGroupMember", "data": {
                "groupId": group["id"],
                "members": [{"member": {"id": m["id"]}} for m in members
                            if m.get("id")]}})
        owners = gc.get_all(f"groups/{group['id']}/owners",
                            params={"$select": "id"})
        if owners:
            entries.append({"kind": "AZGroupOwner", "data": {
                "groupId": group["id"],
                "owners": [{"owner": {"id": o["id"]}} for o in owners
                           if o.get("id")]}})

    sp_ids: list[str] = []
    for sp in gc.get_all("servicePrincipals"):
        entries.append({"kind": "AZServicePrincipal", "data": sp})
        if sp.get("id"):
            sp_ids.append(sp["id"])
        sp_owners = gc.get_all(f"servicePrincipals/{sp['id']}/owners",
                               params={"$select": "id"})
        if sp_owners:
            entries.append({"kind": "AZServicePrincipalOwner", "data": {
                "servicePrincipalId": sp["id"],
                "owners": [{"owner": {"id": o["id"]}} for o in sp_owners
                           if o.get("id")]}})

    role_assignments = gc.get_all("roleManagement/directory/roleAssignments")
    if role_assignments:
        entries.append({"kind": "AZRoleAssignment", "data": {
            "roleAssignments": [{
                "principalId": r.get("principalId", ""),
                "roleDefinitionId": r.get("roleDefinitionId", ""),
                "directoryScopeId": r.get("directoryScopeId", "/"),
            } for r in role_assignments]}})

    # --- 0.5.5.3 parity: apps, devices, app-role grants, PIM-eligible roles ---
    # Each slice is independent; a missing permission warns and is skipped.
    # NB: in AZAppOwner/AZDeviceOwner the appId/deviceId is the directory OBJECT
    # id (the node id), not the client appId.
    # The list call failing means the whole slice is unavailable (skip it); a
    # single item's owners/grants failing must not abort the rest of the loop.
    try:
        apps = gc.get_all("applications")
    except AzureCollectError as exc:
        logger.warning("Applications not collected (%s)", exc)
        apps = []
    for app in apps:
        entries.append({"kind": "AZApp", "data": app})
        try:
            app_owners = gc.get_all(f"applications/{app['id']}/owners",
                                    params={"$select": "id"})
        except AzureCollectError as exc:
            logger.warning("Owners not collected for application %s (%s)",
                           app.get("id"), exc)
            continue
        if app_owners:
            entries.append({"kind": "AZAppOwner", "data": {
                "appId": app["id"],
                "owners": [{"owner": {"id": o["id"]}} for o in app_owners
                           if o.get("id")]}})

    try:
        devices = gc.get_all("devices", params={"$select": (
            "id,displayName,isManaged,managementType,operatingSystem,"
            "deviceId,trustType")})
    except AzureCollectError as exc:
        logger.warning("Devices not collected (%s)", exc)
        devices = []
    for dev in devices:
        entries.append({"kind": "AZDevice", "data": dev})
        try:
            dev_owners = gc.get_all(f"devices/{dev['id']}/registeredOwners",
                                    params={"$select": "id"})
        except AzureCollectError as exc:
            logger.warning("Owners not collected for device %s (%s)",
                           dev.get("id"), exc)
            continue
        if dev_owners:
            entries.append({"kind": "AZDeviceOwner", "data": {
                "deviceId": dev["id"],
                "owners": [{"owner": {"id": o["id"]}} for o in dev_owners
                           if o.get("id")]}})

    for sp_id in sp_ids:
        try:
            grants = gc.get_all(f"servicePrincipals/{sp_id}/appRoleAssignments")
        except AzureCollectError as exc:
            logger.warning("App-role assignments not collected for SP %s (%s)",
                           sp_id, exc)
            continue
        for a in grants:
            entries.append({"kind": "AZAppRoleAssignment", "data": {
                "principalId": a.get("principalId", sp_id),
                "resourceId": a.get("resourceId", ""),
                "appRoleId": a.get("appRoleId", "")}})

    try:
        pim = gc.get_all("roleManagement/directory/roleEligibilityScheduleInstances")
        if pim:
            entries.append({"kind": "AZRoleEligibilityScheduleInstance", "data": {
                "roleAssignments": [{
                    "principalId": r.get("principalId", ""),
                    "roleDefinitionId": r.get("roleDefinitionId", ""),
                    "directoryScopeId": r.get("directoryScopeId", "/"),
                } for r in pim]}})
    except AzureCollectError as exc:
        logger.warning("PIM-eligible roles not collected (%s)", exc)

    # Conditional Access policies (needs Policy.Read.All) — optional: skip
    # gracefully if the app/user lacks the permission rather than failing the run.
    try:
        for pol in gc.get_all("identity/conditionalAccess/policies"):
            entries.append({"kind": "AZConditionalAccessPolicy", "data": pol})
    except AzureCollectError as exc:
        logger.warning("Conditional Access policies not collected (%s)", exc)

    # Verified domains — authenticationType exposes federation (Golden SAML).
    try:
        for dom in gc.get_all("domains"):
            entries.append({"kind": "AZDomain", "data": dom})
    except AzureCollectError as exc:
        logger.warning("Domains not collected (%s)", exc)

    # Cross-tenant access partners — inbound user sync is a provisioning backdoor.
    # identitySynchronization is a separate nav property; pull it inline via $expand.
    try:
        for partner in gc.get_all("policies/crossTenantAccessPolicy/partners",
                                  params={"$expand": "identitySynchronization"}):
            entries.append({"kind": "AZCrossTenantPartner", "data": partner})
    except AzureCollectError as exc:
        logger.warning("Cross-tenant partners not collected (%s)", exc)

    return entries


# ---------------------------------------------------------------------------
# AzureRM (resource-plane) collection — management.azure.com
# ---------------------------------------------------------------------------
_ARM_API = {
    "subscriptions": "2022-12-01",
    "resourcegroups": "2021-04-01",
    "virtualMachines": "2023-07-01",
    "vaults": "2022-07-01",
    "roleAssignments": "2022-04-01",
    "managementGroups": "2020-05-01",
    "managedClusters": "2023-08-01",
    "automationAccounts": "2023-11-01",
    "sites": "2023-12-01",
    "workflows": "2019-05-01",
    "vmScaleSets": "2023-07-01",
    "registries": "2023-07-01",
}


def _lower_identity(resource: dict) -> None:
    """Lowercase the managed-identity principal GUIDs on an ARM resource in
    place — they are exact-match edge endpoints (AZManagedIdentity target),
    like the resource ids. Shared by every resource that carries an identity."""
    ident = resource.get("identity")
    if not isinstance(ident, dict):
        return
    if ident.get("principalId"):
        ident["principalId"] = ident["principalId"].lower()
    ua = ident.get("userAssignedIdentities")
    if isinstance(ua, dict):
        for v in ua.values():
            if isinstance(v, dict) and v.get("principalId"):
                v["principalId"] = v["principalId"].lower()


def _arm_scope_kind(scope: str) -> str | None:
    """Map a (lowercased) ARM role-assignment scope to the per-resource kind.
    Most specific first; returns None for scopes we don't model yet."""
    s = (scope or "").lower()
    if "/providers/microsoft.keyvault/vaults/" in s:
        return "AZKeyVaultRoleAssignment"
    if "/providers/microsoft.compute/virtualmachines/" in s:
        return "AZVMRoleAssignment"
    # App-service & compute family (substring, like VM/KV above). VMSS uses a
    # distinct segment (virtualmachinescalesets) so it never collides with the
    # virtualmachines match above.
    if "/providers/microsoft.containerservice/managedclusters/" in s:
        return "AZManagedClusterRoleAssignment"
    if "/providers/microsoft.automation/automationaccounts/" in s:
        return "AZAutomationAccountRoleAssignment"
    if "/providers/microsoft.web/sites/" in s:
        return "AZWebAppRoleAssignment"
    if "/providers/microsoft.logic/workflows/" in s:
        return "AZLogicAppRoleAssignment"
    if "/providers/microsoft.compute/virtualmachinescalesets/" in s:
        return "AZVMScaleSetRoleAssignment"
    if "/providers/microsoft.containerregistry/registries/" in s:
        return "AZContainerRegistryRoleAssignment"
    # Anchored (not substring): a bare resource-group scope only. A sub-resource
    # nested in an RG (storage account, web app, SQL, disk, NIC, …) also contains
    # "/resourcegroups/" but is a different, unmodeled scope — it must fall
    # through to None, not be mislabeled as (and orphaned against) an RG.
    if re.fullmatch(r"/subscriptions/[^/]+/resourcegroups/[^/]+", s):
        return "AZResourceGroupRoleAssignment"
    if re.fullmatch(r"/subscriptions/[^/]+", s):
        return "AZSubscriptionRoleAssignment"
    # A bare management-group scope only; a deeper path (role definition, a
    # nested sub-resource) falls through to None — it is a different scope.
    if re.fullmatch(r"/providers/microsoft.management/managementgroups/[^/]+", s):
        return "AZManagementGroupRoleAssignment"
    return None


def collect_azurerm(ac: ArmClient) -> list[dict]:
    """Collect the AzureRM resource plane and return AzureHound-format entries.

    Every emitted resource ``id`` and role-assignment ``scope`` is lowercased so
    node ids and edge endpoints resolve by exact string match (ARM REST is
    inconsistently cased). Missing-permission slices warn and are skipped."""
    entries: list[dict] = []
    try:
        subs = ac.get_all("subscriptions", api_version=_ARM_API["subscriptions"])
    except AzureCollectError as exc:
        logger.warning("AzureRM subscriptions not collected (%s)", exc)
        return []

    for sub in subs:
        sub["id"] = (sub.get("id") or "").lower()
        entries.append({"kind": "AZSubscription", "data": sub})
        sub_path = sub["id"].lstrip("/")  # subscriptions/<guid>
        if not sub_path:
            continue

        try:
            for rg in ac.get_all(f"{sub_path}/resourcegroups",
                                 api_version=_ARM_API["resourcegroups"]):
                rg["id"] = (rg.get("id") or "").lower()
                entries.append({"kind": "AZResourceGroup", "data": rg})
        except AzureCollectError as exc:
            logger.warning("Resource groups not collected for %s (%s)", sub_path, exc)

        try:
            for vm in ac.get_all(
                    f"{sub_path}/providers/Microsoft.Compute/virtualMachines",
                    api_version=_ARM_API["virtualMachines"]):
                vm["id"] = (vm.get("id") or "").lower()
                _lower_identity(vm)
                entries.append({"kind": "AZVM", "data": vm})  # retains identity block
        except AzureCollectError as exc:
            logger.warning("VMs not collected for %s (%s)", sub_path, exc)

        # App-service & compute family. Each slice is independent: a denial on
        # one warns and leaves the siblings intact. Every resource retains its
        # identity block so the generic managed-identity edge fires on ingest.
        for provider, api_key, kind, idblock in (
                ("Microsoft.ContainerService/managedClusters", "managedClusters",
                 "AZManagedCluster", True),
                ("Microsoft.Automation/automationAccounts", "automationAccounts",
                 "AZAutomationAccount", True),
                ("Microsoft.Logic/workflows", "workflows", "AZLogicApp", True),
                ("Microsoft.Compute/virtualMachineScaleSets", "vmScaleSets",
                 "AZVMScaleSet", True),
                ("Microsoft.ContainerRegistry/registries", "registries",
                 "AZContainerRegistry", True)):
            try:
                for res in ac.get_all(f"{sub_path}/providers/{provider}",
                                      api_version=_ARM_API[api_key]):
                    res["id"] = (res.get("id") or "").lower()
                    if idblock:
                        _lower_identity(res)
                    entries.append({"kind": kind, "data": res})
            except AzureCollectError as exc:
                logger.warning("%s not collected for %s (%s)", kind, sub_path, exc)

        # Web/Function apps share Microsoft.Web/sites; split on the `kind` field.
        try:
            for site in ac.get_all(f"{sub_path}/providers/Microsoft.Web/sites",
                                   api_version=_ARM_API["sites"]):
                site["id"] = (site.get("id") or "").lower()
                _lower_identity(site)
                skind = ("AZFunctionApp"
                         if "functionapp" in str(site.get("kind", "")).lower()
                         else "AZWebApp")
                entries.append({"kind": skind, "data": site})
        except AzureCollectError as exc:
            logger.warning("Web/Function apps not collected for %s (%s)", sub_path, exc)

        try:
            for kv in ac.get_all(
                    f"{sub_path}/providers/Microsoft.KeyVault/vaults",
                    api_version=_ARM_API["vaults"]):
                kv["id"] = (kv.get("id") or "").lower()
                entries.append({"kind": "AZKeyVault", "data": kv})
                for ap in (kv.get("properties", {}) or {}).get("accessPolicies", []) or []:
                    entries.append({"kind": "AZKeyVaultAccessPolicy", "data": {
                        "keyVaultId": kv["id"],
                        "accessPolicy": {"objectId": (ap.get("objectId") or "").lower(),
                                         "permissions": ap.get("permissions", {})}}})
        except AzureCollectError as exc:
            logger.warning("Key Vaults not collected for %s (%s)", sub_path, exc)

        try:
            by_kind: dict[str, list] = {}
            for ra in ac.get_all(
                    f"{sub_path}/providers/Microsoft.Authorization/roleAssignments",
                    api_version=_ARM_API["roleAssignments"]):
                props = ra.get("properties", {}) or {}
                scope = (props.get("scope") or "").lower()
                kind = _arm_scope_kind(scope)
                if not kind:
                    logger.debug("role assignment at unmodeled scope skipped: %s", scope)
                    continue
                by_kind.setdefault(kind, []).append({
                    "roleAssignment": {"properties": {
                        "principalId": (props.get("principalId") or "").lower(),
                        "roleDefinitionId": props.get("roleDefinitionId", "")}},
                    "resourceId": scope})
            for kind, items in by_kind.items():
                entries.append({"kind": kind, "data": {"roleAssignments": items}})
        except AzureCollectError as exc:
            logger.warning("Role assignments not collected for %s (%s)", sub_path, exc)

    # Management groups: nodes, hierarchy (children), and MG-scoped role
    # assignments. A separate scope above subscriptions; a permission failure
    # (MG read is often denied) warns and leaves the rest of the collection.
    mg_api = _ARM_API["managementGroups"]
    try:
        mg_list = ac.get_all("providers/Microsoft.Management/managementGroups",
                             api_version=mg_api)
    except AzureCollectError as exc:
        logger.warning("Management groups not collected (%s)", exc)
        mg_list = []

    for mg in mg_list:
        mg_id = (mg.get("id") or "").lower()
        if not mg_id:
            continue
        name = mg.get("name") or mg_id.rsplit("/", 1)[-1]
        # Per-MG, like the subscription slices above: one denied MG subtree
        # (common in real tenants) warns and continues, never dropping siblings.
        try:
            detail = ac.get_one(
                f"providers/Microsoft.Management/managementGroups/{name}",
                params={"$expand": "children"}, api_version=mg_api)
            dprops = detail.get("properties", {}) or {}
            children = [{"id": (ch.get("id") or "").lower(),
                         "type": ch.get("type", "")}
                        for ch in (dprops.get("children") or [])
                        if ch.get("id")]
            entries.append({"kind": "AZManagementGroup", "data": {
                "id": mg_id,
                "displayName": dprops.get("displayName") or mg.get("displayName", ""),
                "children": children}})

            ra_items = []
            for ra in ac.get_all(
                    f"providers/Microsoft.Management/managementGroups/{name}"
                    "/providers/Microsoft.Authorization/roleAssignments",
                    api_version=_ARM_API["roleAssignments"]):
                props = ra.get("properties", {}) or {}
                ra_items.append({"roleAssignment": {"properties": {
                    "principalId": (props.get("principalId") or "").lower(),
                    "roleDefinitionId": props.get("roleDefinitionId", "")}},
                    "resourceId": mg_id})
            if ra_items:
                entries.append({"kind": "AZManagementGroupRoleAssignment",
                                "data": {"roleAssignments": ra_items}})
        except AzureCollectError as exc:
            logger.warning("Management group %s not fully collected (%s)", name, exc)

    return entries


def collect_azure(graph_token: str, arm_token: str | None = None,
                  *, session=None) -> list[dict]:
    """Collect Entra (always) and, when an ARM token is supplied, AzureRM too.

    Returns the combined AzureHound-format entries. The same ``session`` (if
    injected) backs both the Graph and ARM clients."""
    entries = collect_entra(GraphClient(graph_token, session=session))
    if arm_token:
        entries.extend(collect_azurerm(ArmClient(arm_token, session=session)))
    return entries
