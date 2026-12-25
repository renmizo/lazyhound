"""Renderer-agnostic graph model for attack-path visualization."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum


class NodeType(Enum):
    USER = "user"
    GROUP = "group"
    COMPUTER = "computer"
    OU = "ou"
    DOMAIN = "domain"
    GPO = "gpo"
    CERT = "cert"
    TRUST = "trust"
    # Entra ID / Azure
    AAD_USER = "aad_user"
    AAD_GROUP = "aad_group"
    AAD_APP = "aad_app"
    AAD_SP = "aad_sp"
    AAD_DEVICE = "aad_device"
    AZ_TENANT = "az_tenant"
    AZ_RESOURCE = "az_resource"
    # MSSQL
    MSSQL_SERVER = "mssql_server"
    MSSQL_LOGIN = "mssql_login"
    MSSQL_DATABASE = "mssql_database"
    MSSQL_DATABASE_USER = "mssql_database_user"
    MSSQL_DATABASE_ROLE = "mssql_database_role"
    # SCCM / ConfigMgr
    SCCM_SITE = "sccm_site"
    SCCM_COLLECTION = "sccm_collection"
    SCCM_SECURITY_ROLE = "sccm_security_role"
    SCCM_ADMIN_USER = "sccm_admin_user"
    SCCM_CLIENT_DEVICE = "sccm_client_device"
    SCCM_MANAGEMENT_POINT = "sccm_management_point"
    SCCM_CONTAINER = "sccm_container"
    UNKNOWN = "unknown"


_CLASS_MAP = {
    "user": NodeType.USER,
    "group": NodeType.GROUP,
    "computer": NodeType.COMPUTER,
    "ou": NodeType.OU,
    "organizationalunit": NodeType.OU,
    "domain": NodeType.DOMAIN,
    "gpo": NodeType.GPO,
    "grouppolicycontainer": NodeType.GPO,
    "trusteddomain": NodeType.TRUST,
    "certtemplate": NodeType.CERT,
    "pki": NodeType.CERT,
    "rootca": NodeType.CERT,
    "aiaca": NodeType.CERT,
    "ntauthstore": NodeType.CERT,
    "pkicertificatetemplate": NodeType.CERT,
    "pkienrollmentservice": NodeType.CERT,
    "smsa": NodeType.USER,
    # Entra ID / Azure
    "aad_user": NodeType.AAD_USER,
    "aad_group": NodeType.AAD_GROUP,
    "aad_app": NodeType.AAD_APP,
    "aad_sp": NodeType.AAD_SP,
    "aad_device": NodeType.AAD_DEVICE,
    "azure_tenant": NodeType.AZ_TENANT,
    "azure_mg": NodeType.AZ_RESOURCE,
    "azure_sub": NodeType.AZ_RESOURCE,
    "azure_rg": NodeType.AZ_RESOURCE,
    "azure_vm": NodeType.AZ_RESOURCE,
    "azure_kv": NodeType.AZ_RESOURCE,
    "azure_aks": NodeType.AZ_RESOURCE,
    "azure_automation": NodeType.AZ_RESOURCE,
    "azure_webapp": NodeType.AZ_RESOURCE,
    "azure_funcapp": NodeType.AZ_RESOURCE,
    "azure_logicapp": NodeType.AZ_RESOURCE,
    "azure_vmss": NodeType.AZ_RESOURCE,
    "azure_acr": NodeType.AZ_RESOURCE,
    # MSSQL
    "mssql_server": NodeType.MSSQL_SERVER,
    "mssql_login": NodeType.MSSQL_LOGIN,
    "mssql_database": NodeType.MSSQL_DATABASE,
    "mssql_database_user": NodeType.MSSQL_DATABASE_USER,
    "mssql_database_role": NodeType.MSSQL_DATABASE_ROLE,
    # SCCM / ConfigMgr
    "sccm_site": NodeType.SCCM_SITE,
    "sccm_collection": NodeType.SCCM_COLLECTION,
    "sccm_security_role": NodeType.SCCM_SECURITY_ROLE,
    "sccm_admin_user": NodeType.SCCM_ADMIN_USER,
    "sccm_client_device": NodeType.SCCM_CLIENT_DEVICE,
    "sccm_management_point": NodeType.SCCM_MANAGEMENT_POINT,
    "sccm_container": NodeType.SCCM_CONTAINER,
}


def node_type_for(object_class: str | None) -> NodeType:
    return _CLASS_MAP.get((object_class or "").lower(), NodeType.UNKNOWN)


def sanitize_id(identifier: str) -> str:
    """Stable, renderer-safe node id (alnum + underscore)."""
    return "n_" + re.sub(r"[^A-Za-z0-9]", "_", identifier or "")


# Shared visual palette (BloodHound-inspired) used by the dot + mermaid renderers.
PALETTE: dict[NodeType, str] = {
    NodeType.USER: "#5599e6",
    NodeType.GROUP: "#e6b94d",
    NodeType.COMPUTER: "#2fb6a8",
    NodeType.OU: "#8a7fbf",
    NodeType.DOMAIN: "#6abf69",
    NodeType.GPO: "#e6884d",
    NodeType.CERT: "#c45fb5",
    NodeType.TRUST: "#b08968",
    NodeType.AAD_USER: "#3fb5e6",
    NodeType.AAD_GROUP: "#e6cf4d",
    NodeType.AAD_APP: "#7a9fe6",
    NodeType.AAD_SP: "#7a9fe6",
    NodeType.AAD_DEVICE: "#5fb0c4",
    NodeType.AZ_TENANT: "#2d6fb3",
    NodeType.AZ_RESOURCE: "#4d8fd6",
    NodeType.MSSQL_SERVER: "#c9533b",
    NodeType.MSSQL_LOGIN: "#e08a5f",
    NodeType.MSSQL_DATABASE: "#d4a857",
    NodeType.MSSQL_DATABASE_USER: "#e0a06f",
    NodeType.MSSQL_DATABASE_ROLE: "#d4b877",
    NodeType.SCCM_SITE: "#4d7fc9",
    NodeType.SCCM_COLLECTION: "#6a9fd6",
    NodeType.SCCM_SECURITY_ROLE: "#8a6fbf",
    NodeType.SCCM_ADMIN_USER: "#5f8fe0",
    NodeType.SCCM_CLIENT_DEVICE: "#4fb0a8",
    NodeType.SCCM_MANAGEMENT_POINT: "#5fa0c4",
    NodeType.SCCM_CONTAINER: "#7a8fbf",
    NodeType.UNKNOWN: "#8a8a8a",
}
TIER_ZERO_FILL = "#d9342b"
OWNED_RING = "#f5c518"


# Human-readable descriptions for attack-graph edge primitives, so a diagram
# arrow reads "can read LAPS password" instead of the raw "ReadLAPSPassword".
EDGE_DESCRIPTIONS: dict[str, str] = {
    # Group / containment / ownership
    "MemberOf": "member of",
    "Owns": "owns",
    "Contains": "contains",
    # ACL abuse
    "GenericAll": "full control (GenericAll)",
    "GenericWrite": "can modify (GenericWrite)",
    "WriteDACL": "can rewrite permissions (WriteDacl)",
    "WriteOwner": "can take ownership (WriteOwner)",
    "OwnsLimitedRights": "owns (limited rights — Owner Rights ACE)",
    "WriteOwnerLimitedRights": "can take ownership (limited rights — Owner Rights ACE)",
    "AllExtendedRights": "all extended rights",
    "ForceChangePassword": "can reset password",
    "AddMember": "can add members",
    "AddSelf": "can add self to group",
    "WriteSPN": "can set SPN (targeted Kerberoast)",
    "WriteShadowCredentials": "can add shadow credentials",
    "AddKeyCredentialLink": "can add shadow credentials",
    "ReadLAPSPassword": "can read LAPS password",
    "SyncLAPSPassword": "can read the encrypted LAPS password",
    "WriteAccountRestrictions": "can write account restrictions (UAC)",
    "ReadGMSAPassword": "can read gMSA password",
    # Replication
    "DCSync": "can DCSync (replicate secrets)",
    "GetChanges": "can DCSync (replicate secrets)",
    "GetChangesAll": "can DCSync (replicate secrets)",
    # Delegation
    "AllowedToDelegate": "constrained delegation to",
    "AllowedToAct": "resource-based delegation — can act on",
    "CoerceToTGT": "can coerce authentication → TGT",
    # Network / sessions
    "HasSession": "has an active session on",
    "AdminTo": "is local admin on",
    "SQLAdmin": "is MSSQL sysadmin (code exec as service account) on",
    "CanRDP": "can RDP to",
    "CanPSRemote": "can PowerShell-remote to",
    "ExecuteDCOM": "can DCOM-execute on",
    # GPO / trust / SID history
    "GPLink": "GPO is linked to",
    "CanApplyGPO": "can modify the GPO applying to",
    "GPOAppliesTo": "GPO applies to (code exec on)",
    "DCFor": "is a domain controller for",
    "SameForestTrust": "has a same-forest trust with",
    "CrossForestTrust": "has a cross-forest trust with",
    "SpoofSIDHistory": "can spoof SID history into",
    "AbuseTGTDelegation": "can abuse TGT delegation into",
    "HasSIDHistory": "has SID history of",
    "AddAllowedToAct": "can configure RBCD on (→ compromise)",
    # ADCS
    "GoldenCert": "can forge certificates (Golden Cert)",
    "ADCSGoldenCert": "can forge certificates (Golden Cert) for",
    "HostsCAService": "hosts the CA service for",
    "RootCAFor": "is a root CA for",
    "NTAuthStoreFor": "is the NTAuth store for",
    "TrustedForNTAuth": "is trusted for NT authentication by",
    "EnterpriseCAFor": "is an enterprise CA published to",
    "IssuedSignedBy": "was issued / signed by",
    "DumpSMSAPassword": "can dump the sMSA password of",
    # Azure / Entra
    "SyncedToEntraUser": "is synced to Entra (Entra Connect)",
    "SyncedToADUser": "is synced from Entra",
    "AZHasRole": "holds Entra role",
    "AZPIMEligible": "is PIM-eligible for Entra role",
    "AZMemberOf": "member of (Entra)",
    "AZOwns": "owns (Entra)",
    "AZRunsAs": "runs as",
    "AZManagedIdentity": "uses managed identity",
    "AZContains": "contains",
    "AZNodeResourceGroup": "node resource group",
    "AZContributor": "Contributor on",
    "AZOwner": "Owner on",
    "AZVMContributor": "VM Contributor on",
    "AZUserAccessAdministrator": "User Access Administrator on",
    "AZKeyVaultContributor": "Key Vault Contributor on",
    "AZKeyVaultAdministrator": "Key Vault Administrator on",
    "AZGetSecrets": "read secrets in",
    "AZGetKeys": "read keys in",
    "AZGetCertificates": "read certificates in",
    "AZExecuteCommand": "SYSTEM code execution (via Intune) on",
    "AZMGAddMember": "can add members to (Entra Graph)",
    "AZMGAddOwner": "can add owner to (Entra Graph)",
    "AZAddSecret": "can add credentials to",
    "AZGlobalAdmin": "Global Administrator over",
    "AZRoleAssignment": "has Azure role on",
    "AZSubscriptionOwner": "Subscription Owner on",
}


def humanize_edge(label: str) -> str:
    """Turn an edge primitive into a readable phrase. Handles 'PREFIX: detail'
    (e.g. 'AZHasRole: Global Administrator'), WriteProperty:* and ADCS* variants;
    falls back to the raw label for anything unmapped."""
    if not label:
        return ""
    if ": " in label:
        prefix, detail = label.split(": ", 1)
        base = EDGE_DESCRIPTIONS.get(prefix)
        if base:
            return f"{base}: {detail}"
    if label in EDGE_DESCRIPTIONS:
        return EDGE_DESCRIPTIONS[label]
    if label.startswith("WriteProperty:"):
        return f"can write {label.split(':', 1)[1]}"
    if label.startswith("ADCS"):
        return f"ADCS abuse ({label})"
    return label


@dataclass
class VisualNode:
    id: str
    label: str
    ntype: NodeType
    tier_zero: bool = False
    owned: bool = False
    is_target: bool = False


@dataclass
class VisualEdge:
    src: str
    dst: str
    label: str = ""
    weight: float = 1.0


@dataclass
class VisualGraph:
    kind: str
    title: str
    subtitle: str = ""
    nodes: dict[str, VisualNode] = field(default_factory=dict)
    edges: list[VisualEdge] = field(default_factory=list)
    direction: str = "LR"
