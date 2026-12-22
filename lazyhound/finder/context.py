"""Scan context — the runtime object passed to every check."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any

from lazyhound.finder.connectors.ldap import LDAPConnector
from lazyhound.finder.connectors.dns import DNSConnector
from lazyhound.finder.stealth import StealthConfig


@dataclass
class ScanContext:
    """Provides connectors, domain metadata, and a shared query cache."""

    ldap: LDAPConnector | None = None
    dns: DNSConnector | None = None
    domain_dn: str = ""
    domain_sid: str = ""
    dc_hostname: str = ""
    dc_ip: str = ""
    domain_functional_level: str = ""
    forest_name: str = ""
    config_naming_ctx: str = ""  # from rootDSE configurationNamingContext
    collection: dict[str, Any] | None = None  # loaded collection (Entra source)
    stealth: StealthConfig = field(default_factory=StealthConfig)
    _cache: dict[str, Any] = field(default_factory=dict, repr=False)
    _cache_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def configuration_dn(self) -> str:
        """Return the Configuration partition DN.

        Uses rootDSE configurationNamingContext when available (correct for
        child domains in a multi-domain forest).  Falls back to constructing
        it from domain_dn.
        """
        if self.config_naming_ctx:
            return self.config_naming_ctx
        return f"CN=Configuration,{self.domain_dn}"

    def cached_search(
        self, key: str, search_filter: str, attributes: list[str]
    ) -> list[dict[str, Any]]:
        with self._cache_lock:
            if key in self._cache:
                return self._cache[key]
        # Perform search outside lock to avoid holding it during I/O
        results = self.ldap.search(search_filter, attributes)
        with self._cache_lock:
            # Double-check: another thread may have populated while we searched
            if key not in self._cache:
                self._cache[key] = results
            return self._cache[key]

    # -- common queries used by many checks --

    def get_all_users(self) -> list[dict[str, Any]]:
        return self.cached_search(
            "all_users",
            "(&(objectClass=user)(!(objectClass=computer)))",
            [
                "sAMAccountName", "distinguishedName", "userAccountControl",
                "pwdLastSet", "lastLogonTimestamp", "memberOf",
                "servicePrincipalName", "adminCount", "description",
                "msDS-AllowedToDelegateTo",
                "msDS-AllowedToActOnBehalfOfOtherIdentity",
            ],
        )

    def get_all_computers(self) -> list[dict[str, Any]]:
        return self.cached_search(
            "all_computers",
            "(objectClass=computer)",
            [
                "sAMAccountName", "distinguishedName", "userAccountControl",
                "operatingSystem", "operatingSystemVersion",
                "servicePrincipalName", "dNSHostName", "lastLogonTimestamp",
                "msDS-AllowedToDelegateTo",
            ],
        )

    def get_domain_controllers(self) -> list[dict[str, Any]]:
        return self.cached_search(
            "dcs",
            "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))",
            [
                "sAMAccountName", "distinguishedName", "dNSHostName",
                "operatingSystem", "operatingSystemVersion",
            ],
        )

    def get_privileged_groups(self) -> list[str]:
        return [
            f"CN=Domain Admins,CN=Users,{self.domain_dn}",
            f"CN=Enterprise Admins,CN=Users,{self.domain_dn}",
            f"CN=Schema Admins,CN=Users,{self.domain_dn}",
            f"CN=Administrators,CN=Builtin,{self.domain_dn}",
            f"CN=Backup Operators,CN=Builtin,{self.domain_dn}",
            f"CN=Account Operators,CN=Builtin,{self.domain_dn}",
            f"CN=Server Operators,CN=Builtin,{self.domain_dn}",
        ]

    def get_domain_admins(self) -> list[dict[str, Any]]:
        da_dn = f"CN=Domain Admins,CN=Users,{self.domain_dn}"
        return self.cached_search(
            "domain_admins",
            f"(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={da_dn}))",
            ["sAMAccountName", "distinguishedName", "adminCount", "pwdLastSet"],
        )

    # -- ADCS queries (shared across ESC checks) --

    def get_certificate_templates(self) -> list[dict[str, Any]]:
        """All certificate templates from the Configuration partition."""
        key = "certificate_templates"
        with self._cache_lock:
            if key in self._cache:
                return self._cache[key]
        results = self.ldap.search(
            "(objectClass=pKICertificateTemplate)",
            [
                "cn", "displayName", "nTSecurityDescriptor",
                "msPKI-Certificate-Name-Flag", "pKIExtendedKeyUsage",
                "msPKI-Enrollment-Flag", "msPKI-RA-Signature",
                "msPKI-Certificate-Policy", "msPKI-Template-Schema-Version",
            ],
            search_base=self.configuration_dn,
        )
        with self._cache_lock:
            if key not in self._cache:
                self._cache[key] = results
            return self._cache[key]

    def get_enrollment_services(self) -> list[dict[str, Any]]:
        """All CA enrollment service objects from the Configuration partition."""
        key = "enrollment_services"
        with self._cache_lock:
            if key in self._cache:
                return self._cache[key]
        results = self.ldap.search(
            "(objectClass=pKIEnrollmentService)",
            ["cn", "dNSHostName", "certificateTemplates", "nTSecurityDescriptor", "flags"],
            search_base=self.configuration_dn,
        )
        with self._cache_lock:
            if key not in self._cache:
                self._cache[key] = results
            return self._cache[key]

    # -- Entra accessors (collection-backed; empty without a collection) --

    def get_ca_enrichment(self) -> list[dict[str, Any]]:
        """CA (pki) objects from the loaded collection, with their ``adcs``
        enrichment blocks. Empty without a collection."""
        objs = (self.collection or {}).get("objects", []) or []
        return [o for o in objs if o.get("object_class") == "pki"]

    def get_computer_posture(self) -> list[dict[str, Any]]:
        """Computer objects from the loaded collection (carry ``relay_posture``
        when the crawl collected signing / WebClient / DC-registry data).
        Empty without a collection."""
        objs = (self.collection or {}).get("objects", []) or []
        return [o for o in objs if o.get("object_class") == "computer"]

    def _entra_objects(self, object_class: str) -> list[dict[str, Any]]:
        objs = (self.collection or {}).get("objects", []) or []
        return [o for o in objs if o.get("object_class") == object_class]

    def get_entra_users(self) -> list[dict[str, Any]]:
        return self._entra_objects("aad_user")

    def get_entra_groups(self) -> list[dict[str, Any]]:
        return self._entra_objects("aad_group")

    def get_entra_service_principals(self) -> list[dict[str, Any]]:
        return self._entra_objects("aad_sp")

    def get_entra_apps(self) -> list[dict[str, Any]]:
        return self._entra_objects("aad_app")

    def get_entra_tenant(self) -> dict[str, Any] | None:
        tenants = self._entra_objects("azure_tenant")
        return tenants[0] if tenants else None

    def has_entra_data(self) -> bool:
        objs = (self.collection or {}).get("objects", []) or []
        return any(str(o.get("object_class", "")).startswith("aad_") for o in objs)

    def get_entra_role_assignments(self, high_value_only: bool = False) -> list[dict[str, Any]]:
        """Active (standing or PIM-activated) directory role assignments."""
        from lazyhound.finder.utils_pkg.azure_ingestor import get_azure_roles
        roles = get_azure_roles(self.collection or {}, high_value_only=high_value_only)
        return [r for r in roles if r.get("assignment_type") == "Active"]

    def get_entra_pim_eligible(self, high_value_only: bool = False) -> list[dict[str, Any]]:
        """PIM-eligible directory role assignments."""
        from lazyhound.finder.utils_pkg.azure_ingestor import get_azure_roles
        roles = get_azure_roles(self.collection or {}, high_value_only=high_value_only)
        return [r for r in roles if r.get("assignment_type") == "Eligible (PIM)"]

    def get_entra_owned_ids(self) -> set[str]:
        """Object ids that are the target of an AZOwns edge (i.e. have an owner)."""
        edges = (self.collection or {}).get("azure_edges", []) or []
        return {e.get("target_id") for e in edges
                if e.get("edge_type") == "AZOwns" and e.get("target_id")}
