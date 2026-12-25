"""Plane/component resolution for the unified ``collect run`` grammar.

Components are additive and accepted as positional tokens OR ``--flags``,
interchangeably. The one rule:

    azure        = azure-token or hybrid
    adcs         = adcs-token or all
    network      = crawl/network-token or all
    ad_requested = dconly/ad-token or all or hybrid
    ad           = (not azure) or ad_requested or adcs or network

So: ``all`` expands to on-prem adcs+network (never azure); ``hybrid`` expands
to ad+azure; ``adcs``/``crawl`` imply AD; ``azure`` alone means Azure-only;
a bare ``collect run`` is AD-only.
"""

from __future__ import annotations

from dataclasses import dataclass

from lazyhound.formatting import pop_flag

# Positional tokens this resolver consumes (everything else is left for the
# caller's connection/auth parsing).
_PLANE_TOKENS = {"dconly", "ad", "adcs", "crawl", "network", "azure", "all",
                 "hybrid", "mssql", "sccm"}


@dataclass
class ResolvedPlanes:
    ad: bool
    adcs: bool
    network: bool
    azure: bool
    mssql: bool = False
    sccm: bool = False


def resolve_collect_planes(args: list[str]) -> ResolvedPlanes:
    """Pop recognized plane/component tokens and flags from *args* (in place)
    and return the resolved plane set. Unrecognized tokens (connection/auth
    flags and their values) are left untouched for the caller."""
    # Flags — pop each independently (no short-circuit) so every form is removed.
    f_ad = pop_flag(args, "--ad")
    f_adcs = pop_flag(args, "--adcs", aliases=("-C",))
    f_network = pop_flag(args, "--network", aliases=("-n",))
    f_crawl = pop_flag(args, "--crawl")
    f_azure = pop_flag(args, "--azure")
    f_all = pop_flag(args, "--all", aliases=("-A",))
    f_hybrid = pop_flag(args, "--hybrid")
    f_mssql = pop_flag(args, "--mssql", aliases=("-M",))
    f_sccm = pop_flag(args, "--sccm")

    # Positional tokens — pop from the list, keep the rest.
    present: set[str] = set()
    remaining: list[str] = []
    for t in args:
        if t in _PLANE_TOKENS:
            present.add(t)
        else:
            remaining.append(t)
    args[:] = remaining

    all_ = ("all" in present) or f_all
    hybrid = ("hybrid" in present) or f_hybrid
    adcs = ("adcs" in present) or f_adcs or all_
    network = ("crawl" in present) or ("network" in present) or f_network or f_crawl or all_
    azure = ("azure" in present) or f_azure or hybrid
    # MSSQL is opt-in (never part of ``all``) and needs AD-collected MSSQLSvc
    # SPNs to discover instances, so it implies the AD plane.
    mssql = ("mssql" in present) or f_mssql
    # SCCM is opt-in (never part of ``all``); it reads the AD System Management
    # container over LDAP and corroborates site servers against collected
    # computers, so it implies the AD plane.
    sccm = ("sccm" in present) or f_sccm
    ad_requested = ("dconly" in present) or ("ad" in present) or f_ad or all_ or hybrid
    ad = (not azure) or ad_requested or adcs or network or mssql or sccm

    return ResolvedPlanes(ad=ad, adcs=adcs, network=network, azure=azure,
                          mssql=mssql, sccm=sccm)
