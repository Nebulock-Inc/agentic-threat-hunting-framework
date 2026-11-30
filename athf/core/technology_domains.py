"""Controlled vocabulary for the ``technology_domain`` frontmatter field.

``technology_domain`` records which technology stack a hunt covered, so
``athf hunt metrics`` can report coverage by domain. The vocabulary matches
the options documented in ``templates/HUNT_LOCK.md``.
"""

from typing import Iterable, Optional

TECHNOLOGY_DOMAINS = (
    "endpoint",
    "cloud_aws",
    "cloud_azure",
    "cloud_gcp",
    "identity",
    "network",
    "saas",
    "kubernetes",
    "containers",
)

# Platforms that name exactly one domain. Ambiguous values like "Cloud" are
# deliberately absent: guessing AWS for them would misreport coverage.
_PLATFORM_DOMAINS = {
    "windows": "endpoint",
    "linux": "endpoint",
    "macos": "endpoint",
    "aws": "cloud_aws",
    "azure": "cloud_azure",
    "gcp": "cloud_gcp",
    "network": "network",
    "kubernetes": "kubernetes",
}


def infer_technology_domain(platforms: Iterable[str]) -> Optional[str]:
    """Domain implied by ``platforms`` when they all agree, else ``None``.

    ``["Windows", "Linux"]`` -> ``endpoint``; ``["Windows", "AWS"]`` or
    ``["Cloud"]`` -> ``None``, leaving the field for the hunter to fill in.
    """
    domains = set()
    for platform in platforms:
        domain = _PLATFORM_DOMAINS.get(str(platform).strip().lower())
        if domain is None:
            return None
        domains.add(domain)
    return domains.pop() if len(domains) == 1 else None
