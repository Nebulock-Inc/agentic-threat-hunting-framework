"""Controlled vocabularies for the categorical metrics frontmatter fields.

``athf hunt scorecard`` buckets hunts by these fields, so a free-text value
(``hunt_type: banana``) would silently become its own category. The values
match the options documented in ``templates/HUNT_LOCK.md``; ``hunt_type``
lives in :mod:`athf.core.hunt_types`.
"""

from typing import Any, Iterable, Optional

from athf.core.hunt_types import normalize_hunt_type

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

OUTPUT_TYPES = ("detection", "finding", "control_gap", "negative_finding", "inconclusive")

OUTPUT_CRITICALITIES = ("critical", "high", "medium", "low", "info")

_VOCABULARIES = {
    "technology_domain": TECHNOLOGY_DOMAINS,
    "output_type": OUTPUT_TYPES,
    "output_criticality": OUTPUT_CRITICALITIES,
}


def is_valid_metrics_value(field: str, value: Any) -> bool:
    """True if ``value`` is in ``field``'s vocabulary (or the field has none).

    ``hunt_type`` uses the same case/separator-tolerant normalization as
    ``athf hunt stats``, so ``Model_Assisted`` is accepted there too.
    """
    if field == "hunt_type":
        return normalize_hunt_type(value) is not None
    vocabulary = _VOCABULARIES.get(field)
    if vocabulary is None:
        return True
    return isinstance(value, str) and value.strip().lower() in vocabulary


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
