"""Version comparison for NVD ranges, including Oracle-style and four-part versions."""

from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

_ORACLE = re.compile(r"(?i)^(\d+)u(\d+)$")
_NUMBERS = re.compile(r"\d+")


def normalize_version(value: str | None) -> str:
    text = (value or "").strip()
    if not text or text in {"*", "-"}:
        return ""
    text = text.replace("_", ".").replace(",", ".")
    match = _ORACLE.match(text.replace(" ", ""))
    if match:
        return f"{match.group(1)}.0.{match.group(2)}"
    return text


def _tuple(value: str) -> tuple[int, ...]:
    return tuple(int(part) for part in _NUMBERS.findall(value)) or (0,)


def compare_versions(left: str, right: str) -> int:
    """Return -1, 0, or 1. Unknown text sorts after a parseable version only when both fail."""
    a = normalize_version(left)
    b = normalize_version(right)
    if not a and not b:
        return 0
    if not a:
        return -1
    if not b:
        return 1
    try:
        va, vb = Version(a), Version(b)
    except InvalidVersion:
        ta, tb = _tuple(a), _tuple(b)
        width = max(len(ta), len(tb))
        ta += (0,) * (width - len(ta))
        tb += (0,) * (width - len(tb))
        return (ta > tb) - (ta < tb)
    return (va > vb) - (va < vb)


def version_in_range(
    version: str,
    *,
    start_including: str = "",
    start_excluding: str = "",
    end_including: str = "",
    end_excluding: str = "",
    exact: str = "",
) -> str:
    """Return affected, not_affected, or unknown when the installed version cannot be placed."""
    if not normalize_version(version):
        return "unknown"
    exact_norm = normalize_version(exact)
    if exact_norm and exact_norm not in {"*", "-"}:
        return "affected" if compare_versions(version, exact_norm) == 0 else "not_affected"
    bounds = [start_including, start_excluding, end_including, end_excluding]
    if not any(normalize_version(item) for item in bounds):
        return "unknown"
    if normalize_version(start_including) and compare_versions(version, start_including) < 0:
        return "not_affected"
    if normalize_version(start_excluding) and compare_versions(version, start_excluding) <= 0:
        return "not_affected"
    if normalize_version(end_including) and compare_versions(version, end_including) > 0:
        return "not_affected"
    if normalize_version(end_excluding) and compare_versions(version, end_excluding) >= 0:
        return "not_affected"
    return "affected"


def fixed_in_version(*, end_excluding: str = "", end_including: str = "") -> str:
    if normalize_version(end_excluding):
        return end_excluding
    if normalize_version(end_including):
        return f"after {end_including}"
    return ""
