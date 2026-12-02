"""Context-aware vulnerability prioritisation for DepGuard.

This is an experimental, explainable heuristic model for npm lockfile data.
It does not claim runtime reachability or exploitability.

Proposed score:
    60% CVSS severity
    30% dependency-context score
    10% remediation status

Dependency-context score:
    35% installation scope
    20% directness
    20% shortest dependency depth
    25% number of distinct root-to-installation paths

All component values are normalized to 0..100. Missing factors are omitted
and the remaining weights are normalized. A missing/unsupported CVSS score
keeps the final contextual risk classification as "unknown".
"""

from __future__ import annotations

import math
from typing import Any, Literal

from ..models.vulnerability import Vulnerability

ContextRiskLevel = Literal["critical", "high", "medium", "low", "unknown"]

CONTEXT_WEIGHTS: dict[str, float] = {
    "scope": 0.35,
    "directness": 0.20,
    "depth": 0.20,
    "path_multiplicity": 0.25,
}

PROPOSED_WEIGHTS: dict[str, float] = {
    "cvss": 0.60,
    "dependency_context": 0.30,
    "remediation": 0.10,
}

LEVEL_THRESHOLDS: tuple[tuple[float, ContextRiskLevel], ...] = (
    (90.0, "critical"),
    (70.0, "high"),
    (40.0, "medium"),
    (0.0, "low"),
)


def _level_for_score(score: float) -> ContextRiskLevel:
    for threshold, level in LEVEL_THRESHOLDS:
        if score >= threshold:
            return level
    return "low"


def _scope_value(scopes: list[str] | None) -> tuple[float | None, str]:
    """Map npm installation scope to a transparent exposure value."""
    normalized = {scope.lower() for scope in (scopes or [])}

    # If any production route exists, the package is production-exposed,
    # even if it is also present through development dependencies.
    if "prod" in normalized:
        return 100.0, "Production dependency path is present"

    if "optional" in normalized:
        return 70.0, "Package is reachable through an optional dependency"

    if "peer" in normalized:
        return 65.0, "Package is declared through a peer dependency"

    if "dev" in normalized:
        return 35.0, "Package is only present in development dependency paths"

    return None, "Dependency scope could not be determined"


def _depth_value(depth: int | None) -> tuple[float | None, str]:
    if depth is None or depth < 1:
        return None, "Dependency depth is unavailable"

    # Root's direct dependencies have depth 1. Each additional level
    # reduces this structural-context factor by 15 points, to a floor of 40.
    value = max(40.0, 100.0 - (15.0 * (depth - 1)))
    return value, f"Shortest dependency depth is {depth}"


def _path_value(
    path_count: int | None,
    paths_truncated: bool,
) -> tuple[float | None, str]:
    if path_count is None or path_count < 1:
        return None, "Dependency path count is unavailable"

    # A logarithmic scale prevents a package with many paths from
    # dominating the score linearly. The score saturates at 100.
    value = min(100.0, 50.0 + (15.0 * math.log2(max(1, path_count))))

    if paths_truncated:
        reason = (
            f"At least {path_count} root-to-package paths were observed; "
            "path enumeration reached its safety limit"
        )
    else:
        reason = (
            f"{path_count} distinct root-to-package dependency path(s) found"
        )

    return value, reason


def _weighted_average(
    values: dict[str, float],
    weights: dict[str, float],
) -> float | None:
    available_weight = sum(
        weights[name] for name in values if name in weights
    )

    if available_weight <= 0:
        return None

    weighted_total = sum(
        values[name] * weights[name]
        for name in values
        if name in weights
    )

    return round(weighted_total / available_weight, 1)


def assess_contextual_risk(
    vulnerability: Vulnerability,
) -> dict[str, Any]:
    """Calculate the proposed context-aware score and its explanations."""

    context_factors: dict[str, float] = {}
    context_reasons: list[str] = []

    # 1. Installation scope
    scope_score, scope_reason = _scope_value(
        vulnerability.dependency_scopes
    )

    if scope_score is not None:
        context_factors["scope"] = scope_score

    context_reasons.append(scope_reason)

    # 2. Direct or transitive dependency
    if vulnerability.direct is not None:
        directness_score = (
            100.0 if vulnerability.direct else 60.0
        )

        context_factors["directness"] = directness_score

        context_reasons.append(
            "Package is a direct dependency"
            if vulnerability.direct
            else "Package is a transitive dependency"
        )
    else:
        context_reasons.append(
            "Direct/transitive status is unavailable"
        )

    # 3. Dependency depth
    depth_score, depth_reason = _depth_value(
        vulnerability.dependency_depth
    )

    if depth_score is not None:
        context_factors["depth"] = depth_score

    context_reasons.append(depth_reason)

    # 4. Number of dependency paths
    path_score, path_reason = _path_value(
        vulnerability.dependency_path_count,
        vulnerability.dependency_paths_truncated,
    )

    if path_score is not None:
        context_factors["path_multiplicity"] = path_score

    context_reasons.append(path_reason)

    # Calculate dependency-context score
    context_score = _weighted_average(
        context_factors,
        CONTEXT_WEIGHTS,
    )

    # Retrieve CVSS score
    cvss_score = vulnerability.cvss_score

    if cvss_score is None:
        from .risk_engine import extract_cvss_score

        cvss_score = extract_cvss_score(
            vulnerability.severity
        )

    proposed_factors: dict[str, float] = {}
    proposed_reasons: list[str] = []

    # CVSS contribution
    if cvss_score is not None and 0.0 <= cvss_score <= 10.0:
        proposed_factors["cvss"] = cvss_score * 10.0

        proposed_reasons.append(
            f"CVSS contributes {cvss_score:.1f}/10 "
            f"({cvss_score * 10.0:.1f}/100 normalized)"
        )
    else:
        proposed_reasons.append(
            "CVSS is unavailable or unsupported; "
            "contextual risk remains unknown"
        )

    # Dependency-context contribution
    if context_score is not None:
        proposed_factors["dependency_context"] = context_score

        proposed_reasons.append(
            f"Dependency-context score is {context_score:.1f}/100"
        )
    else:
        proposed_reasons.append(
            "Insufficient dependency context to calculate a context score"
        )

    # Remediation contribution
    remediation_value: float | None = None

    if vulnerability.remediation_status == "fix_available":
        remediation_value = 25.0

        proposed_reasons.append(
            "A compatible fixed version is reported; "
            "remediation urgency factor is 25/100"
        )

    elif vulnerability.remediation_status == "no_fix_available":
        remediation_value = 100.0

        proposed_reasons.append(
            "No compatible fixed version is reported; "
            "remediation urgency factor is 100/100"
        )

    elif vulnerability.remediation_status == "unknown":
        proposed_reasons.append(
            "Fix availability is unknown and is omitted from the weighted score"
        )

    elif vulnerability.fixed_versions is not None:
        # Backward compatibility for model instances with raw fix data only.
        if vulnerability.fixed_versions:
            remediation_value = 25.0

            proposed_reasons.append(
                "OSV reports a fixed version; remediation factor is 25/100"
            )
        else:
            remediation_value = 100.0

            proposed_reasons.append(
                "OSV explicitly reports no fixed version; "
                "remediation factor is 100/100"
            )

    else:
        proposed_reasons.append(
            "Fix availability was not supplied and is omitted from the weighted score"
        )

    if remediation_value is not None:
        proposed_factors["remediation"] = remediation_value

    # Calculate final contextual score.
    # A missing CVSS score must not be interpreted as low risk.
    if cvss_score is None:
        contextual_score: float | None = None
        contextual_level: ContextRiskLevel = "unknown"
    else:
        contextual_score = _weighted_average(
            proposed_factors,
            PROPOSED_WEIGHTS,
        )

        contextual_level = (
            _level_for_score(contextual_score)
            if contextual_score is not None
            else "unknown"
        )

    # Confidence is based on the availability of input information.
    if cvss_score is None:
        confidence: Literal["high", "medium", "low"] = "low"

    elif len(context_factors) == 4 and remediation_value is not None:
        confidence = "high"

    elif len(context_factors) >= 2:
        confidence = "medium"

    else:
        confidence = "low"

    return {
        "dependency_scopes": vulnerability.dependency_scopes or [],
        "dependency_path_count": vulnerability.dependency_path_count,
        "dependency_paths_truncated": (
            vulnerability.dependency_paths_truncated
        ),
        "context_score": context_score,
        "context_factors": context_factors,
        "context_reasons": context_reasons,
        "contextual_risk_score": contextual_score,
        "contextual_risk_level": contextual_level,
        "contextual_risk_factors": proposed_factors,
        "contextual_risk_reasons": proposed_reasons,
        "contextual_score_confidence": confidence,
    }