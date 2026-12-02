
"""Offline evaluation of DepGuard's baseline and contextual risk rankings.

The report describes score coverage and ranking differences. It does not
measure predictive accuracy because no independently labelled ground truth
is available in an ordinary dependency scan.
"""

from __future__ import annotations

import math
from typing import Any


def _valid_score(value: Any) -> float | None:
    """Return a finite numeric score, or None for missing/invalid values."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None

    number = float(value)

    if not math.isfinite(number):
        return None

    return number


def _flatten_findings(
    payload: dict[str, Any],
) -> list[dict[str, Any]]:
    """Flatten the API's path-keyed vulnerability dictionary."""
    vulnerability_map = payload.get("vulnerabilities", {})

    if not isinstance(vulnerability_map, dict):
        raise ValueError(
            "The scan JSON must contain a vulnerabilities object."
        )

    records: list[dict[str, Any]] = []

    for installation_path in sorted(vulnerability_map):
        findings = vulnerability_map[installation_path]

        if not isinstance(findings, list):
            continue

        normalized = [
            item for item in findings
            if isinstance(item, dict)
        ]

        normalized.sort(
            key=lambda item: (
                str(item.get("id", "")),
                str(item.get("package_name", "")),
                str(item.get("installed_version", "")),
            )
        )

        duplicate_counts: dict[tuple[str, str, str], int] = {}

        for item in normalized:
            advisory_id = str(item.get("id", ""))
            package_name = str(item.get("package_name", ""))
            version = str(item.get("installed_version", ""))

            duplicate_key = (
                advisory_id,
                package_name,
                version,
            )

            duplicate_counts[duplicate_key] = (
                duplicate_counts.get(duplicate_key, 0) + 1
            )

            occurrence = duplicate_counts[duplicate_key]

            finding_key = (
                f"{installation_path}::"
                f"{advisory_id}::"
                f"{package_name}@{version}::"
                f"{occurrence}"
            )

            records.append(
                {
                    "key": finding_key,
                    "installation_path": str(installation_path),
                    "id": advisory_id,
                    "package_name": package_name,
                    "installed_version": version,
                    "risk_score": _valid_score(
                        item.get("risk_score")
                    ),
                    "contextual_risk_score": _valid_score(
                        item.get("contextual_risk_score")
                    ),
                    "risk_level": item.get("risk_level"),
                    "contextual_risk_level": item.get(
                        "contextual_risk_level"
                    ),
                    "cvss_score": _valid_score(
                        item.get("cvss_score")
                    ),
                    "dependency_scopes": (
                        item.get("dependency_scopes")
                        if isinstance(
                            item.get("dependency_scopes"),
                            list,
                        )
                        else []
                    ),
                    "dependency_depth": item.get(
                        "dependency_depth"
                    ),
                    "dependency_path_count": item.get(
                        "dependency_path_count"
                    ),
                }
            )

    return records


def _rank_records(
    records: list[dict[str, Any]],
    score_field: str,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Sort scoreable findings and assign deterministic ordinal ranks."""
    eligible = [
        record
        for record in records
        if record.get(score_field) is not None
    ]

    eligible.sort(
        key=lambda record: (
            -record[score_field],
            record["package_name"].lower(),
            record["installed_version"],
            record["id"],
            record["installation_path"],
            record["key"],
        )
    )

    ranks = {
        record["key"]: index + 1
        for index, record in enumerate(eligible)
    }

    return eligible, ranks


def _average_ranks(
    values: dict[str, float],
) -> dict[str, float]:
    """Assign one-based average ranks, correctly handling tied scores."""
    ordered = sorted(
        values.items(),
        key=lambda item: item[1],
    )

    ranks: dict[str, float] = {}
    index = 0

    while index < len(ordered):
        end = index + 1
        current_value = ordered[index][1]

        while (
            end < len(ordered)
            and ordered[end][1] == current_value
        ):
            end += 1

        # Positions are one-based. For example, tied positions 2 and 3
        # receive the average rank 2.5.
        average_rank = (
            (index + 1) + end
        ) / 2.0

        for key, _ in ordered[index:end]:
            ranks[key] = average_rank

        index = end

    return ranks


def _pearson_correlation(
    left: list[float],
    right: list[float],
) -> float | None:
    """Calculate Pearson correlation without an external dependency."""
    if len(left) != len(right) or len(left) < 2:
        return None

    left_mean = sum(left) / len(left)
    right_mean = sum(right) / len(right)

    left_centered = [
        value - left_mean for value in left
    ]

    right_centered = [
        value - right_mean for value in right
    ]

    numerator = sum(
        a * b
        for a, b in zip(left_centered, right_centered)
    )

    left_sum = sum(value * value for value in left_centered)
    right_sum = sum(value * value for value in right_centered)

    denominator = math.sqrt(
        left_sum * right_sum
    )

    if denominator == 0:
        return None

    return numerator / denominator


def _spearman_correlation(
    baseline_scores: dict[str, float],
    contextual_scores: dict[str, float],
) -> float | None:
    """Calculate Spearman rank correlation on findings scored by both models."""
    common_keys = sorted(
        set(baseline_scores)
        & set(contextual_scores)
    )

    if len(common_keys) < 2:
        return None

    baseline_common = {
        key: baseline_scores[key]
        for key in common_keys
    }

    contextual_common = {
        key: contextual_scores[key]
        for key in common_keys
    }

    baseline_ranks = _average_ranks(
        baseline_common
    )

    contextual_ranks = _average_ranks(
        contextual_common
    )

    correlation = _pearson_correlation(
        [baseline_ranks[key] for key in common_keys],
        [contextual_ranks[key] for key in common_keys],
    )

    return (
        round(correlation, 4)
        if correlation is not None
        else None
    )


def evaluate_scan(
    payload: dict[str, Any],
    top_k: int = 5,
) -> dict[str, Any]:
    """Create a descriptive evaluation report for one DepGuard scan."""
    if not isinstance(payload, dict):
        raise ValueError("The scan JSON must contain an object.")

    if top_k < 1:
        raise ValueError("top_k must be at least 1.")

    records = _flatten_findings(payload)

    baseline_order, baseline_ranks = _rank_records(
        records,
        "risk_score",
    )

    contextual_order, contextual_ranks = _rank_records(
        records,
        "contextual_risk_score",
    )

    baseline_scores = {
        record["key"]: record["risk_score"]
        for record in baseline_order
    }

    contextual_scores = {
        record["key"]: record["contextual_risk_score"]
        for record in contextual_order
    }

    common_keys = (
        set(baseline_scores)
        & set(contextual_scores)
    )

    movements: list[dict[str, Any]] = []

    moved_up = 0
    moved_down = 0
    unchanged = 0
    absolute_movements: list[int] = []

    for key in sorted(common_keys):
        baseline_rank = baseline_ranks[key]
        contextual_rank = contextual_ranks[key]

        # Positive movement means the contextual model moved the finding
        # closer to rank 1 (higher priority).
        movement = baseline_rank - contextual_rank

        absolute_movements.append(
            abs(movement)
        )

        if movement > 0:
            moved_up += 1
        elif movement < 0:
            moved_down += 1
        else:
            unchanged += 1

        record = next(
            item for item in records
            if item["key"] == key
        )

        movements.append(
            {
                "key": key,
                "installation_path": record[
                    "installation_path"
                ],
                "advisory_id": record["id"],
                "package_name": record["package_name"],
                "installed_version": record[
                    "installed_version"
                ],
                "baseline_score": baseline_scores[key],
                "baseline_rank": baseline_rank,
                "contextual_score": contextual_scores[key],
                "contextual_rank": contextual_rank,
                "rank_movement": movement,
            }
        )

    baseline_top = baseline_order[:top_k]
    contextual_top = contextual_order[:top_k]

    baseline_top_keys = {
        record["key"] for record in baseline_top
    }

    contextual_top_keys = {
        record["key"] for record in contextual_top
    }

    top_overlap = len(
        baseline_top_keys & contextual_top_keys
    )

    top_overlap_denominator = min(
        top_k,
        len(baseline_order),
        len(contextual_order),
    )

    top_overlap_percent = (
        round(
            100.0 * top_overlap / top_overlap_denominator,
            1,
        )
        if top_overlap_denominator > 0
        else None
    )

    average_absolute_rank_change = (
        round(
            sum(absolute_movements)
            / len(absolute_movements),
            2,
        )
        if absolute_movements
        else None
    )

    spearman = _spearman_correlation(
        baseline_scores,
        contextual_scores,
    )

    return {
        "evaluation_type": "descriptive_ranking_comparison",
        "ground_truth_available": False,
        "top_k": top_k,
        "metrics": {
            "total_findings": len(records),
            "baseline_scored_findings": len(baseline_order),
            "contextual_scored_findings": len(
                contextual_order
            ),
            "findings_scored_by_both": len(common_keys),
            "baseline_score_coverage_percent": (
                round(
                    100.0 * len(baseline_order) / len(records),
                    1,
                )
                if records
                else 0.0
            ),
            "contextual_score_coverage_percent": (
                round(
                    100.0 * len(contextual_order) / len(records),
                    1,
                )
                if records
                else 0.0
            ),
            "spearman_rank_correlation": spearman,
            "top_k_overlap_count": top_overlap,
            "top_k_overlap_percent": top_overlap_percent,
            "moved_up_in_contextual_ranking": moved_up,
            "moved_down_in_contextual_ranking": moved_down,
            "unchanged_rank": unchanged,
            "average_absolute_rank_change": (
                average_absolute_rank_change
            ),
        },
        "baseline_top_findings": [
            {
                "key": record["key"],
                "package_name": record["package_name"],
                "installed_version": record[
                    "installed_version"
                ],
                "advisory_id": record["id"],
                "score": record["risk_score"],
                "rank": baseline_ranks[record["key"]],
            }
            for record in baseline_top
        ],
        "contextual_top_findings": [
            {
                "key": record["key"],
                "package_name": record["package_name"],
                "installed_version": record[
                    "installed_version"
                ],
                "advisory_id": record["id"],
                "score": record["contextual_risk_score"],
                "rank": contextual_ranks[record["key"]],
            }
            for record in contextual_top
        ],
        "rank_comparison": movements,
        "interpretation": {
            "spearman": (
                "Correlation describes similarity between the two rankings "
                "for findings scored by both models. It is not a measure "
                "of security accuracy."
            ),
            "rank_movement": (
                "Positive movement means a finding moved higher in priority "
                "under the contextual model. Negative movement means it "
                "moved lower."
            ),
            "top_k_overlap": (
                "The overlap counts findings present in both models' "
                "top-ranked lists."
            ),
            "limitations": [
                "No independently labelled priority or exploitability data "
                "was supplied.",
                "The report compares model behaviour; it does not establish "
                "that one model is more accurate.",
                "Dependency paths represent lockfile structure, not proof "
                "of runtime reachability or exploitability.",
                "Results depend on the findings and OSV data returned for "
                "this particular scan.",
            ],
        },
    }
