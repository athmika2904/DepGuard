from typing import Any, Literal

from pydantic import BaseModel, Field

from .vulnerability import Vulnerability


class ScanResultModel(BaseModel):

    scan_duration_ms: float | None = None

    status: Literal["complete", "partial"]

    vulnerabilities: dict[
        str,
        list[Vulnerability],
    ] = Field(
        default_factory=dict
    )

    errors: dict[
        str,
        str,
    ] = Field(
        default_factory=dict
    )

    graph: dict[str, Any] | None = None

    risk_summary: dict[str, int] = Field(
        default_factory=lambda: {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "unknown": 0,
            "total": 0,
        }
    )

    remediation_leverage: dict[str, Any] = Field(
        default_factory=lambda: {
            "total_vulnerable_installations": 0,
            "total_advisories": 0,
            "total_observed_vulnerable_paths": 0,
            "path_counts_are_lower_bounds": False,
            "candidates": [],
            "method": (
                "No remediation-leverage candidates "
                "were calculated."
            ),
        }
    )

