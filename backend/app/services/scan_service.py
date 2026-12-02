"""Shared scan pipeline.

Both the manual upload endpoint and the GitHub integration validate a
lockfile and run the same scanner through `scan_lockfile_data`.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
from time import perf_counter
from typing import Any, Awaitable, Callable

import networkx as nx
from fastapi.encoders import jsonable_encoder

from ..models.scan_result import ScanResultModel
from .lockfile_parser import LockfileParseError

LEVELS = ("critical", "high", "medium", "low", "unknown")


class ScanServiceError(Exception):
    """A scan problem that maps cleanly to an HTTP status."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def serialize_graph(graph: nx.DiGraph) -> dict:
    def clean(attrs: dict) -> dict:
        return {
            key: (sorted(value) if isinstance(value, set) else value)
            for key, value in attrs.items()
        }

    nodes = [
        {"id": node_id, **clean(attrs)}
        for node_id, attrs in graph.nodes(data=True)
    ]

    edges = [
        {"source": source, "target": target, **clean(attrs)}
        for source, target, attrs in graph.edges(data=True)
    ]

    return {"nodes": nodes, "edges": edges}


def validate_lockfile_data(data: Any) -> None:
    if not isinstance(data, dict):
        raise ScanServiceError(400, "Lockfile must contain a JSON object")

    if data.get("lockfileVersion") not in (2, 3):
        raise ScanServiceError(
            400, "Only npm lockfile versions 2 and 3 are supported"
        )

    if not isinstance(data.get("packages"), dict):
        raise ScanServiceError(400, "Lockfile must contain a packages object")

    if "" not in data["packages"]:
        raise ScanServiceError(400, "Lockfile is missing the root package entry")


async def scan_lockfile_data(
    data: dict[str, Any],
    scanner: Callable[[str], Awaitable[Any]],
) -> dict[str, Any]:
    """Validate, scan and return the JSON-serialisable scan response."""

    started = perf_counter()
    validate_lockfile_data(data)

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False
        ) as temp_file:
            json.dump(data, temp_file)
            temp_path = temp_file.name

        try:
            result = await scanner(temp_path)

        except (LockfileParseError, ValueError) as exc:
            raise ScanServiceError(
                400, "Invalid or unsupported npm lockfile"
            ) from exc

        except Exception as exc:
            logging.exception("DepGuard scan failed")
            raise ScanServiceError(500, "Internal scan error") from exc

    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)

    response = ScanResultModel(
        status=result.status,
        vulnerabilities=result.vulnerabilities,
        errors={
            f"{name}@{version}": message
            for (name, version), message in result.errors.items()
        },
        graph=serialize_graph(result.graph),
        risk_summary=(
            getattr(result, "risk_summary", None)
            or {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "unknown": 0,
                "total": 0,
            }
        ),
        remediation_leverage=(
            getattr(result, "remediation_leverage", None)
            or {
                "total_vulnerable_installations": 0,
                "total_advisories": 0,
                "total_observed_vulnerable_paths": 0,
                "path_counts_are_lower_bounds": False,
                "candidates": [],
                "method": "No remediation-leverage candidates were calculated.",
            }
        ),
    )

    payload = jsonable_encoder(response.model_dump())
    payload["scan_duration_ms"] = round((perf_counter() - started) * 1000, 2)
    return payload


# ---------------------------------------------------------------------------
# Summaries used by the repository dashboard
# ---------------------------------------------------------------------------

def count_dependencies(payload: dict[str, Any]) -> int:
    graph = payload.get("graph") or {}
    return sum(
        1 for node in graph.get("nodes", []) if node.get("id") != "<root>"
    )


def summarize_contextual_levels(payload: dict[str, Any]) -> dict[str, int]:
    """Counts of findings per context-aware (Phase 1) priority level."""

    summary = {level: 0 for level in LEVELS}
    total = 0

    for findings in (payload.get("vulnerabilities") or {}).values():
        for finding in findings:
            level = finding.get("contextual_risk_level") or "unknown"
            summary[level if level in summary else "unknown"] += 1
            total += 1

    summary["total"] = total
    return summary