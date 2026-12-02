from __future__ import annotations

from typing import Dict, List, Set, Tuple, Any

import networkx as nx

from ..models.vulnerability import Vulnerability

from .graph_engine import build_dependency_graph
from .vulnerability_service import query_vulnerabilities
from .risk_engine import assess_vulnerability, summarize_risks
from .contextual_risk_engine import assess_contextual_risk
from .remediation_leverage import analyze_remediation_leverage


MAX_DEPENDENCY_PATHS = 1000


class ScanResult:

    def __init__(
        self,
        graph: nx.DiGraph,
        vulnerabilities: Dict[str, List[Vulnerability]],
        status: str = "complete",
        errors: Dict[Tuple[str, str], str] | None = None,
        risk_summary: Dict[str, int] | None = None,
        remediation_leverage: Dict[str, Any] | None = None,
    ):

        self.graph = graph

        self.vulnerabilities = vulnerabilities

        self.status = status

        self.errors = errors or {}

        self.risk_summary = (
            risk_summary
            or summarize_risks(vulnerabilities)
        )

        self.remediation_leverage = (
            remediation_leverage
            or {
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


def _bounded_root_paths(
    graph: nx.DiGraph,
    target_node: str,
    limit: int = MAX_DEPENDENCY_PATHS,
) -> tuple[list[list[str]], bool]:
    """Return up to `limit` simple root paths and whether more exist."""

    if target_node not in graph or limit <= 0:
        return [], False

    iterator = nx.all_simple_paths(
        graph,
        source="<root>",
        target=target_node,
    )

    paths: list[list[str]] = []

    truncated = False

    for path in iterator:

        if len(paths) == limit:
            truncated = True
            break

        paths.append(path)

    return paths, truncated


async def run_scan(
    lockfile_path: str,
) -> ScanResult:

    # ---------------------------------------------------------
    # 1. Build dependency graph
    # ---------------------------------------------------------

    graph = build_dependency_graph(lockfile_path)

    unique_packages: Set[Tuple[str, str]] = set()

    node_to_package: Dict[str, Tuple[str, str]] = {}

    for node_id, attrs in graph.nodes(data=True):

        if node_id == "<root>":
            continue

        package_name = attrs["name"]

        version = attrs["version"]

        if not package_name or not version:
            continue

        package_key = (
            package_name,
            version,
        )

        unique_packages.add(package_key)

        node_to_package[node_id] = package_key

    # ---------------------------------------------------------
    # 2. Query OSV once per unique package/version pair
    # ---------------------------------------------------------

    osv_results, osv_errors = await query_vulnerabilities(
        unique_packages
    )

    node_vulnerabilities: Dict[
        str,
        List[Vulnerability],
    ] = {}

    # ---------------------------------------------------------
    # 3. Enrich each vulnerability with graph information
    # ---------------------------------------------------------

    for node_id, package_key in node_to_package.items():

        findings = osv_results.get(
            package_key,
            [],
        )

        if not findings:
            continue

        paths, paths_truncated = _bounded_root_paths(
            graph,
            node_id,
        )

        node_attrs = graph.nodes[node_id]

        scopes = sorted(
            node_attrs.get("scope", set())
        )

        for vulnerability in findings:

            enriched = vulnerability.model_copy(
                update={
                    "dependency_paths": paths,

                    "direct": bool(
                        node_attrs.get("direct", False)
                    ),

                    "dependency_depth": node_attrs.get(
                        "depth",
                        -1,
                    ),

                    "dependency_scopes": scopes,

                    "dependency_path_count": len(paths),

                    "dependency_paths_truncated": (
                        paths_truncated
                    ),
                }
            )

            # -------------------------------------------------
            # 4. Existing baseline scoring
            # -------------------------------------------------

            # Do not overwrite or remove the original score.
            enriched = enriched.model_copy(
                update=assess_vulnerability(enriched)
            )

            # -------------------------------------------------
            # 5. Experimental contextual scoring
            # -------------------------------------------------

            enriched = enriched.model_copy(
                update=assess_contextual_risk(enriched)
            )

            node_vulnerabilities.setdefault(
                node_id,
                [],
            ).append(enriched)

    # ---------------------------------------------------------
    # 6. Sort findings by contextual score
    # ---------------------------------------------------------

    for findings in node_vulnerabilities.values():

        findings.sort(
            key=lambda item: (
                item.contextual_risk_score is not None,

                item.contextual_risk_score
                if item.contextual_risk_score is not None
                else -1.0,
            ),
            reverse=True,
        )

    # ---------------------------------------------------------
    # 7. Determine scan status
    # ---------------------------------------------------------

    status = (
        "partial"
        if osv_errors
        else "complete"
    )

    # ---------------------------------------------------------
    # 8. Calculate existing baseline risk summary
    # ---------------------------------------------------------

    risk_summary = summarize_risks(
        node_vulnerabilities
    )

    # ---------------------------------------------------------
    # 9. Calculate remediation leverage candidates
    # ---------------------------------------------------------

    remediation_leverage = analyze_remediation_leverage(
        graph,
        node_vulnerabilities,
    )

    # ---------------------------------------------------------
    # 10. Return complete scan result
    # ---------------------------------------------------------

    return ScanResult(
        graph=graph,

        vulnerabilities=node_vulnerabilities,

        status=status,

        errors=osv_errors,

        risk_summary=risk_summary,

        remediation_leverage=remediation_leverage,
    )