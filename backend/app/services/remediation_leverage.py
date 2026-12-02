"""Explainable root-dependency leverage analysis.

This module identifies direct root dependencies that occur at the start of
observed paths to vulnerable package installations.

These are investigation entry points, not guaranteed fixes: changing a
direct dependency does not necessarily remove every vulnerable
transitive installation.
"""

from __future__ import annotations

from typing import Any

import networkx as nx

from ..models.vulnerability import Vulnerability

ROOT_NODE = "<root>"


def analyze_remediation_leverage(
    graph: nx.DiGraph,
    vulnerabilities: dict[str, list[Vulnerability]],
) -> dict[str, Any]:
    """Rank direct dependency entry points by observed vulnerable-path reach.

    Counts are based on distinct vulnerable installation nodes and distinct
    observed root-to-vulnerable-node paths.

    A path count can be a lower bound when the scan's path enumeration
    limit was reached.
    """

    vulnerable_nodes = {
        node_id
        for node_id, findings in vulnerabilities.items()
        if findings and node_id in graph and node_id != ROOT_NODE
    }

    total_installations = len(vulnerable_nodes)

    all_advisories: set[tuple[str, str]] = set()
    all_paths: set[tuple[str, ...]] = set()

    candidate_data: dict[str, dict[str, Any]] = {}

    for vulnerable_node in sorted(vulnerable_nodes):

        findings = vulnerabilities[vulnerable_node]

        attrs = graph.nodes[vulnerable_node]

        package_label = (
            f"{attrs.get('name', vulnerable_node)}"
            f"@{attrs.get('version', 'unknown')}"
        )

        for finding in findings:
            all_advisories.add(
                (vulnerable_node, finding.id)
            )

        # Collect unique paths for this vulnerable installation.
        # Multiple advisories for the same installation must not
        # duplicate the same dependency path.
        paths_for_node: set[tuple[str, ...]] = set()

        for finding in findings:

            for raw_path in finding.dependency_paths or []:

                if (
                    len(raw_path) >= 2
                    and raw_path[0] == ROOT_NODE
                ):
                    paths_for_node.add(tuple(raw_path))

        for path in paths_for_node:

            all_paths.add(path)

            # The node immediately after <root> is the direct
            # dependency through which this path enters the project.
            entry_node = path[1]

            if entry_node not in graph:
                continue

            entry_attrs = graph.nodes[entry_node]

            candidate = candidate_data.setdefault(
                entry_node,
                {
                    "node_id": entry_node,
                    "package_name": entry_attrs.get(
                        "name",
                        entry_node,
                    ),
                    "installed_version": entry_attrs.get(
                        "version",
                        "unknown",
                    ),
                    "scopes": set(
                        entry_attrs.get("scope", set())
                    ),
                    "vulnerable_installations": set(),
                    "advisories": set(),
                    "paths": set(),
                    "vulnerable_packages": set(),
                    "path_count_truncated": False,
                },
            )

            candidate["scopes"].update(
                entry_attrs.get("scope", set())
            )

            candidate["vulnerable_installations"].add(
                vulnerable_node
            )

            candidate["vulnerable_packages"].add(
                package_label
            )

            candidate["paths"].add(path)

            candidate["advisories"].update(
                (vulnerable_node, finding.id)
                for finding in findings
            )

            candidate["path_count_truncated"] = (
                candidate["path_count_truncated"]
                or any(
                    finding.dependency_paths_truncated
                    for finding in findings
                )
            )

    candidates: list[dict[str, Any]] = []

    for candidate in candidate_data.values():

        affected_installations = len(
            candidate["vulnerable_installations"]
        )

        coverage = (
            round(
                100.0
                * affected_installations
                / total_installations,
                1,
            )
            if total_installations
            else 0.0
        )

        candidates.append(
            {
                "node_id": candidate["node_id"],
                "package_name": candidate["package_name"],
                "installed_version": (
                    candidate["installed_version"]
                ),
                "scopes": sorted(candidate["scopes"]),
                "affected_vulnerable_installations": (
                    affected_installations
                ),
                "affected_advisories": len(
                    candidate["advisories"]
                ),
                "affected_dependency_paths": len(
                    candidate["paths"]
                ),
                "coverage_percent": coverage,
                "vulnerable_packages": sorted(
                    candidate["vulnerable_packages"]
                ),
                "path_count_truncated": (
                    candidate["path_count_truncated"]
                ),
                "interpretation": (
                    "Potential investigation entry point; upgrading "
                    "it is not guaranteed to resolve every listed "
                    "vulnerability."
                ),
            }
        )

    # Rank by:
    # 1. Number of distinct vulnerable installations reached.
    # 2. Number of distinct advisories reached.
    # 3. Number of distinct observed dependency paths.
    candidates.sort(
        key=lambda item: (
            -item["affected_vulnerable_installations"],
            -item["affected_advisories"],
            -item["affected_dependency_paths"],
            item["package_name"].lower(),
        )
    )

    return {
        "total_vulnerable_installations": total_installations,
        "total_advisories": len(all_advisories),
        "total_observed_vulnerable_paths": len(all_paths),
        "path_counts_are_lower_bounds": any(
            finding.dependency_paths_truncated
            for findings in vulnerabilities.values()
            for finding in findings
        ),
        "candidates": candidates,
        "method": (
            "Candidates are direct dependencies immediately below "
            "the project root on observed paths to vulnerable "
            "installations. Ranking uses distinct vulnerable "
            "installations, advisories, and observed paths; it is "
            "not a prediction that an upgrade will fix the "
            "vulnerability."
        ),
    }