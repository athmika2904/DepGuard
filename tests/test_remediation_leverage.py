import networkx as nx

from app.models.vulnerability import Vulnerability

from app.services.remediation_leverage import (
    analyze_remediation_leverage,
)


def finding(
    advisory_id: str,
    paths: list[list[str]],
) -> Vulnerability:

    return Vulnerability(
        id=advisory_id,
        package_name="vulnerable-lib",
        installed_version="1.0.0",
        dependency_paths=paths,
        dependency_path_count=len(paths),
        dependency_paths_truncated=False,
    )


def test_leverage_ranks_direct_entries_by_vulnerable_installation_coverage():

    graph = nx.DiGraph()

    graph.add_node(
        "<root>",
        name="<root>",
        version="",
        scope=set(),
    )

    graph.add_node(
        "node_modules/a",
        name="a",
        version="1.0.0",
        scope={"prod"},
    )

    graph.add_node(
        "node_modules/b",
        name="b",
        version="1.0.0",
        scope={"prod"},
    )

    graph.add_node(
        "node_modules/c",
        name="c",
        version="1.0.0",
        scope={"prod"},
    )

    graph.add_node(
        "node_modules/v",
        name="vulnerable-lib",
        version="1.0.0",
        scope={"prod"},
    )

    graph.add_node(
        "node_modules/w",
        name="another-vulnerable",
        version="2.0.0",
        scope={"prod"},
    )

    graph.add_edges_from(
        [
            ("<root>", "node_modules/a"),
            ("<root>", "node_modules/b"),
            ("<root>", "node_modules/c"),

            ("node_modules/a", "node_modules/v"),
            ("node_modules/b", "node_modules/v"),

            ("node_modules/c", "node_modules/w"),
        ]
    )

    vulnerabilities = {

        "node_modules/v": [

            finding(
                "GHSA-one",
                [
                    [
                        "<root>",
                        "node_modules/a",
                        "node_modules/v",
                    ],
                    [
                        "<root>",
                        "node_modules/b",
                        "node_modules/v",
                    ],
                ],
            ),

            finding(
                "GHSA-two",
                [
                    [
                        "<root>",
                        "node_modules/a",
                        "node_modules/v",
                    ],
                    [
                        "<root>",
                        "node_modules/b",
                        "node_modules/v",
                    ],
                ],
            ),

        ],

        "node_modules/w": [

            finding(
                "GHSA-three",
                [
                    [
                        "<root>",
                        "node_modules/c",
                        "node_modules/w",
                    ],
                ],
            ),

        ],

    }

    result = analyze_remediation_leverage(
        graph,
        vulnerabilities,
    )

    assert result["total_vulnerable_installations"] == 2

    assert result["total_advisories"] == 3

    assert result["total_observed_vulnerable_paths"] == 3

    assert len(result["candidates"]) == 3

    by_name = {
        candidate["package_name"]: candidate
        for candidate in result["candidates"]
    }

    assert (
        by_name["a"]["affected_vulnerable_installations"]
        == 1
    )

    assert (
        by_name["a"]["affected_advisories"]
        == 2
    )

    assert (
        by_name["a"]["affected_dependency_paths"]
        == 1
    )

    assert (
        by_name["a"]["coverage_percent"]
        == 50.0
    )

    assert by_name["a"]["scopes"] == ["prod"]


def test_no_vulnerabilities_returns_empty_candidate_list():

    graph = nx.DiGraph()

    graph.add_node("<root>")

    result = analyze_remediation_leverage(
        graph,
        {},
    )

    assert (
        result["total_vulnerable_installations"]
        == 0
    )

    assert result["candidates"] == []

    assert (
        result["path_counts_are_lower_bounds"]
        is False
    )