
from app.services.evaluation import evaluate_scan


def make_payload(findings):
    return {
        "status": "complete",
        "vulnerabilities": {
            "node_modules/demo": findings
        },
    }


def make_finding(
    advisory_id,
    package_name,
    baseline,
    contextual,
):
    return {
        "id": advisory_id,
        "package_name": package_name,
        "installed_version": "1.0.0",
        "risk_score": baseline,
        "contextual_risk_score": contextual,
        "risk_level": "high",
        "contextual_risk_level": "high",
    }


def test_identical_rankings_have_perfect_correlation():
    payload = make_payload([
        make_finding("ADV-1", "alpha", 90, 90),
        make_finding("ADV-2", "beta", 70, 70),
        make_finding("ADV-3", "gamma", 50, 50),
    ])

    report = evaluate_scan(payload)

    metrics = report["metrics"]

    assert metrics["total_findings"] == 3
    assert metrics["findings_scored_by_both"] == 3
    assert metrics["spearman_rank_correlation"] == 1.0
    assert metrics["top_k_overlap_count"] == 3
    assert metrics["moved_up_in_contextual_ranking"] == 0
    assert metrics["moved_down_in_contextual_ranking"] == 0
    assert metrics["unchanged_rank"] == 3


def test_reversed_rankings_have_negative_correlation():
    payload = make_payload([
        make_finding("ADV-1", "alpha", 90, 30),
        make_finding("ADV-2", "beta", 70, 50),
        make_finding("ADV-3", "gamma", 50, 70),
        make_finding("ADV-4", "delta", 30, 90),
    ])

    report = evaluate_scan(payload)

    metrics = report["metrics"]

    assert metrics["spearman_rank_correlation"] == -1.0
    assert metrics["moved_up_in_contextual_ranking"] == 2
    assert metrics["moved_down_in_contextual_ranking"] == 2


def test_missing_scores_are_excluded_from_ranking():
    payload = make_payload([
        make_finding("ADV-1", "alpha", 90, 80),
        make_finding("ADV-2", "beta", None, 70),
        make_finding("ADV-3", "gamma", 50, None),
    ])

    report = evaluate_scan(payload)

    metrics = report["metrics"]

    assert metrics["total_findings"] == 3
    assert metrics["baseline_scored_findings"] == 2
    assert metrics["contextual_scored_findings"] == 2
    assert metrics["findings_scored_by_both"] == 1
    assert metrics["baseline_score_coverage_percent"] == 66.7
    assert metrics["contextual_score_coverage_percent"] == 66.7
    assert metrics["spearman_rank_correlation"] is None


def test_top_k_overlap_is_calculated():
    payload = make_payload([
        make_finding("ADV-1", "alpha", 100, 100),
        make_finding("ADV-2", "beta", 90, 70),
        make_finding("ADV-3", "gamma", 80, 90),
        make_finding("ADV-4", "delta", 70, 80),
        make_finding("ADV-5", "epsilon", 60, 60),
        make_finding("ADV-6", "zeta", 50, 50),
    ])

    report = evaluate_scan(
        payload,
        top_k=3,
    )

    metrics = report["metrics"]

    assert metrics["top_k_overlap_count"] == 2
    assert metrics["top_k_overlap_percent"] == 66.7


def test_empty_scan_returns_zero_coverage():
    report = evaluate_scan(
        {
            "status": "complete",
            "vulnerabilities": {},
        }
    )

    metrics = report["metrics"]

    assert metrics["total_findings"] == 0
    assert metrics["baseline_scored_findings"] == 0
    assert metrics["contextual_scored_findings"] == 0
    assert metrics["baseline_score_coverage_percent"] == 0.0
    assert metrics["contextual_score_coverage_percent"] == 0.0
    assert metrics["spearman_rank_correlation"] is None
    assert metrics["top_k_overlap_percent"] is None


def test_invalid_top_k_is_rejected():
    payload = make_payload([])

    try:
        evaluate_scan(payload, top_k=0)
    except ValueError as exc:
        assert "at least 1" in str(exc)
    else:
        raise AssertionError("Expected ValueError for top_k=0")


def test_invalid_vulnerability_structure_is_rejected():
    try:
        evaluate_scan({
            "vulnerabilities": [],
        })
    except ValueError as exc:
        assert "vulnerabilities object" in str(exc)
    else:
        raise AssertionError("Expected ValueError")
