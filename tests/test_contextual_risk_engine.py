import pytest

from app.models.vulnerability import Vulnerability
from app.services.contextual_risk_engine import (
    assess_contextual_risk,
    _scope_value,
    _depth_value,
    _path_value,
)


def make_finding(**overrides):
    data = {
        "id": "GHSA-context-test",
        "package_name": "demo",
        "installed_version": "1.0.0",
        "cvss_score": 8.0,
        "direct": False,
        "dependency_depth": 2,
        "dependency_scopes": ["prod"],
        "dependency_path_count": 2,
        "dependency_paths_truncated": False,
        "remediation_status": "fix_available",
        "recommended_fixed_versions": ["1.0.1"],
    }

    data.update(overrides)

    return Vulnerability(**data)


def test_production_scope_wins_when_package_is_also_dev():
    score, reason = _scope_value(["dev", "prod"])

    assert score == 100.0
    assert "Production" in reason


def test_dev_only_scope_has_lower_context_value_than_production():
    prod, _ = _scope_value(["prod"])
    dev, _ = _scope_value(["dev"])

    assert prod == 100.0
    assert dev == 35.0


def test_depth_score_decreases_with_increasing_depth():
    depth_one, _ = _depth_value(1)
    depth_two, _ = _depth_value(2)
    depth_six, _ = _depth_value(6)

    assert depth_one == 100.0
    assert depth_two == 85.0
    assert depth_six == 40.0


def test_path_score_increases_logarithmically_and_saturates():
    one, _ = _path_value(1, False)
    two, _ = _path_value(2, False)
    many, _ = _path_value(100, False)

    assert one == 50.0
    assert two == 65.0
    assert many == 100.0


def test_path_truncation_is_explained_as_lower_bound():
    _, reason = _path_value(1000, True)

    assert "At least 1000" in reason
    assert "safety limit" in reason


def test_contextual_assessment_returns_score_and_explanations():
    result = assess_contextual_risk(make_finding())

    assert result["context_score"] is not None
    assert 0 <= result["context_score"] <= 100

    assert result["contextual_risk_score"] is not None
    assert 0 <= result["contextual_risk_score"] <= 100

    assert result["contextual_risk_level"] in {
        "critical",
        "high",
        "medium",
        "low",
    }

    assert result["context_factors"].keys() == {
        "scope",
        "directness",
        "depth",
        "path_multiplicity",
    }

    assert any(
        "Production" in reason
        for reason in result["context_reasons"]
    )

    assert result["contextual_score_confidence"] == "high"


def test_missing_cvss_keeps_contextual_risk_unknown():
    result = assess_contextual_risk(
        make_finding(cvss_score=None)
    )

    assert result["context_score"] is not None
    assert result["contextual_risk_score"] is None
    assert result["contextual_risk_level"] == "unknown"


def test_missing_context_factors_are_omitted_and_remaining_weights_normalized():
    result = assess_contextual_risk(
        make_finding(
            dependency_scopes=[],
            dependency_depth=None,
            dependency_path_count=None,
            direct=None,
            remediation_status="unknown",
        )
    )

    assert result["context_score"] is None
    assert result["contextual_risk_score"] == 80.0
    assert result["contextual_risk_level"] == "high"
    assert result["contextual_score_confidence"] == "low"


def test_no_fix_has_higher_urgency_component_than_fix_available():
    with_fix = assess_contextual_risk(
        make_finding()
    )

    no_fix = assess_contextual_risk(
        make_finding(
            remediation_status="no_fix_available"
        )
    )

    assert (
        no_fix["contextual_risk_score"]
        > with_fix["contextual_risk_score"]
    )


def test_existing_baseline_fields_are_not_overwritten():
    finding = make_finding(
        risk_score=77.0,
        risk_level="high",
    )

    result = assess_contextual_risk(finding)

    assert result["contextual_risk_score"] is not None

    assert finding.risk_score == 77.0
    assert finding.risk_level == "high"