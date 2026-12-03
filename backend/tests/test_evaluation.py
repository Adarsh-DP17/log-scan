"""Phase 5: the evaluation harness itself, so a regression in parsing, integrity, traceability
or scenario reconstruction fails CI."""
import pytest

from evaluation.run import evaluate, prf, report, run
from app.synthetic import SCENARIOS


def test_prf():
    assert prf(8, 2, 2) == {"precision": 0.8, "recall": 0.8, "f1": pytest.approx(0.8), "tp": 8, "fp": 2, "fn": 2}
    assert prf(0, 0, 5)["f1"] == 0.0


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_scenario_meets_hard_targets(name, tmp_path):
    r = evaluate(name, 1, tmp_path)
    assert r["integrity"] == {"unchanged_match": True, "tamper_detected": True}
    assert r["parser"]["field_accuracy"] >= 0.95
    assert r["timeline"]["ordering"] >= 0.95
    assert r["traceability"] == 1.0
    assert r["stages"]["detected"] == r["stages"]["total"]
    rc = r["reconstruction"]
    assert rc["chain_found"] and rc["stages_in_chain"] == rc["stages_total"] and rc["order_correct"]
    assert r["findings"]["expected_detectors_missing"] == []
    assert r["anomaly_windows"]["top1_malicious"]  # the attack window scores highest


def test_report_renders(tmp_path):
    md = report(run([1], [0.05]))
    assert "## PRD targets" in md and "Threats to validity" in md
