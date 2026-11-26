import pandas as pd

from evaluate import (
    _flagged_hosts_for, _flagged_pairs_for, evaluate_against_ground_truth,
    evaluate_seeds, wilson_interval,
)


def test_evaluate_reports_precision_recall_f1(synthetic, alerts):
    result = evaluate_against_ground_truth(synthetic, alerts)
    assert result is not None
    frame = result["per_scenario"]
    for column in ["recall", "precision", "f1", "recall_ci_low", "recall_ci_high"]:
        assert column in frame.columns

    dga = frame[frame["scenario"] == "dga"].iloc[0]
    assert dga["recall"] >= 0.80
    assert dga["precision"] >= 0.95
    # Every injected scenario except DGA is deterministic in the generator.
    others = frame[frame["scenario"] != "dga"]
    assert (others["recall"] == 1.0).all()
    assert result["false_positive_rate"] == 0.0


def test_evaluate_returns_none_without_labels(synthetic):
    stripped = synthetic.drop(columns=["ground_truth_label"])
    assert evaluate_against_ground_truth(stripped, pd.DataFrame()) is None


def test_wilson_interval():
    assert wilson_interval(0, 0) == (0.0, 0.0)
    low, high = wilson_interval(5, 10)
    assert low < 0.5 < high
    assert 0.0 <= low <= high <= 1.0


def test_flagged_helpers_and_empty_alerts(synthetic):
    alerts = pd.DataFrame([
        {"detector": "dga", "src_ip": "10.0.0.1;10.0.0.2", "domain": "a.example.com;b.example.net"},
    ])
    assert ("10.0.0.1", "example.com") in _flagged_pairs_for(alerts, "dga")
    assert _flagged_hosts_for(alerts, "dga") == {"10.0.0.1", "10.0.0.2"}

    result = evaluate_against_ground_truth(synthetic, pd.DataFrame())
    assert result is not None
    assert result["overall"]["alerts"] == 0


def test_multi_seed_summary():
    result = evaluate_seeds([42], hours=1, benign_hosts=2)
    assert len(result["per_seed"]) == 1
    assert "macro_recall" in result["summary"]
