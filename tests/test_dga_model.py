import random
import string

from dga_model import DgaNgramModel, explain_label, load_model, score_labels


def _corpus():
    rng = random.Random(3)
    positives = [
        "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(14))
        for _ in range(40)
    ]
    negatives = [
        "office", "portal", "account", "support", "service", "cloud", "update",
        "backup", "storage", "stream", "video", "photo", "share", "drive",
        "docs", "search", "browser", "mobile", "download", "upload", "content",
        "media", "player", "store", "payment", "finance", "invoice", "order",
        "delivery", "news", "weather", "sports", "travel", "hotel", "flight",
        "booking", "ticket", "social", "friend", "message",
    ]
    return positives, negatives


def test_train_predict_explain_and_persist(tmp_path):
    positives, negatives = _corpus()
    model = DgaNgramModel(ngram_range=(2, 3), max_features=1000)
    model.fit(positives + negatives, [1] * len(positives) + [0] * len(negatives))

    probabilities = model.predict_proba(["x8f3kd92mz1q", "office"])
    assert len(probabilities) == 2
    assert all(0.0 <= p <= 1.0 for p in probabilities)

    explanation = model.explain("x8f3kd92mz1q", top_n=3)
    assert isinstance(explanation, list)
    assert all("ngram" in item and "weight" in item for item in explanation)

    path = tmp_path / "model.joblib"
    model.save(path)
    loaded = load_model(path)
    assert loaded is not None
    assert len(loaded.predict_proba(["x8f3kd92mz1q"])) == 1

    scores = score_labels(["x8f3kd92mz1q", "office"], path)
    assert set(scores) == {"x8f3kd92mz1q", "office"}
    assert isinstance(explain_label("x8f3kd92mz1q", path), list)


def test_missing_model_is_graceful(tmp_path):
    assert load_model(tmp_path / "missing.joblib") is None
    assert score_labels(["example"], tmp_path / "missing.joblib") == {}
    assert explain_label("example", tmp_path / "missing.joblib") == []
