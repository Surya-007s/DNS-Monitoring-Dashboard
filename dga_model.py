"""
dga_model.py
============
Optional character n-gram DGA classifier (week 5).

The heuristic DGA score in detectors.py is explainable and cheap, but it
misses "pronounceable" DGA families whose labels have near-English entropy.
This module adds a small CPU-only logistic-regression model over character
n-grams, persisted with joblib.  It is optional: if no model file exists the
detector silently falls back to the heuristic.

Design constraints:
  * CPU only, no network at inference time.
  * Calibrated probability (LogisticRegression + TF-IDF).
  * Top contributing n-grams can be returned for explainability.
  * Training data is supplied by the caller; see train_dga_model.py.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

try:
    import joblib
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    _SKLEARN_AVAILABLE = True
except Exception:  # pragma: no cover - optional dependency
    _SKLEARN_AVAILABLE = False


class DgaNgramModel:
    """TF-IDF character n-grams + logistic regression."""

    def __init__(self, ngram_range=(2, 4), max_features=50_000, C=1.0):
        if not _SKLEARN_AVAILABLE:
            raise ImportError("scikit-learn and joblib are required for the DGA model")
        self.pipeline = Pipeline([
            ("tfidf", TfidfVectorizer(
                analyzer="char_wb", ngram_range=ngram_range,
                max_features=max_features, min_df=1, lowercase=True,
            )),
            ("clf", LogisticRegression(max_iter=1000, C=C, class_weight="balanced")),
        ])
        self.ngram_range = ngram_range

    def fit(self, labels, y):
        self.pipeline.fit(labels, y)
        return self

    def predict_proba(self, labels):
        return self.pipeline.predict_proba(labels)[:, 1]

    def explain(self, label: str, top_n: int = 5):
        """Return the n-grams that pushed this label towards 'DGA'."""
        vectorizer = self.pipeline.named_steps["tfidf"]
        clf = self.pipeline.named_steps["clf"]
        matrix = vectorizer.transform([label])
        names = vectorizer.get_feature_names_out()
        coef = clf.coef_[0]
        row = matrix.tocoo()
        contributions = [
            (names[col], float(value * coef[col]))
            for col, value in zip(row.col, row.data)
        ]
        contributions.sort(key=lambda item: item[1], reverse=True)
        return [
            {"ngram": ngram, "weight": round(weight, 4)}
            for ngram, weight in contributions[:top_n]
            if weight > 0
        ]

    def save(self, path: str | Path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)

    @classmethod
    def load(cls, path: str | Path):
        return joblib.load(path)


@lru_cache(maxsize=4)
def _load_cached(path_str: str, mtime_ns: int):
    del mtime_ns
    return DgaNgramModel.load(path_str)


def load_model(path: str | Path):
    """Load a persisted model, or None when it does not exist / sklearn is absent."""
    if not _SKLEARN_AVAILABLE:
        return None
    path = Path(path)
    if not path.exists():
        return None
    try:
        return _load_cached(str(path), path.stat().st_mtime_ns)
    except Exception:
        return None


def score_labels(labels, model_path: str | Path) -> dict[str, float]:
    """Return {label: P(DGA)} for the given second-level labels."""
    model = load_model(model_path)
    if model is None or not labels:
        return {}
    unique = list(dict.fromkeys(labels))
    try:
        probabilities = model.predict_proba(unique)
    except Exception:
        return {}
    return {label: float(prob) for label, prob in zip(unique, probabilities)}


def explain_label(label: str, model_path: str | Path, top_n: int = 5):
    model = load_model(model_path)
    if model is None:
        return []
    try:
        return model.explain(label, top_n=top_n)
    except Exception:
        return []
