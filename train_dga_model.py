"""
train_dga_model.py
==================
Train the optional character n-gram DGA classifier.

Real use (recommended):
    python train_dga_model.py \
        --positives data/dga_positives.txt \
        --negatives data/tranco_top_1000.txt \
        --out models/dga_ngram.joblib

Each input file is one label/domain per line; comments (#) are ignored.
Positive files should come from public DGA family corpora (e.g. reimplemented
families or an open feed) and must NOT overlap with the demo generator.
Negatives should be popular/benign domains (Tranco snapshot).

Offline demo (no external data):
    python train_dga_model.py --demo --out models/dga_ngram.joblib

The demo model is trained on synthetic strings only. It exists to exercise
the pipeline, not to make accuracy claims; see docs/MODEL_CARD.md.
"""

from __future__ import annotations

import argparse
import random
import string
from pathlib import Path

from config import get_config
from dga_model import DgaNgramModel

CONSONANTS = "bcdfghjklmnpqrstvwxyz"
VOWELS = "aeiou"


def read_labels(path: str) -> list[str]:
    labels = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue
        # Accept either bare labels or full domains.
        labels.append(line.split(".")[0])
    return labels


def demo_positives(n: int = 3000, seed: int = 7) -> list[str]:
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        style = rng.choice(["random", "hex", "base32", "pronounceable"])
        if style == "random":
            length = rng.randint(8, 22)
            out.append("".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(length)))
        elif style == "hex":
            out.append("".join(rng.choice("0123456789abcdef") for _ in range(rng.randint(12, 32))))
        elif style == "base32":
            out.append("".join(rng.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(rng.randint(12, 26))))
        else:
            length = rng.randint(10, 20)
            label = "".join(
                rng.choice(CONSONANTS) if i % 2 == 0 else rng.choice(VOWELS)
                for i in range(length)
            )
            out.append(label)
    return out


def demo_negatives(n: int = 3000, seed: int = 11) -> list[str]:
    cfg = get_config()
    base = [d.split(".")[0] for d in cfg.allowlists.domains]
    rng = random.Random(seed)
    words = [
        "office", "secure", "portal", "account", "support", "service", "cloud",
        "update", "backup", "storage", "stream", "video", "photo", "share",
        "drive", "docs", "search", "browser", "mobile", "download", "upload",
        "content", "media", "player", "store", "payment", "finance", "invoice",
        "order", "delivery", "news", "weather", "sports", "travel", "hotel",
        "flight", "booking", "ticket", "social", "friend", "message", "chat",
        "group", "event", "calendar", "meeting", "project", "team", "task",
        "report", "dashboard", "monitor", "alert", "status", "india", "bank",
    ]
    out = list(base)
    while len(out) < n:
        a = rng.choice(words)
        b = rng.choice(words)
        sep = rng.choice(["", "-", "."])
        out.append(f"{a}{sep}{b}")
    return out[:n]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--positives", help="file of DGA labels/domains")
    parser.add_argument("--negatives", help="file of benign labels/domains")
    parser.add_argument("--out", default="models/dga_ngram.joblib")
    parser.add_argument("--demo", action="store_true", help="train on synthetic demo corpus")
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()

    if args.demo or not (args.positives and args.negatives):
        if not args.demo:
            print("No --positives/--negatives supplied; using --demo corpus.")
        positives = demo_positives(seed=args.seed)
        negatives = demo_negatives(seed=args.seed + 1)
        source = "synthetic demo corpus"
    else:
        positives = read_labels(args.positives)
        negatives = read_labels(args.negatives)
        source = f"{args.positives} / {args.negatives}"

    if not positives or not negatives:
        raise SystemExit("Need at least one positive and one negative label")

    labels = positives + negatives
    y = [1] * len(positives) + [0] * len(negatives)
    combined = list(zip(labels, y))
    random.Random(args.seed).shuffle(combined)
    split = int(len(combined) * (1 - args.test_size))
    train, test = combined[:split], combined[split:]

    model = DgaNgramModel()
    model.fit([x[0] for x in train], [x[1] for x in train])

    from sklearn.metrics import classification_report, roc_auc_score
    test_labels = [x[0] for x in test]
    test_y = [x[1] for x in test]
    probs = model.predict_proba(test_labels)
    preds = [1 if p >= 0.5 else 0 for p in probs]
    auc = roc_auc_score(test_y, probs)
    print(f"Training source: {source}")
    print(f"Train={len(train)}  Test={len(test)}  ROC-AUC={auc:.3f}")
    print(classification_report(test_y, preds, digits=3, target_names=["benign", "dga"]))

    model.save(args.out)
    print(f"Saved model to {args.out}")


if __name__ == "__main__":
    main()
