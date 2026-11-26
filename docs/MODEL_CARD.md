# Model card: optional DGA character n-gram classifier

## Summary

`dga_model.py` adds an optional CPU-only classifier that estimates
`P(DGA)` for a second-level domain label. It is used as corroborating evidence
by the DGA detector when a model file is present. If no model is shipped, the
detector uses the explainable heuristic only.

## Model

| Item | Value |
|---|---|
| Type | TF-IDF character n-grams + logistic regression |
| n-gram range | 2-4 characters (`char_wb`) |
| Max features | 50,000 |
| Class weight | balanced |
| Persistence | joblib (`.joblib`) |
| Inference | CPU only, no network |
| Explainability | top positive n-grams per label via `DgaNgramModel.explain()` |

## Training

`train_dga_model.py` accepts two line-oriented files:

```bash
python train_dga_model.py \
  --positives data/dga_positives.txt \
  --negatives data/tranco_top_1000.txt \
  --out models/dga_ngram.joblib
```

- Positives should be labels from public DGA family corpora, not from the demo
  generator.
- Negatives should be popular benign labels (for example a Tranco snapshot).
- The script shuffles with a fixed seed, holds out `--test-size` (default 20%)
  and prints a classification report and ROC-AUC.

The offline demo corpus (`--demo`) is synthetic. On that corpus the reference
run produced ROC-AUC 0.998 and accuracy 0.986 on 1,200 held-out strings. **These
numbers are not a claim about real-world performance**; they only prove the
training pipeline works.

## Intended use

- Add signal for "pronounceable" DGA families whose label entropy looks
  English-like.
- Provide a probability and contributing n-grams that an analyst can review.

## Out of scope

- Standalone blocking decisions. The detector combines the model probability
  with the heuristic score and still requires a threshold.
- Detecting DGA domains that use dictionary words only.
- Non-DNS channels.

## Limitations and bias

- Character n-grams learn the training corpus's language and TLD habits. A
  model trained on English/popular-domain negatives will score non-English
  legitimate labels as more suspicious.
- Short labels (under `detectors.dga.min_label_len`) are skipped.
- Performance degrades on families not represented in training data.
- The demo model must not be deployed. Train on data that matches your
  environment and re-evaluate with `evaluate.py` plus a held-out real sample.

## Configuration

```yaml
detectors:
  dga:
    use_ml: true
    ml_model_path: "models/dga_ngram.joblib"
    ml_weight: 0.65
    ml_min_probability: 0.50
```

Set `use_ml: false` to use the heuristic alone. A missing or unreadable model
file silently falls back to the heuristic; it never fails ingestion.

## Privacy

Inference is local. No label is sent anywhere. Training files stay on the
machine. See [`PRIVACY.md`](PRIVACY.md).

## Review checklist before deployment

1. Train on a labelled corpus that does not overlap the evaluation set.
2. Report ROC-AUC, precision, recall and false-positive rate per family.
3. Compare against the heuristic alone on the same held-out sample.
4. Record the model hash and training-data provenance in the release notes.
5. Re-run `python evaluate.py` and the regression tests.
