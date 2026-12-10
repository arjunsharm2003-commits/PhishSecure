"""Accuracy of the OFFLINE URL layers on data/test_urls.csv (40 labelled URLs).

Layers 1 (official registry), 2 (lookalike) + 2b (hidden URLs / attack code), and 3
(ML model, only if ml/model.joblib exists). No network: Layer 4 is not used here.

"Phishing" is the positive class. A URL counts as flagged when its score is 30 or more
(suspicious or dangerous), the same line the extension uses for its WARN badge.

Run with output:  python -m pytest -q -s tests/test_url_accuracy.py
The table is saved to ml/results/test_urls_results.csv (per-URL scores in
ml/results/test_urls_detail.csv).
"""

import csv

from engine import config, scanner, scoring
from engine.layers import ml_model
from engine.scoring import total_score
from engine.url_utils import parse_url

REAL_GET_MODEL = ml_model._get_model  # saved before conftest swaps it for "no model"
CSV_PATH = config.DATA_FILES_DIR / "test_urls.csv"
RESULTS_DIR = config.PROJECT_ROOT / "ml" / "results"


def load_rows() -> list[dict]:
    with CSV_PATH.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def offline_score(url: str, use_ml: bool) -> int:
    """Score from Layers 1, 2, 2b (and 3 when use_ml)."""
    parsed = parse_url(url)
    reasons, is_official, _ = scanner.rule_layers(parsed)
    if use_ml:
        reasons += ml_model.check(parsed, is_official)
    return total_score(reasons)


def metrics(labels: list[bool], flagged: list[bool]) -> dict:
    tp = sum(a and b for a, b in zip(labels, flagged, strict=True))
    tn = sum(not a and not b for a, b in zip(labels, flagged, strict=True))
    fp = sum(not a and b for a, b in zip(labels, flagged, strict=True))
    fn = sum(a and not b for a, b in zip(labels, flagged, strict=True))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "urls": len(labels),
        "accuracy": round((tp + tn) / len(labels), 3),
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def test_offline_layers_accuracy_on_labelled_urls(monkeypatch):
    rows = load_rows()
    assert len(rows) == 40
    assert {r["label"] for r in rows} == {"legitimate", "phishing"}
    labels = [r["label"] == "phishing" for r in rows]

    configs = [("L1+L2 rules", False)]
    monkeypatch.setattr(ml_model, "_get_model", REAL_GET_MODEL)
    if ml_model.MODEL_PATH.exists() and ml_model.is_available():
        configs.append(("L1+L2+L3 rules+ML", True))
    else:
        print("\nml/model.joblib not found: run python ml/train.py to add the ML row")

    table, detail = [], []
    for name, use_ml in configs:
        scores = [offline_score(r["url"], use_ml) for r in rows]
        flagged = [s >= scoring.SAFE_BELOW for s in scores]
        table.append({"layers": name, **metrics(labels, flagged)})
        for row, score, is_flagged in zip(rows, scores, flagged, strict=True):
            detail.append(
                {
                    "layers": name,
                    "url": row["url"],
                    "label": row["label"],
                    "score": score,
                    "flagged": is_flagged,
                    "correct": is_flagged == (row["label"] == "phishing"),
                }
            )

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    for path, data in (
        (RESULTS_DIR / "test_urls_results.csv", table),
        (RESULTS_DIR / "test_urls_detail.csv", detail),
    ):
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(data[0]))
            writer.writeheader()
            writer.writerows(data)

    header = f"{'layers':<20}" + "".join(f"{h:>7}" for h in ("acc", "prec", "rec", "f1"))
    header += "".join(f"{h:>5}" for h in ("TP", "FP", "TN", "FN"))
    print("\n" + header)
    for t in table:
        print(
            f"{t['layers']:<20}{t['accuracy']:>7}{t['precision']:>7}{t['recall']:>7}{t['f1']:>7}"
            f"{t['tp']:>5}{t['fp']:>5}{t['tn']:>5}{t['fn']:>5}"
        )
    for d in detail:
        if not d["correct"]:
            print(f"  missed ({d['layers']}): {d['label']:<10} score {d['score']:>3}  {d['url']}")

    rules = table[0]
    assert rules["fp"] == 0  # a real bank / government site must never be flagged
    assert rules["accuracy"] >= 0.85
