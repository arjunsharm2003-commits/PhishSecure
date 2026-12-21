"""Extra graphs for the project report, saved to ml/results/.

Run from the project folder:  python ml/report_plots.py   (about 2-4 minutes)

It reuses ml/train.py (same PhiUSIIL split, same bias fix, same three models) and
ml/features.py (same features), so every graph matches the numbers in metrics.json.
Only ml/model.joblib (HistGradientBoosting) is saved by train.py, so RandomForest and
LogisticRegression are simply retrained here. Nothing in the engine changes.

Graphs (all black/grey, readable when printed in black and white):
  class_distribution.png      phishing vs legitimate URLs after removing duplicates
  roc_all.png                 ROC curves of the 3 models on one graph
  pr_all.png                  precision-recall curves of the 3 models
  confusion_all.png           the 3 confusion matrices side by side
  permutation_importance.png  top 15 features of HistGradientBoosting
  learning_curve.png          HistGradientBoosting trained on 10% ... 100% of the data
  model_comparison.png        accuracy, F1, file size and prediction time (comparison.csv)
  bias_check.png              the path bias and the 5 check URLs before / after the fix
"""

import json
import random
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import matplotlib  # noqa: E402

matplotlib.use("Agg")  # draw to files, no window
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.base import clone  # noqa: E402
from sklearn.inspection import permutation_importance  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    accuracy_score,
    auc,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    roc_curve,
)

from ml.features import FEATURE_NAMES  # noqa: E402
from ml.train import RESULTS_DIR, SEED, augment, load_split, make_models, to_matrix  # noqa: E402

DPI = 200
# Each model gets its own line style so the curves can be told apart without colour.
STYLES = {
    "HistGradientBoosting": {"color": "black", "linestyle": "-", "linewidth": 2.0},
    "RandomForest": {"color": "dimgray", "linestyle": "--", "linewidth": 1.6},
    "LogisticRegression": {"color": "gray", "linestyle": ":", "linewidth": 2.0},
}
PERMUTATION_SAMPLE = 20_000  # test URLs used for permutation importance (keeps it quick)
LEARNING_FRACTIONS = [0.1, 0.2, 0.4, 0.6, 0.8, 1.0]

plt.rcParams.update({"font.size": 10, "axes.edgecolor": "black", "savefig.facecolor": "white"})


def save(fig, name: str) -> None:
    fig.tight_layout()
    fig.savefig(RESULTS_DIR / name, dpi=DPI)
    plt.close(fig)
    print("  saved", name)


def plot_class_distribution(metrics: dict) -> None:
    data = metrics["dataset"]
    counts = [data["legitimate"], data["phishing"]]
    fig, ax = plt.subplots(figsize=(5.0, 3.4))
    bars = ax.bar(["Legitimate", "Phishing"], counts, color=["white", "gray"], edgecolor="black")
    for bar, n in zip(bars, counts, strict=True):
        share = n / sum(counts) * 100
        ax.text(bar.get_x() + bar.get_width() / 2, n, f"{n:,}\n({share:.1f}%)",
                ha="center", va="bottom")  # fmt: skip
    ax.set_ylabel("Number of URLs")
    ax.set_ylim(0, max(counts) * 1.25)
    ax.set_title(f"PhiUSIIL after removing duplicates ({sum(counts):,} URLs)")
    save(fig, "class_distribution.png")


def plot_roc_pr(fitted: dict, x_test, y_test) -> None:
    fig, ax = plt.subplots(figsize=(5.2, 4.4))
    for name, model in fitted.items():
        prob = model.predict_proba(x_test)[:, 1]
        fpr, tpr, _ = roc_curve(y_test, prob)
        ax.plot(fpr, tpr, label=f"{name} (AUC = {auc(fpr, tpr):.4f})", **STYLES[name])
    ax.plot([0, 1], [0, 1], color="silver", linewidth=1, linestyle="-.", label="Random guess")
    ax.set_xlabel("False positive rate")
    ax.set_ylabel("True positive rate (recall)")
    ax.set_title("ROC curves (PhiUSIIL test split)")
    ax.legend(loc="lower right", fontsize=8)
    save(fig, "roc_all.png")

    fig, ax = plt.subplots(figsize=(5.2, 4.4))
    for name, model in fitted.items():
        prob = model.predict_proba(x_test)[:, 1]
        precision, recall, _ = precision_recall_curve(y_test, prob)
        ax.plot(recall, precision, label=f"{name} (area = {auc(recall, precision):.4f})",
                **STYLES[name])  # fmt: skip
    base = y_test.mean()
    ax.axhline(base, color="silver", linewidth=1, linestyle="-.",
               label=f"Share of phishing ({base:.3f})")  # fmt: skip
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_ylim(0, 1.02)
    ax.set_title("Precision-recall curves (PhiUSIIL test split)")
    ax.legend(loc="lower left", fontsize=8)
    save(fig, "pr_all.png")


def plot_confusion(fitted: dict, x_test, y_test) -> None:
    fig, axes = plt.subplots(1, 3, figsize=(10.5, 3.6))
    for ax, (name, model) in zip(axes, fitted.items(), strict=True):
        pred = (model.predict_proba(x_test)[:, 1] >= 0.5).astype(int)
        cm = confusion_matrix(y_test, pred)
        ax.imshow(cm, cmap="Greys", vmin=0, vmax=cm.max() * 1.6)
        for i in range(2):
            for j in range(2):
                ax.text(j, i, f"{cm[i, j]:,}", ha="center", va="center", fontsize=11,
                        fontweight="bold")  # fmt: skip
        ax.set_xticks([0, 1], ["legitimate", "phishing"])
        ax.set_yticks([0, 1], ["legitimate", "phishing"])
        ax.set_xlabel("Predicted")
        ax.set_ylabel("Actual")
        ax.set_title(name, fontsize=10)
    save(fig, "confusion_all.png")


def plot_permutation(model, x_test, y_test) -> None:
    rng = np.random.default_rng(SEED)
    rows = rng.choice(len(y_test), size=min(PERMUTATION_SAMPLE, len(y_test)), replace=False)
    result = permutation_importance(
        model, x_test[rows], y_test[rows], n_repeats=5, random_state=SEED, n_jobs=-1
    )
    order = np.argsort(result.importances_mean)[::-1][:15][::-1]  # top 15, biggest on top
    fig, ax = plt.subplots(figsize=(6.4, 4.8))
    ax.barh([FEATURE_NAMES[i] for i in order], result.importances_mean[order],
            xerr=result.importances_std[order], color="gray", edgecolor="black")  # fmt: skip
    ax.set_xlabel("Drop in accuracy when the feature is shuffled")
    ax.set_title(f"Top 15 features ({len(rows):,} test URLs, 5 repeats)", fontsize=10)
    save(fig, "permutation_importance.png")
    top = [(FEATURE_NAMES[i], round(float(result.importances_mean[i]), 4)) for i in order[::-1]]
    print("  top features:", top[:5])


def plot_learning_curve(x_train, y_train, x_test, y_test) -> None:
    rng = np.random.default_rng(SEED)
    order = rng.permutation(len(y_train))
    train_acc, test_acc, sizes = [], [], []
    base = make_models()["HistGradientBoosting"]
    for fraction in LEARNING_FRACTIONS:
        rows = order[: int(len(order) * fraction)]
        model = clone(base).fit(x_train[rows], y_train[rows])
        sizes.append(len(rows))
        train_acc.append(accuracy_score(y_train[rows], model.predict(x_train[rows])))
        test_acc.append(accuracy_score(y_test, model.predict(x_test)))
    fig, ax = plt.subplots(figsize=(5.4, 3.8))
    ax.plot(sizes, train_acc, "k-o", label="Training accuracy (on the URLs it learned from)")
    ax.plot(sizes, test_acc, "k--s", label="Test accuracy (unseen 20% split)")
    ax.set_xlabel("Number of training URLs")
    ax.set_ylabel("Accuracy")
    ax.set_title("HistGradientBoosting learning curve")
    ax.legend(loc="lower right", fontsize=8)
    ax.grid(color="lightgray", linewidth=0.5)
    save(fig, "learning_curve.png")
    for n, a, b in zip(sizes, train_acc, test_acc, strict=True):
        print(f"  learning curve {n:>7,} train {a:.4f} test {b:.4f}")


def plot_model_comparison() -> None:
    table = pd.read_csv(RESULTS_DIR / "comparison.csv")
    table = table[~table["model"].str.contains("no bias fix")]
    names = ["HGB", "RF", "LR"]  # same order as the CSV rows
    panels = [
        ("accuracy", "Accuracy", "{:.4f}", False),
        ("f1", "F1 score", "{:.4f}", False),
        ("size_kb", "Model file size (KB, log scale)", "{:,.1f}", True),
        ("ms_per_url", "Prediction time (ms per URL)", "{:.3f}", False),
    ]
    fig, axes = plt.subplots(1, 4, figsize=(11, 3.4))
    for ax, (column, title, fmt, log) in zip(axes, panels, strict=True):
        values = table[column].to_list()
        bars = ax.bar(names, values, color=["black", "gray", "white"], edgecolor="black")
        if log:
            ax.set_yscale("log")
            ax.set_ylim(1, max(values) * 8)  # room for the value label above the bar
        for bar, v in zip(bars, values, strict=True):
            ax.text(bar.get_x() + bar.get_width() / 2, v, fmt.format(v), ha="center",
                    va="bottom", fontsize=8)  # fmt: skip
        ax.set_title(title, fontsize=9)
        if not log:
            ax.set_ylim(0, max(values) * 1.2)
    fig.suptitle("HGB = HistGradientBoosting, RF = RandomForest, LR = LogisticRegression",
                 fontsize=9)  # fmt: skip
    save(fig, "model_comparison.png")


def plot_bias_check(metrics: dict) -> None:
    bias = metrics["bias_check"]
    before = metrics["baseline_without_bias_fix"]["bias_check_scores"]
    after = metrics["models"]["HistGradientBoosting"]["bias_check_scores"]
    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(10.5, 3.9), gridspec_kw={"width_ratios": [1, 1.6]}
    )

    groups = ["Legitimate", "Phishing"]
    original = [bias["share_with_path_original"]["legitimate"] * 100,
                bias["share_with_path_original"]["phishing"] * 100]  # fmt: skip
    fixed = [bias["share_with_path_after_fix_train"]["legitimate"] * 100,
             bias["share_with_path_after_fix_train"]["phishing"] * 100]  # fmt: skip
    x = np.arange(2)
    b1 = ax1.bar(x - 0.2, original, 0.4, color="white", edgecolor="black", label="Original data")
    b2 = ax1.bar(
        x + 0.2, fixed, 0.4, color="gray", edgecolor="black", label="After the fix (train)"
    )
    for bar in [*b1, *b2]:
        ax1.text(bar.get_x() + bar.get_width() / 2, bar.get_height(), f"{bar.get_height():.1f}%",
                 ha="center", va="bottom", fontsize=8)  # fmt: skip
    ax1.set_xticks(x, groups)
    ax1.set_ylabel("URLs that have a path (%)")
    ax1.set_ylim(0, 65)
    ax1.set_title("Share of URLs with a path", fontsize=10)
    ax1.legend(fontsize=8, loc="upper right")

    urls = list(before)
    labels = [u.replace("https://", "") for u in urls]
    y = np.arange(len(urls))
    ax2.barh(y + 0.2, [before[u] for u in urls], 0.4, color="black", label="Before the fix")
    ax2.barh(y - 0.2, [after[u] for u in urls], 0.4, color="lightgray", edgecolor="black",
             label="After the fix")  # fmt: skip
    for i, u in enumerate(urls):
        ax2.text(before[u] + 1, i + 0.2, f"{before[u]:.0f}", va="center", fontsize=8)
        ax2.text(after[u] + 1, i - 0.2, f"{after[u]:.1f}", va="center", fontsize=8)
    ax2.axvline(50, color="gray", linestyle="--", linewidth=1)
    ax2.text(51, len(urls) - 0.45, "0.5 = ML points start", fontsize=7, color="dimgray")
    ax2.set_yticks(y, labels, fontsize=8)
    ax2.set_xlim(0, 112)
    ax2.set_xlabel("ML phishing score (0-100)")
    ax2.set_title("5 real legitimate URLs: ML score", fontsize=10)
    ax2.legend(fontsize=8, loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=2)
    ax2.invert_yaxis()
    save(fig, "bias_check.png")


def main() -> None:
    metrics = json.loads((RESULTS_DIR / "metrics.json").read_text(encoding="utf-8"))
    print("Graphs from metrics.json / comparison.csv ...")
    plot_class_distribution(metrics)
    plot_model_comparison()
    plot_bias_check(metrics)

    print("Reading PhiUSIIL and making the same split as ml/train.py ...")
    _, _, _, url_train, url_test, y_train, y_test = load_split()
    url_train_aug = augment(url_train, y_train, random.Random(SEED))
    print("Computing features ...")
    x_train = to_matrix(url_train_aug)
    x_test = to_matrix(url_test)

    fitted = {}
    for name, model in make_models().items():
        print(f"Training {name} ...")
        fitted[name] = model.fit(x_train, y_train)
        pred = model.predict(x_test)
        # Should match ml/results/metrics.json ("test_original"), as the same seed is used.
        print(f"  accuracy {accuracy_score(y_test, pred):.4f}  f1 {f1_score(y_test, pred):.4f}")

    plot_roc_pr(fitted, x_test, y_test)
    plot_confusion(fitted, x_test, y_test)
    plot_permutation(fitted["HistGradientBoosting"], x_test, y_test)
    plot_learning_curve(x_train, y_train, x_test, y_test)
    print("Done: graphs are in ml/results/")


if __name__ == "__main__":
    main()
