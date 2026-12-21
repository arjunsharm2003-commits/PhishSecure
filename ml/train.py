"""Train the Layer 3 URL model on PhiUSIIL and write the report numbers to ml/results/.

Run from the project folder:  python ml/train.py

Steps
1. Read only the URL and label columns (the dataset's precomputed columns are NOT used).
2. 80/20 stratified split, random_state=42.
3. Bias fix: in PhiUSIIL every legitimate URL is a bare "https://www.<site>" homepage,
   so "has a path" alone would mean "phishing". We give 50% of the legitimate TRAINING
   URLs a realistic path (and 25% a common subdomain instead of "www").
   ml/features.py also ignores the scheme and "www." for the same reason.
4. Train HistGradientBoosting (production), RandomForest and LogisticRegression.
5. Save metrics JSON, comparison CSV, confusion matrix + ROC plots, size and latency.
6. Save the HistGradientBoosting model to ml/model.joblib for the engine.

Labels: PhiUSIIL uses 1 = legitimate, 0 = phishing. We flip it so 1 = PHISHING
(the "positive" class for precision/recall is the thing we want to catch).
"""

import io
import json
import random
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

# Allow "python ml/train.py": put the project folder on the import path so that
# "ml.features" and "engine.url_utils" can be imported.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import joblib  # noqa: E402
import matplotlib  # noqa: E402

matplotlib.use("Agg")  # draw plots to files, no window
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    ConfusionMatrixDisplay,
    RocCurveDisplay,
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split  # noqa: E402
from sklearn.pipeline import make_pipeline  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402

from ml.features import FEATURE_NAMES, url_features  # noqa: E402

DATA_FILE = PROJECT_ROOT / "ml" / "data" / "PhiUSIIL_Phishing_URL_Dataset.csv"
RESULTS_DIR = PROJECT_ROOT / "ml" / "results"
MODEL_FILE = PROJECT_ROOT / "ml" / "model.joblib"
SEED = 42

# Real-world URLs used to check the path / "www" bias (score should be LOW for all).
BIAS_CHECK_URLS = [
    "https://sbi.bank.in/login",
    "https://www.onlinesbi.sbi/personal",
    "https://github.com/settings/profile",
    "https://www.amazon.in/gp/cart",
    "https://accounts.google.com/signin",
]

# --- Bias fix: realistic paths and subdomains for legitimate URLs ------------
AUGMENT_PATH_SHARE = 0.50  # share of legitimate training URLs that get a path
AUGMENT_SUBDOMAIN_SHARE = 0.25  # share whose "www." is swapped for a common subdomain

# Words that appear in ordinary paths on real websites.
PATH_WORDS = [
    "login", "signin", "account", "settings", "profile", "cart", "checkout", "products",
    "product", "search", "help", "support", "about", "contact", "blog", "news", "docs",
    "category", "orders", "user", "dashboard", "home", "en", "en-in", "in", "shop",
    "store", "p", "item", "watch", "articles", "careers", "privacy", "terms", "faq",
    "personal", "business", "gp", "my", "services", "events", "video", "download",
    "pricing", "features", "team", "jobs", "wiki", "forum", "results", "2024", "2025",
]  # fmt: skip
QUERY_KEYS = ["q", "id", "ref", "page", "lang", "sort", "utm_source", "tab", "s"]
FILE_ENDINGS = [".html", ".php", ".aspx", ".htm"]
SUBDOMAINS = ["accounts", "m", "mail", "app", "shop", "blog", "support", "help", "docs",
              "news", "my", "en", "store"]  # fmt: skip


def random_legit_path(rng: random.Random) -> str:
    """A plausible path for a real website, e.g. /products/12345?ref=home."""
    segments = []
    for _ in range(rng.choice([1, 1, 2, 2, 3, 4])):
        kind = rng.random()
        if kind < 0.55:
            segments.append(rng.choice(PATH_WORDS))
        elif kind < 0.80:  # a slug like "how-to-reset-password"
            segments.append("-".join(rng.sample(PATH_WORDS, rng.randint(2, 5))))
        else:  # a numeric id
            segments.append(str(rng.randint(10, 10 ** rng.randint(3, 9))))
    path = "/" + "/".join(segments)
    if rng.random() < 0.10:
        path += rng.choice(FILE_ENDINGS)
    elif rng.random() < 0.20:
        path += "/"
    if rng.random() < 0.25:
        pairs = [
            f"{k}={rng.choice(PATH_WORDS + [str(rng.randint(1, 99999))])}"
            for k in rng.sample(QUERY_KEYS, rng.randint(1, 3))
        ]
        path += "?" + "&".join(pairs)
    return path


def augment_legit(url: str, rng: random.Random) -> str:
    """Maybe swap "www." for a common subdomain, maybe add a realistic path."""
    parts = urlsplit(url)
    host = parts.netloc
    if host.startswith("www.") and rng.random() < AUGMENT_SUBDOMAIN_SHARE:
        host = rng.choice(SUBDOMAINS) + host[3:]
    path = parts.path
    if rng.random() < AUGMENT_PATH_SHARE:
        path = random_legit_path(rng)
    return f"{parts.scheme}://{host}{path}"


def has_path(url: str) -> bool:
    parts = urlsplit(url if "://" in url else "http://" + url)
    return parts.path not in ("", "/") or bool(parts.query)


def path_share(urls: pd.Series, labels: np.ndarray) -> dict:
    """Share of URLs with a path, per class."""
    flags = urls.map(has_path).to_numpy()
    return {
        "legitimate": round(float(flags[labels == 0].mean()), 4),
        "phishing": round(float(flags[labels == 1].mean()), 4),
    }


def to_matrix(urls) -> np.ndarray:
    return np.array([url_features(u) for u in urls], dtype=np.float64)


# --- Models ------------------------------------------------------------------
def make_models() -> dict:
    return {
        "HistGradientBoosting": HistGradientBoostingClassifier(random_state=SEED),
        "RandomForest": RandomForestClassifier(
            n_estimators=100, max_depth=20, n_jobs=-1, random_state=SEED
        ),
        # Linear model needs scaled inputs.
        "LogisticRegression": make_pipeline(
            StandardScaler(), LogisticRegression(max_iter=2000, random_state=SEED)
        ),
    }


def evaluate(model, x: np.ndarray, y: np.ndarray) -> dict:
    prob = model.predict_proba(x)[:, 1]
    pred = (prob >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred).ravel()
    return {
        "accuracy": round(accuracy_score(y, pred), 4),
        "precision": round(precision_score(y, pred), 4),
        "recall": round(recall_score(y, pred), 4),
        "f1": round(f1_score(y, pred), 4),
        "roc_auc": round(roc_auc_score(y, prob), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def model_size_kb(model) -> float:
    buffer = io.BytesIO()
    joblib.dump(model, buffer, compress=3)
    return round(buffer.tell() / 1024, 1)


def latency_ms(model, urls: list[str]) -> float:
    """Average time for ONE URL, end to end: feature extraction + predict_proba."""
    model.predict_proba(to_matrix(urls[:1]))  # warm-up
    start = time.perf_counter()
    for url in urls:
        model.predict_proba(np.array([url_features(url)]))
    return round((time.perf_counter() - start) * 1000 / len(urls), 3)


def bias_scores(model) -> dict:
    """ML score (0-100 = phishing probability in %) for the real-world check URLs."""
    probs = model.predict_proba(to_matrix(BIAS_CHECK_URLS))[:, 1]
    return {url: round(float(p) * 100, 1) for url, p in zip(BIAS_CHECK_URLS, probs, strict=True)}


def augment(urls: pd.Series, labels: np.ndarray, seed_rng: random.Random) -> pd.Series:
    """Augmented copy: legitimate URLs get paths/subdomains, phishing URLs unchanged."""
    return pd.Series(
        [augment_legit(u, seed_rng) if lab == 0 else u for u, lab in zip(urls, labels, strict=True)]
    )


def load_split():
    """Read PhiUSIIL (URL + label only) and make the 80/20 stratified split (seed 42).

    Shared with ml/report_plots.py so the report graphs use exactly the same split.
    Returns (df, urls_all, y_all, url_train, url_test, y_train, y_test).
    """
    df = pd.read_csv(DATA_FILE, usecols=["URL", "label"], encoding="utf-8-sig")
    df = df.dropna().drop_duplicates(subset="URL")
    y_all = (1 - df["label"].to_numpy()).astype(int)  # flip: 1 = phishing
    urls_all = df["URL"].astype(str)
    url_train, url_test, y_train, y_test = train_test_split(
        urls_all, y_all, test_size=0.20, stratify=y_all, random_state=SEED
    )
    return (
        df,
        urls_all,
        y_all,
        url_train.reset_index(drop=True),
        url_test.reset_index(drop=True),
        y_train,
        y_test,
    )


def main() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    rng = random.Random(SEED)

    print("Reading URL + label columns ...")
    df, urls_all, y_all, url_train, url_test, y_train, y_test = load_split()

    url_train_aug = augment(url_train, y_train, rng)
    url_test_aug = augment(url_test, y_test, random.Random(SEED + 1))

    print("Computing features ...")
    t0 = time.perf_counter()
    x_train_raw = to_matrix(url_train)
    x_train_aug = to_matrix(url_train_aug)
    x_test_raw = to_matrix(url_test)
    x_test_aug = to_matrix(url_test_aug)
    print(f"  {len(url_train) * 2 + len(url_test) * 2} URLs in {time.perf_counter() - t0:.1f} s")

    # 1) Baseline: HistGradientBoosting on the raw (biased) data, for the report.
    print("Training baseline (no bias fix) ...")
    baseline = HistGradientBoostingClassifier(random_state=SEED).fit(x_train_raw, y_train)

    # 2) The three models on the bias-fixed training data.
    results, fitted = {}, {}
    latency_urls = list(url_test.sample(500, random_state=SEED))
    for name, model in make_models().items():
        print(f"Training {name} ...")
        t0 = time.perf_counter()
        model.fit(x_train_aug, y_train)
        train_seconds = round(time.perf_counter() - t0, 1)
        fitted[name] = model
        results[name] = {
            "train_seconds": train_seconds,
            "test_original": evaluate(model, x_test_raw, y_test),
            "test_with_paths": evaluate(model, x_test_aug, y_test),
            "model_size_kb": model_size_kb(model),
            "latency_ms_per_url": latency_ms(model, latency_urls),
            "bias_check_scores": bias_scores(model),
        }

    baseline_result = {
        "test_original": evaluate(baseline, x_test_raw, y_test),
        "test_with_paths": evaluate(baseline, x_test_aug, y_test),
        "model_size_kb": model_size_kb(baseline),
        "latency_ms_per_url": latency_ms(baseline, latency_urls),
        "bias_check_scores": bias_scores(baseline),
    }

    # --- Save the production model ---
    production = fitted["HistGradientBoosting"]
    joblib.dump({"model": production, "feature_names": FEATURE_NAMES}, MODEL_FILE, compress=3)

    # --- Comparison table (CSV) ---
    rows = []
    for name, r in [("HistGradientBoosting (no bias fix)", baseline_result), *results.items()]:
        orig, aug = r["test_original"], r["test_with_paths"]
        rows.append(
            {
                "model": name,
                "accuracy": orig["accuracy"],
                "precision": orig["precision"],
                "recall": orig["recall"],
                "f1": orig["f1"],
                "roc_auc": orig["roc_auc"],
                "f1_test_with_paths": aug["f1"],
                "false_alarm_rate_test_with_paths": round(
                    aug["confusion_matrix"]["fp"]
                    / (aug["confusion_matrix"]["fp"] + aug["confusion_matrix"]["tn"]),
                    4,
                ),
                "mean_bias_url_score": round(
                    float(np.mean(list(r["bias_check_scores"].values()))), 1
                ),
                "size_kb": r["model_size_kb"],
                "ms_per_url": r["latency_ms_per_url"],
            }
        )
    table = pd.DataFrame(rows)
    table.to_csv(RESULTS_DIR / "comparison.csv", index=False)

    # --- Metrics JSON ---
    metrics = {
        "dataset": {
            "file": DATA_FILE.name,
            "urls_after_dedup": int(len(df)),
            "phishing": int(y_all.sum()),
            "legitimate": int(len(y_all) - y_all.sum()),
            "split": "80/20 stratified, random_state=42",
            "label_note": "PhiUSIIL label 1=legitimate; flipped so 1=phishing",
        },
        "bias_check": {
            "share_with_path_original": path_share(urls_all, y_all),
            "share_with_path_after_fix_train": path_share(url_train_aug, y_train),
            "share_https_legitimate": round(
                float(urls_all[y_all == 0].str.startswith("https").mean()), 4
            ),
            "share_www_legitimate": round(
                float(urls_all[y_all == 0].str.contains("://www.").mean()), 4
            ),
            "fix": (
                "Scheme and leading 'www.' ignored by features; 50% of legitimate training "
                "URLs given a realistic synthetic path, 25% a common subdomain instead of www."
            ),
        },
        "features": FEATURE_NAMES,
        "production_model": "HistGradientBoosting",
        "production_model_file_kb": round(MODEL_FILE.stat().st_size / 1024, 1),
        "baseline_without_bias_fix": baseline_result,
        "models": results,
        "test_sets": {
            "test_original": "the untouched 20% PhiUSIIL test split",
            "test_with_paths": "same split, legitimate URLs given paths/subdomains (other seed)",
        },
    }
    (RESULTS_DIR / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    # --- Plots ---
    cm = confusion_matrix(y_test, (production.predict_proba(x_test_raw)[:, 1] >= 0.5).astype(int))
    ConfusionMatrixDisplay(cm, display_labels=["legitimate", "phishing"]).plot(
        cmap="Blues", values_format="d"
    )
    plt.title("HistGradientBoosting: confusion matrix (PhiUSIIL test split)")
    plt.tight_layout()
    plt.savefig(RESULTS_DIR / "confusion_matrix.png", dpi=150)
    plt.close("all")

    fig, ax = plt.subplots(figsize=(6, 5))
    for name, model in fitted.items():
        RocCurveDisplay.from_estimator(model, x_test_raw, y_test, name=name, ax=ax)
    ax.plot([0, 1], [0, 1], linestyle="--", color="grey", linewidth=1)
    ax.set_title("ROC curves (PhiUSIIL test split)")
    fig.tight_layout()
    fig.savefig(RESULTS_DIR / "roc.png", dpi=150)
    plt.close("all")

    # --- Console summary ---
    pd.set_option("display.width", 200)
    print("\n" + table.to_string(index=False))
    print("\nBias check (ML score 0-100), before -> after fix:")
    after = results["HistGradientBoosting"]["bias_check_scores"]
    for url, before in baseline_result["bias_check_scores"].items():
        print(f"  {url:40s} {before:5.1f} -> {after[url]:5.1f}")
    print(f"\nSaved {MODEL_FILE.relative_to(PROJECT_ROOT)} and ml/results/")


if __name__ == "__main__":
    main()
