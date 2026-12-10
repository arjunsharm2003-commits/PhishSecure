"""Layer 3 (ML model) and the shared feature code in ml/features.py."""

import pytest

from engine import scanner, scoring
from engine.layers import ml_model
from ml.features import FEATURE_NAMES, url_features

REAL_GET_MODEL = ml_model._get_model  # saved before conftest swaps it for "no model"


class FakeModel:
    """Stands in for the trained model: always answers the same probability."""

    def __init__(self, probability: float):
        self.probability = probability

    def predict_proba(self, rows):
        return [[1 - self.probability, self.probability] for _ in rows]


def use_fake_model(monkeypatch, probability: float) -> None:
    monkeypatch.setattr(ml_model, "_get_model", lambda: FakeModel(probability))


# --- ml/features.py --------------------------------------------------------
def test_one_number_per_feature_name():
    assert len(url_features("https://example.com/a?b=1")) == len(FEATURE_NAMES)


def test_scheme_and_www_are_ignored():
    # PhiUSIIL leaks the label through https and "www.", so the features must not see them.
    assert url_features("https://www.github.com/") == url_features("http://github.com")


def test_homepage_has_no_path_features():
    features = dict(zip(FEATURE_NAMES, url_features("https://example.com/"), strict=True))
    assert features["path_length"] == 0 and features["path_depth"] == 0


# --- points ----------------------------------------------------------------
@pytest.mark.parametrize(("probability", "points"), [(0.2, 0), (0.49, 0), (0.5, 15), (1.0, 30)])
def test_probability_to_points(probability, points):
    assert ml_model.points_for(probability) == points
    assert points <= scoring.ML_MAX_POINTS


def test_ml_adds_points_with_a_reason(monkeypatch):
    use_fake_model(monkeypatch, 0.9)
    result = scanner.scan_url("https://some-unknown-site.com/abc")
    ml_reasons = [r for r in result["reasons"] if r["code"] == "ml_model"]
    assert len(ml_reasons) == 1
    assert ml_reasons[0]["points"] == 27
    assert "90%" in ml_reasons[0]["text_en"] and ml_reasons[0]["text_hi"]


def test_never_adds_points_to_an_official_domain(monkeypatch):
    use_fake_model(monkeypatch, 1.0)  # even a model that is 100% sure
    result = scanner.scan_url("https://sbi.bank.in/login")
    assert "ml_model" not in {r["code"] for r in result["reasons"]}
    assert "L3 ML model: skipped (official site)" in result["checked_layers"]
    assert result["verdict"] == "safe"


def test_missing_model_file_is_skipped_not_a_crash(monkeypatch, tmp_path):
    monkeypatch.setattr(ml_model, "_get_model", REAL_GET_MODEL)
    monkeypatch.setattr(ml_model, "MODEL_PATH", tmp_path / "missing.joblib")
    monkeypatch.setattr(ml_model, "_loaded", {"model": None, "tried": False})
    result = scanner.scan_url("https://some-unknown-site.com")
    assert any("skipped (no model" in layer for layer in result["checked_layers"])


# --- the real trained model (skipped until `python ml/train.py` has been run) --
def _real_model():
    try:
        return REAL_GET_MODEL()
    except Exception:
        return None


@pytest.mark.parametrize(
    "url",
    [
        "https://sbi.bank.in/login",
        "https://www.onlinesbi.sbi/personal",
        "https://github.com/settings/profile",
        "https://www.amazon.in/gp/cart",
        "https://accounts.google.com/signin",
    ],
)
def test_real_model_does_not_flag_normal_pages_with_a_path(url):
    if not ml_model.MODEL_PATH.exists() or _real_model() is None:
        pytest.skip("no trained model: run python ml/train.py")
    model = _real_model()
    probability = model.predict_proba([url_features(url)])[0][1]
    assert ml_model.points_for(probability) == 0, f"{url} scored {probability:.2f}"


# --- the ML-alone cap (engine/scoring.py ML_ALONE_MAX_POINTS) ----------------------
def test_ml_alone_never_makes_a_normal_site_suspicious(monkeypatch):
    # A long random chat ID on a normal domain: the model is 100% sure, no other layer agrees.
    use_fake_model(monkeypatch, 1.0)
    result = scanner.scan_url("https://claude.ai/chat/3f9a1c2e-7b4d-4e8a-9c1f-5d2b6a8e0f47")
    ml_reasons = [r for r in result["reasons"] if r["code"] == "ml_model"]
    assert ml_reasons[0]["points"] == scoring.ML_ALONE_MAX_POINTS == 29
    assert "100%" in ml_reasons[0]["text_en"]  # the reason text is kept
    assert result["score"] == 29
    assert result["verdict"] == "safe"


def test_sbi_lookalike_is_still_dangerous(monkeypatch):
    use_fake_model(monkeypatch, 1.0)
    result = scanner.scan_url("http://sbi-kyc-update.in/login")
    assert result["verdict"] == "dangerous"


def test_ml_keeps_full_points_when_another_layer_agrees(monkeypatch):
    from tools import demo_site

    use_fake_model(monkeypatch, 1.0)
    result = scanner.scan_url(demo_site.PHISHING_URL)  # rules alone give 30
    ml_reasons = [r for r in result["reasons"] if r["code"] == "ml_model"]
    assert ml_reasons[0]["points"] == scoring.ML_MAX_POINTS
    assert result["score"] == 60


def test_demo_bank_login_page_is_still_dangerous(client, token, monkeypatch):
    from engine import config
    from tools import demo_site

    use_fake_model(monkeypatch, 1.0)
    headers = {config.TOKEN_HEADER: token}
    body = {
        "url": demo_site.PHISHING_URL,
        "title": "Bharat Demo Bank | Net Banking Login",
        "has_password": True,
        "form_targets": ["https://bdb-secure-verify.example/collect"],
    }
    result = client.post("/check-page", json=body, headers=headers).json()
    assert result["verdict"] == "dangerous"
    ml_reasons = [r for r in result["reasons"] if r["code"] == "ml_model"]
    assert ml_reasons[0]["points"] == scoring.ML_MAX_POINTS
