"""Layer 3: the ML URL model (HistGradientBoosting trained by ml/train.py).

* Lazy-loaded: the model (and scikit-learn, which is slow to import) is loaded on the
  first URL that reaches this layer, not when the app starts.
* Uses the SAME feature code as training (ml/features.py), so they cannot drift apart.
* Adds up to +30 points, and never to a domain that Layer 1 marks as official.
* If the model file is missing or broken, the layer is skipped ("unknown"), never a crash.
"""

import logging
import threading

from engine import config, scoring
from engine.scoring import Reason, make_reason
from engine.url_utils import ParsedURL

LAYER = "L3 ML model"
MODEL_PATH = config.PROJECT_ROOT / "ml" / "model.joblib"

log = logging.getLogger(__name__)

_lock = threading.Lock()  # two API requests must not load the model at the same time
_loaded = {"model": None, "tried": False}


def _get_model():
    """Load ml/model.joblib once. Returns the model, or None if it can't be used."""
    with _lock:
        if not _loaded["tried"]:
            _loaded["tried"] = True
            try:
                import joblib  # imported here so app start-up stays fast

                from ml.features import FEATURE_NAMES

                bundle = joblib.load(MODEL_PATH)
                if bundle.get("feature_names") != FEATURE_NAMES:
                    log.warning("ML model was trained on different features; retrain it")
                else:
                    _loaded["model"] = bundle["model"]
            except Exception as error:  # missing file, blocked DLL, old pickle, ...
                log.warning("ML model not available (%s): Layer 3 skipped", type(error).__name__)
        return _loaded["model"]


def is_available() -> bool:
    return _get_model() is not None


def phishing_probability(raw_url: str) -> float | None:
    """The model's phishing probability (0-1), or None if the model is not available."""
    model = _get_model()
    if model is None:
        return None
    from ml.features import url_features

    return float(model.predict_proba([url_features(raw_url)])[0][1])


def points_for(probability: float) -> int:
    """Probability -> points: nothing below ML_MIN_PROBABILITY, else up to ML_MAX_POINTS."""
    if probability < scoring.ML_MIN_PROBABILITY:
        return 0
    return round(scoring.ML_MAX_POINTS * probability)


def check(parsed: ParsedURL, is_official: bool) -> list[Reason]:
    """Layer 3 reasons for one URL (empty list = nothing to add)."""
    if is_official:
        return []  # Layer 1 already vouches for this domain: the model can't overrule it
    probability = phishing_probability(parsed.original)
    if probability is None:
        return []
    points = points_for(probability)
    if points == 0:
        return []
    return [make_reason("ml_model", LAYER, points=points, percent=round(probability * 100))]
