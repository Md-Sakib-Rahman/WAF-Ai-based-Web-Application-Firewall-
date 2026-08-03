"""
Phase B deliverable: XGBoost scoring engine.

Loads the recovered, validated model (xgb_model_cpu.joblib) and its
paired TF-IDF vectorizer + StandardScaler, and exposes score functions
that mirror the EXACT preprocessing used during training:
    1. URL-decode repeatedly (up to 5 passes, stop early if stable)
    2. lowercase
    3. TF-IDF char 3-5 n-grams (50,000 dims)
    4. 8 engineered features (length, entropy, special_char_ratio,
       sqli/xss/cmd/path keyword hits, digit_ratio), scaled
    5. hstack(tfidf, engineered) -> 50,008-dim sparse vector
    6. Booster.predict() -> probability

Do not change any preprocessing constant here (max_passes=5, keyword
lists, feature order) without retraining the model to match -- these
are frozen by what xgb_model_cpu.joblib actually learned from, not a
design choice this module gets to make independently.

IMPORTANT: waf_pipeline.py decodes text ONCE and feeds the same decoded
text to both this module and regex_engine.route_request(), via
score_clean_text() -- not score() -- to avoid decoding twice and to
guarantee both layers see identical input.
"""

import math
import urllib.parse
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
import xgboost as xgb
from scipy.sparse import hstack, csr_matrix

MODEL_DIR = Path(__file__).resolve().parent.parent / "models"

_tfidf = joblib.load(MODEL_DIR / "tfidf_vectorizer_cpu.joblib")
_scaler = joblib.load(MODEL_DIR / "scaler_cpu.joblib")
_booster = joblib.load(MODEL_DIR / "xgb_model_cpu.joblib")

# Sanity check at import time -- fail loudly here rather than produce
# silently-wrong scores later if the wrong files ever end up in models/.
_expected_features = len(_tfidf.vocabulary_) + _scaler.n_features_in_
if _booster.num_features() != _expected_features:
    raise RuntimeError(
        f"Feature count mismatch: booster expects {_booster.num_features()}, "
        f"but tfidf vocab ({len(_tfidf.vocabulary_)}) + scaler features "
        f"({_scaler.n_features_in_}) = {_expected_features}. "
        f"Wrong model/vectorizer/scaler combination in models/ -- do not use."
    )

SQLI_KEYWORDS = ["select", "union", "insert", "drop", "or 1=1", "sleep(", "benchmark(", "--", "/*"]
XSS_KEYWORDS = ["<script", "onerror", "onload", "javascript:", "alert("]
CMD_KEYWORDS = [";", "&&", "||", "|", "`", "$("]
PATH_KEYWORDS = ["../", "..%2f", "/etc/passwd", "..\\"]


def url_decode_repeated(text, max_passes=5):
    """Percent-decode up to max_passes times, stopping early once a pass
    changes nothing. Must match training preprocessing exactly."""
    for _ in range(max_passes):
        decoded = urllib.parse.unquote(text)
        if decoded == text:
            break
        text = decoded
    return text


def clean_text(raw):
    """Full preprocessing: decode + lowercase. Matches training exactly."""
    text = "" if raw is None else str(raw)
    return url_decode_repeated(text, max_passes=5).lower()


def _shannon_entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _special_char_ratio(s):
    if not s:
        return 0.0
    return sum(1 for c in s if not c.isalnum() and not c.isspace()) / len(s)


def _keyword_hits(s, keywords):
    return sum(1 for kw in keywords if kw in s)


def _engineered_features(clean):
    """8 engineered features, in the EXACT order the model was trained on:
    length, entropy, special_char_ratio, sqli_keywords, xss_keywords,
    cmd_keywords, path_keywords, digit_ratio."""
    return np.array([[
        len(clean),
        _shannon_entropy(clean),
        _special_char_ratio(clean),
        _keyword_hits(clean, SQLI_KEYWORDS),
        _keyword_hits(clean, XSS_KEYWORDS),
        _keyword_hits(clean, CMD_KEYWORDS),
        _keyword_hits(clean, PATH_KEYWORDS),
        sum(c.isdigit() for c in clean) / len(clean) if clean else 0.0,
    ]], dtype=np.float64)


def score_clean_text(clean):
    """Score already-decoded-and-lowercased text.

    Use this from waf_pipeline.py (or anywhere text has already gone
    through clean_text()) to avoid decoding twice.
    """
    tfidf_vec = _tfidf.transform([clean])
    eng_scaled = _scaler.transform(_engineered_features(clean))
    combined = hstack([tfidf_vec, csr_matrix(eng_scaled)]).tocsr()
    return float(_booster.predict(xgb.DMatrix(combined))[0])


def score(raw_text):
    """Convenience: full pipeline from raw, undecoded text. For
    standalone use/testing -- waf_pipeline.py uses score_clean_text()
    instead, to share one decode step with the regex layer."""
    return score_clean_text(clean_text(raw_text))


if __name__ == "__main__":
    samples = [
        "GET /blog/index.php/2020/04/04/some-post/",
        "id=1%20UNION%20SELECT%20username%2Cpassword%20FROM%20users",
        "GET /../../../../../../boot.ini",
    ]
    for s in samples:
        print(f"{s!r:70} -> score={score(s):.4f}")