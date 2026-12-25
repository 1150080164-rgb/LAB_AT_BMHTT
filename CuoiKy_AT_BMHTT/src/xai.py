"""Exact linear SHAP and token-occlusion explanations for DT080."""

from __future__ import annotations

import re

import numpy as np
from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from .models import FEATURE_NAMES

TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9_+#.-]*")
STOPSET = set(ENGLISH_STOP_WORDS)


def linear_shap_values(
    X_train: np.ndarray,
    X_test: np.ndarray,
    model: LogisticRegression,
    scaler: StandardScaler,
) -> np.ndarray:
    scaled = scaler.transform(X_test)
    mean_scaled = scaler.transform(np.asarray([X_train.mean(axis=0)]))[0]
    coefficients = model.coef_[0]
    return (scaled - mean_scaled) * coefficients


def mean_absolute_feature_importance(shap_values: np.ndarray) -> dict[str, float]:
    values = np.mean(np.abs(shap_values), axis=0)
    return {
        name: float(value)
        for name, value in zip(FEATURE_NAMES, values)
    }


def occlusion_tokens(
    text: str,
    probability_fn,
    top_n: int = 6,
) -> list[dict[str, float | str]]:
    """Remove each non-stopword token and rank the probability drop."""

    tokens = TOKEN_RE.findall(text)
    base_probability = float(probability_fn(text))
    contributions = {}
    for token in dict.fromkeys(tokens):
        lowered = token.lower()
        if lowered in STOPSET:
            continue
        pattern = re.compile(rf"(?<!\w){re.escape(token)}(?!\w)", re.IGNORECASE)
        occluded = pattern.sub(" ", text)
        occluded = re.sub(r"\s+", " ", occluded).strip()
        if not occluded:
            continue
        occluded_probability = float(probability_fn(occluded))
        contributions[token] = base_probability - occluded_probability
    ranked = sorted(
        contributions.items(),
        key=lambda item: (-abs(item[1]), item[0].lower()),
    )
    return [
        {"term": term, "delta_score": round(float(delta), 8)}
        for term, delta in ranked[:top_n]
    ]
