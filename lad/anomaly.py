"""Per-source novelty detection.

Web requests and SSH logins look nothing alike, so one anomaly model over both
learns that rare-but-harmless events (a staff member's password typo) are as
strange as a 40 MB data export. Fitting one model per source fixes that.

Each model is fitted on training windows known to be normal, and its alert
threshold is set so that only ``flag_rate`` of those normal windows would be
flagged: an explicit false-alarm budget.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from .features import AUTH_FEATURES, WEB_FEATURES

SOURCES = {"web": ("n_web", WEB_FEATURES), "auth": ("n_auth", AUTH_FEATURES)}


def _make(kind: str, seed: int):
    if kind == "isolation_forest":
        return IsolationForest(n_estimators=300, random_state=seed)
    if kind == "lof":
        return make_pipeline(StandardScaler(), LocalOutlierFactor(n_neighbors=35, novelty=True))
    raise ValueError(kind)


class SourceAnomalyDetector:
    def __init__(self, kind: str = "lof", flag_rate: float = 0.005, seed: int = 7):
        self.kind, self.flag_rate, self.seed = kind, flag_rate, seed
        self.models: dict = {}
        self.thresholds: dict = {}

    def fit(self, normal_windows: pd.DataFrame) -> SourceAnomalyDetector:
        for src, (count_col, feats) in SOURCES.items():
            X = normal_windows.loc[normal_windows[count_col] > 0, feats].to_numpy()
            model = _make(self.kind, self.seed).fit(X)
            self.models[src] = model
            self.thresholds[src] = float(np.quantile(-model.score_samples(X), 1 - self.flag_rate))
        return self

    def score(self, windows: pd.DataFrame) -> np.ndarray:
        """Anomaly score scaled so 1.0 = the alert threshold; max over sources."""
        out = np.zeros(len(windows))
        for src, (count_col, feats) in SOURCES.items():
            mask = (windows[count_col] > 0).to_numpy()
            if mask.any():
                s = -self.models[src].score_samples(windows.loc[mask, feats].to_numpy())
                out[mask] = np.maximum(out[mask], s / self.thresholds[src])
        return out

    def flag(self, windows: pd.DataFrame) -> np.ndarray:
        return (self.score(windows) >= 1.0).astype(int)
