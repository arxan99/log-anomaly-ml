"""Train and evaluate the detectors, and compare them with the rule engine.

* Anomaly detection - learns what normal traffic looks like (per source: web and SSH)
                      and flags anything unlike it. Two algorithms compared: Isolation
                      Forest and Local Outlier Factor (LOF).
* XGBoost           - supervised: learns from labelled attacks on the training days.
* Rules             - security-log-pipeline's hand-written MITRE ATT&CK detections.

The split is by time: earlier days train, the last day tests. The test day also holds
an attack type (exfiltration) that never appears in training.

    python -m lad.train data/ results/
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, precision_score, recall_score, roc_auc_score
from slp.detections import run_all
from slp.parsers import parse_lines
from slp.store import Store
from xgboost import XGBClassifier

from .anomaly import SourceAnomalyDetector
from .features import FEATURES, WINDOW, as_matrix, windows_from_dir

SEED = 7
FLAG_RATE = 0.005   # false-alarm budget: 0.5% of normal training windows


def days_in(data_dir: Path) -> list[str]:
    return sorted(p.stem.removeprefix("access-") for p in data_dir.glob("access-*.log"))


def rule_flags(data_dir: Path, day: str, windows: pd.DataFrame) -> np.ndarray:
    """Run security-log-pipeline's rules on one day and map alerts onto windows."""
    with tempfile.TemporaryDirectory() as tmp:
        store = Store(str(Path(tmp) / "slp.db"))
        for kind in ("access", "auth"):
            with open(data_dir / f"{kind}-{day}.log") as f:
                store.insert_events(parse_lines(f, "web" if kind == "access" else "auth", 2026))
        alerts = run_all(store)
        store.close()
    flags = np.zeros(len(windows), dtype=int)
    end_of_window = windows["window"] + pd.Timedelta(WINDOW)
    for a in alerts:
        first = pd.Timestamp(a.first_seen).floor(WINDOW)
        last = pd.Timestamp(a.last_seen)
        hit = (windows["src_ip"] == a.entity) & (end_of_window > first) & (windows["window"] <= last)
        flags[hit.to_numpy()] = 1
    return flags


def summarise(y: np.ndarray, flags: np.ndarray, attacks: pd.Series, scores: np.ndarray | None = None) -> dict:
    out = {
        "precision": round(precision_score(y, flags, zero_division=0), 3),
        "recall": round(recall_score(y, flags, zero_division=0), 3),
        "false_alarms": int(((flags == 1) & (y == 0)).sum()),
        "recall_by_attack": {k: round(float(flags[(attacks == k).to_numpy()].mean()), 3)
                             for k in sorted(attacks[attacks != "normal"].unique())},
    }
    if scores is not None:
        out["roc_auc"] = round(roc_auc_score(y, scores), 3)
        out["pr_auc"] = round(average_precision_score(y, scores), 3)
    return out


def train(data_dir: str | Path, out_dir: str | Path) -> dict:
    data_dir, out_dir = Path(data_dir), Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    days = days_in(data_dir)
    train_days, test_day = days[:-1], days[-1]

    tr = windows_from_dir(data_dir, train_days)
    te = windows_from_dir(data_dir, [test_day])
    X_tr, y_tr = as_matrix(tr), tr["label"].to_numpy()
    X_te, y_te = as_matrix(te), te["label"].to_numpy()

    # Anomaly detectors: fitted only on windows known to be normal; no attack labels used.
    normal_tr = tr[tr["label"] == 0]
    anomaly = {k: SourceAnomalyDetector(k, FLAG_RATE, SEED).fit(normal_tr) for k in ("isolation_forest", "lof")}
    anomaly_scores = {k: d.score(te) for k, d in anomaly.items()}
    anomaly_flags = {k: (v >= 1.0).astype(int) for k, v in anomaly_scores.items()}

    # XGBoost: supervised, with class weighting for the rare attack class.
    xgb = XGBClassifier(n_estimators=300, max_depth=4, learning_rate=0.1, subsample=0.9,
                        colsample_bytree=0.9, scale_pos_weight=(y_tr == 0).sum() / max(1, (y_tr == 1).sum()),
                        eval_metric="aucpr", random_state=SEED)
    xgb.fit(X_tr, y_tr)
    xgb_te = xgb.predict_proba(X_te)[:, 1]
    xgb_flags = (xgb_te >= 0.5).astype(int)

    rules = rule_flags(data_dir, test_day, te)
    hybrid = np.maximum(xgb_flags, anomaly_flags["lof"])

    metrics = {
        "train_days": train_days,
        "test_day": test_day,
        "windows": {"train": int(len(tr)), "test": int(len(te)),
                    "train_attack": int(y_tr.sum()), "test_attack": int(y_te.sum())},
        "rules": summarise(y_te, rules, te["attack"]),
        "isolation_forest": summarise(y_te, anomaly_flags["isolation_forest"], te["attack"], anomaly_scores["isolation_forest"]),
        "lof": summarise(y_te, anomaly_flags["lof"], te["attack"], anomaly_scores["lof"]),
        "xgboost": summarise(y_te, xgb_flags, te["attack"], xgb_te),
        "xgboost_plus_lof": summarise(y_te, hybrid, te["attack"]),
        "top_features": dict(sorted(((f, round(float(v), 3)) for f, v in zip(FEATURES, xgb.feature_importances_, strict=True)),
                                    key=lambda kv: -kv[1])[:8]),
    }

    joblib.dump({"anomaly": anomaly["lof"], "xgb": xgb, "features": FEATURES}, out_dir / "model.joblib")
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2))
    return metrics


if __name__ == "__main__":
    data = sys.argv[1] if len(sys.argv) > 1 else "data"
    out = sys.argv[2] if len(sys.argv) > 2 else "results"
    print(json.dumps(train(data, out), indent=2))
