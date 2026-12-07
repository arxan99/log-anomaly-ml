"""Score new log files with the trained models and list the most suspicious IPs.

    python -m lad.score results/model.joblib access.log auth.log --top 15
"""

from __future__ import annotations

import argparse

import joblib
import pandas as pd

from .features import as_matrix, build_windows, load_events


def score_files(model_path: str, files: list[str], year: int = 2026) -> pd.DataFrame:
    m = joblib.load(model_path)
    win = build_windows(load_events(files, year))
    X = as_matrix(win)
    win["anomaly_score"] = m["anomaly"].score(win)          # 1.0 = alert threshold
    win["attack_probability"] = m["xgb"].predict_proba(X)[:, 1]
    win["flag"] = (win["anomaly_score"] >= 1.0) | (win["attack_probability"] >= 0.5)
    win["reason"] = ""
    win.loc[win["attack_probability"] >= 0.5, "reason"] = "matches a known attack pattern"
    win.loc[(win["anomaly_score"] >= 1.0) & (win["attack_probability"] < 0.5), "reason"] = "unusual, unlike past traffic"
    return win


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("model")
    ap.add_argument("files", nargs="+")
    ap.add_argument("--year", type=int, default=2026)
    ap.add_argument("--top", type=int, default=15)
    a = ap.parse_args(argv)
    win = score_files(a.model, a.files, a.year)
    flagged = win[win["flag"]].sort_values("attack_probability", ascending=False)
    cols = ["window", "src_ip", "n_events", "attack_probability", "anomaly_score", "reason"]
    print(f"{len(flagged)} of {len(win)} windows flagged\n")
    print(flagged[cols].head(a.top).to_string(index=False, float_format=lambda v: f"{v:.2f}"))


if __name__ == "__main__":
    main()
