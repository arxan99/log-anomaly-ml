"""Turn raw logs into one feature row per (source IP, 5-minute window).

Parsing reuses security-log-pipeline (``slp.parsers``), so the ML layer reads
exactly the same normalised events as the rule engine.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from urllib.parse import unquote_plus

import numpy as np
import pandas as pd
from slp.parsers import parse_lines

WINDOW = "5min"
_SUSPICIOUS = re.compile(r"('|<|>|\.\./|\bunion\b|\bselect\b|\bdrop\b|script|onerror|--)", re.I)

FEATURES = [
    "n_events", "n_web", "n_auth", "uniq_paths", "uniq_path_ratio", "frac_4xx", "frac_5xx",
    "frac_401", "frac_404", "frac_post", "frac_login", "frac_query", "suspicious_chars",
    "path_len_mean", "path_len_max", "path_entropy", "log_bytes_total", "log_bytes_max",
    "auth_fail", "auth_success", "auth_invalid_user", "uniq_users", "gap_mean", "gap_std",
]

# Feature subsets for the per-source anomaly models (web traffic and SSH behave very differently).
WEB_FEATURES = ["n_web", "uniq_paths", "uniq_path_ratio", "frac_4xx", "frac_5xx", "frac_401", "frac_404",
                "frac_post", "frac_login", "frac_query", "suspicious_chars", "path_len_mean", "path_len_max",
                "path_entropy", "log_bytes_total", "log_bytes_max", "gap_mean", "gap_std"]
AUTH_FEATURES = ["n_auth", "auth_fail", "auth_success", "auth_invalid_user", "uniq_users", "gap_mean", "gap_std"]


def load_events(paths: list[str | Path], year: int = 2026) -> pd.DataFrame:
    """Parse access and auth logs into a DataFrame of normalised events."""
    rows = []
    for p in paths:
        p = Path(p)
        source = "auth" if p.name.startswith("auth") else "web"
        with open(p) as f:
            rows += [e.to_row() for e in parse_lines(f, source, year)]
    df = pd.DataFrame(rows)
    df["ts"] = pd.to_datetime(df["ts"], utc=True)
    return df.sort_values("ts").reset_index(drop=True)


def _entropy(values) -> float:
    counts = Counter(values)
    n = sum(counts.values())
    return -sum(c / n * math.log2(c / n) for c in counts.values()) if n else 0.0


def _window_features(g: pd.DataFrame) -> dict:
    web = g[g["source"] == "web"]
    auth = g[g["source"] == "auth"]
    paths = web["detail"].str.split(" ", n=1).str[1].fillna("")
    decoded = paths.map(lambda p: unquote_plus(unquote_plus(p)))
    status = web["status"]
    n_web = len(web)
    gaps = g["ts"].diff().dt.total_seconds().dropna()

    def frac(mask) -> float:
        return float(mask.sum()) / n_web if n_web else 0.0

    return {
        "n_events": len(g),
        "n_web": n_web,
        "n_auth": len(auth),
        "uniq_paths": paths.nunique(),
        "uniq_path_ratio": paths.nunique() / n_web if n_web else 0.0,
        "frac_4xx": frac((status >= 400) & (status < 500)),
        "frac_5xx": frac(status >= 500),
        "frac_401": frac(status == 401),
        "frac_404": frac(status == 404),
        "frac_post": frac(web["detail"].str.startswith("POST")),
        "frac_login": frac(paths.str.startswith("/login")),
        "frac_query": frac(paths.str.contains(r"\?", regex=True)),
        "suspicious_chars": int(decoded.map(lambda p: len(_SUSPICIOUS.findall(p))).sum()),
        "path_len_mean": float(decoded.str.len().mean()) if n_web else 0.0,
        "path_len_max": int(decoded.str.len().max()) if n_web else 0,
        "path_entropy": _entropy(paths.str.split("?").str[0]),
        "log_bytes_total": math.log1p(web["bytes_out"].sum()),
        "log_bytes_max": math.log1p(web["bytes_out"].max()) if n_web else 0.0,
        "auth_fail": int((auth["action"] == "failure").sum()),
        "auth_success": int((auth["action"] == "success").sum()),
        "auth_invalid_user": int((auth["event_type"] == "invalid_user").sum()),
        "uniq_users": auth["user"].nunique(),
        "gap_mean": float(gaps.mean()) if len(gaps) else 300.0,
        "gap_std": float(gaps.std()) if len(gaps) > 1 else 0.0,
    }


def build_windows(events: pd.DataFrame) -> pd.DataFrame:
    """One row per (src_ip, window_start) with the FEATURES columns."""
    events = events.assign(window=events["ts"].dt.floor(WINDOW))
    rows = []
    for (ip, window), g in events.groupby(["src_ip", "window"], sort=False):
        rows.append({"src_ip": ip, "window": window, **_window_features(g)})
    out = pd.DataFrame(rows)
    out[FEATURES] = out[FEATURES].astype(float)
    return out.sort_values(["window", "src_ip"]).reset_index(drop=True)


def attach_labels(windows: pd.DataFrame, labels: pd.DataFrame) -> pd.DataFrame:
    """Label a window as an attack when its IP is attacking during that window."""
    labels = labels.assign(start=pd.to_datetime(labels["start"], utc=True),
                           end=pd.to_datetime(labels["end"], utc=True))
    windows = windows.copy()
    windows["label"] = 0
    windows["attack"] = "normal"
    end_of_window = windows["window"] + pd.Timedelta(WINDOW)
    for row in labels.itertuples():
        hit = (windows["src_ip"] == row.ip) & (end_of_window > row.start.floor(WINDOW)) & (windows["window"] <= row.end)
        windows.loc[hit, "label"] = 1
        windows.loc[hit, "attack"] = row.attack
    return windows


def windows_from_dir(data_dir: str | Path, days: list[str]) -> pd.DataFrame:
    data_dir = Path(data_dir)
    files = [data_dir / f"{kind}-{d}.log" for d in days for kind in ("access", "auth")]
    win = build_windows(load_events(files))
    labels_path = data_dir / "labels.csv"
    if labels_path.exists():
        win = attach_labels(win, pd.read_csv(labels_path))
    return win


def as_matrix(windows: pd.DataFrame) -> np.ndarray:
    return windows[FEATURES].to_numpy()
