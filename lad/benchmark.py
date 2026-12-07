"""Repeat generate + train over several seeds, to show the results are not one lucky dataset.

    python -m lad.benchmark results/benchmark.json
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

from .generate import generate
from .train import train

SEEDS = [7, 11, 23, 42]
DETECTORS = ["rules", "isolation_forest", "lof", "xgboost", "xgboost_plus_lof"]


def benchmark(seeds=SEEDS) -> dict:
    runs = []
    with tempfile.TemporaryDirectory() as tmp:
        for seed in seeds:
            data = generate(Path(tmp) / f"data-{seed}", seed=seed)
            runs.append(train(data, Path(tmp) / f"results-{seed}"))
    out = {"seeds": seeds}
    for d in DETECTORS:
        out[d] = {}
        for metric in ("recall", "precision", "false_alarms"):
            vals = [r[d][metric] for r in runs]
            out[d][metric] = {"mean": round(sum(vals) / len(vals), 3), "min": min(vals), "max": max(vals)}
    exfil = [r["lof"]["recall_by_attack"]["exfiltration"] for r in runs]
    out["lof_exfiltration_recall"] = {"mean": round(sum(exfil) / len(exfil), 3), "min": min(exfil), "max": max(exfil)}
    out["normal_test_windows_per_day"] = round(
        sum(r["windows"]["test"] - r["windows"]["test_attack"] for r in runs) / len(runs))
    return out


if __name__ == "__main__":
    result = benchmark()
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
