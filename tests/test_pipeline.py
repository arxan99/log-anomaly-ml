from lad.generate import generate
from lad.score import score_files
from lad.train import train


def test_end_to_end_beats_rules_and_catches_unseen_attack(tmp_path):
    data = generate(tmp_path / "data", days=3, seed=3)
    m = train(data, tmp_path / "results")
    assert m["xgboost_plus_lof"]["recall"] > m["rules"]["recall"]
    assert m["lof"]["recall_by_attack"]["exfiltration"] > 0.5      # never seen in training
    assert m["xgboost_plus_lof"]["false_alarms"] < 0.02 * (m["windows"]["test"] - m["windows"]["test_attack"])
    win = score_files(str(tmp_path / "results" / "model.joblib"),
                      [str(data / f"access-{m['test_day']}.log"), str(data / f"auth-{m['test_day']}.log")])
    assert win["flag"].any()
