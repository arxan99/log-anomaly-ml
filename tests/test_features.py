import pandas as pd

from lad.features import FEATURES, attach_labels, build_windows, load_events


def _write(tmp_path, name, lines):
    p = tmp_path / name
    p.write_text("\n".join(lines) + "\n")
    return p


def test_windows_group_by_ip_and_5_minutes(tmp_path):
    access = _write(tmp_path, "access-x.log", [
        '1.2.3.4 - - [02/Nov/2026:10:00:01 +0000] "GET /admin HTTP/1.1" 404 300 "-" "x"',
        '1.2.3.4 - - [02/Nov/2026:10:01:01 +0000] "GET /.env HTTP/1.1" 404 300 "-" "x"',
        '1.2.3.4 - - [02/Nov/2026:10:07:00 +0000] "GET / HTTP/1.1" 200 5000 "-" "x"',
        '5.6.7.8 - - [02/Nov/2026:10:02:00 +0000] "GET /search?q=%27%20or%201=1-- HTTP/1.1" 200 900 "-" "x"',
    ])
    auth = _write(tmp_path, "auth-x.log", [
        "Nov  2 10:00:05 bastion sshd[1]: Failed password for root from 9.9.9.9 port 22 ssh2",
        "Nov  2 10:00:09 bastion sshd[2]: Invalid user test from 9.9.9.9 port 22",
    ])
    win = build_windows(load_events([access, auth]))
    assert list(win.columns[2:]) == FEATURES
    first = win[(win.src_ip == "1.2.3.4")].iloc[0]
    assert first.n_web == 2 and first.frac_404 == 1.0
    assert len(win[win.src_ip == "1.2.3.4"]) == 2                    # 10:00 and 10:05 windows
    assert win[win.src_ip == "5.6.7.8"].iloc[0].suspicious_chars > 0  # URL-decoded SQL injection
    ssh = win[win.src_ip == "9.9.9.9"].iloc[0]
    assert ssh.auth_fail == 2 and ssh.auth_invalid_user == 1


def test_labels_mark_only_attacker_windows():
    win = pd.DataFrame({"src_ip": ["a", "a", "b"],
                        "window": pd.to_datetime(["2026-11-02T10:00Z", "2026-11-02T11:00Z", "2026-11-02T10:00Z"])})
    labels = pd.DataFrame([{"day": "2026-11-02", "attack": "web_scan", "ip": "a",
                            "start": "2026-11-02T10:02:00Z", "end": "2026-11-02T10:04:00Z"}])
    out = attach_labels(win, labels)
    assert out.label.tolist() == [1, 0, 0]
