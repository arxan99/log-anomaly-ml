"""Generate several days of realistic web and SSH logs with labelled attacks.

Writes, per day, an Apache/Nginx combined ``access-DAY.log`` and an sshd
``auth-DAY.log`` (the formats security-log-pipeline parses), plus one
``labels.csv`` listing every attack: day, attack type, attacker IP, start, end.

Seeded, so every run produces the same data.

    python -m lad.generate data/
"""

from __future__ import annotations

import csv
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

PAGES = ["/", "/about", "/pricing", "/blog", "/blog/post-1", "/blog/post-2", "/blog/post-3",
         "/contact", "/products", "/products/1", "/products/2", "/products/3", "/cart", "/search?q=shoes",
         "/search?q=bags", "/account", "/static/app.js", "/static/style.css", "/static/logo.png"]
SCAN_PATHS = ["/admin", "/wp-login.php", "/.env", "/.git/config", "/phpmyadmin", "/backup.zip", "/config.php",
              "/server-status", "/actuator/health", "/api/v1/users", "/old", "/test", "/debug", "/console",
              "/db.sql", "/wp-admin", "/cgi-bin/test.cgi", "/admin.php", "/login.jsp", "/.aws/credentials"]
INJECTIONS = ["/products?id=1' OR '1'='1", "/search?q=<script>alert(1)</script>",
              "/products?id=1 UNION SELECT password FROM users",
              "/download?file=../../../../etc/passwd", "/search?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E",
              "/products?id=1;DROP TABLE users--", "/page?name=..%2F..%2Fwindows%2Fwin.ini", "/search?q=' or 1=1--"]
STAFF = ["alice", "bob", "carol", "dave", "erin", "frank"]
SPRAY_USERS = ["admin", "root", "test", "oracle", "ubuntu", "postgres", "git", "deploy", "backup", "guest"]

# Attack types used for training and testing. "exfiltration" is only planted on the
# test day, so the supervised model never sees it: a check of whether the unsupervised
# model catches an attack nobody labelled.
TRAIN_ATTACKS = ["web_scan", "sqli_xss", "credential_stuffing", "ssh_bruteforce", "password_spray"]
TEST_ONLY_ATTACKS = ["exfiltration"]


class Day:
    def __init__(self, date: datetime, rng: random.Random):
        self.date, self.rng = date, rng
        self.web: list[tuple[datetime, str]] = []
        self.auth: list[tuple[datetime, str]] = []
        self.labels: list[dict] = []

    # ----------------------------------------------------------------- writers
    def http(self, t, ip, method, path, status, size, ua="Mozilla/5.0"):
        self.web.append((t, f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" '
                            f'{status} {size} "-" "{ua}"'))

    def sshd(self, t, msg):
        self.auth.append((t, f"{t:%b} {t.day:2d} {t:%H:%M:%S} bastion sshd[{self.rng.randint(1000, 9999)}]: {msg}"))

    def at(self, minutes: float) -> datetime:
        return self.date + timedelta(minutes=minutes)

    # ----------------------------------------------------------------- normal traffic
    def normal(self):
        r = self.rng
        for _ in range(r.randint(650, 750)):                    # browsing sessions
            ip = f"198.18.{r.randint(0, 40)}.{r.randint(1, 254)}"
            t = self.at(r.uniform(0, 24 * 60 - 30))
            for _ in range(r.randint(1, 12)):
                path = r.choice(PAGES)
                if r.random() < 0.04:
                    self.http(t, ip, "GET", path + "-old", 404, r.randint(200, 600))
                else:
                    big = path.startswith("/static/logo")
                    self.http(t, ip, "GET", path, 200, r.randint(40_000, 90_000) if big else r.randint(2_000, 25_000))
                t += timedelta(seconds=r.expovariate(1 / 25))
            if r.random() < 0.15:                                # logging in, with the odd typo
                if r.random() < 0.12:
                    self.http(t, ip, "POST", "/login", 401, 512)
                    t += timedelta(seconds=r.uniform(5, 20))
                self.http(t, ip, "POST", "/login", 302, 256)
            if r.random() < 0.05:                                # legit users export a report now and then
                self.http(t, ip, "GET", "/api/export?report=monthly", 200, r.randint(200_000, 900_000))
        for _ in range(r.randint(50, 70)):                       # staff SSH
            t = self.at(r.uniform(8 * 60, 20 * 60))
            user, ip = r.choice(STAFF), f"10.0.0.{r.randint(10, 30)}"
            if r.random() < 0.1:
                self.sshd(t, f"Failed password for {user} from {ip} port 22 ssh2")
                t += timedelta(seconds=r.uniform(4, 15))
            self.sshd(t, f"Accepted publickey for {user} from {ip} port 22 ssh2")
        for _ in range(r.randint(8, 14)):                        # monitoring bots: frequent, harmless
            ip = f"192.0.2.{r.randint(200, 220)}"
            t = self.at(r.uniform(0, 23 * 60))
            for i in range(r.randint(10, 30)):
                self.http(t + timedelta(seconds=30 * i), ip, "GET", "/", 200, 14_000, "UptimeBot/2.0")

    # ----------------------------------------------------------------- attacks
    def attacker_ip(self):
        r = self.rng
        return f"{r.choice([185, 45, 103, 91, 203])}.{r.randint(1, 254)}.{r.randint(1, 254)}.{r.randint(1, 254)}"

    def attack(self, kind: str):
        r, ip = self.rng, self.attacker_ip()
        start = t = self.at(r.uniform(30, 23 * 60))
        if kind == "web_scan":
            # fast scanners and slower "low and slow" ones that stay under rule thresholds
            gap = r.choice([r.uniform(0.3, 2), r.uniform(20, 40)])
            for _ in range(r.randint(25, 160)):
                p = r.choice(SCAN_PATHS) + (f"?v={r.randint(1, 99)}" if r.random() < 0.3 else "")
                self.http(t, ip, "GET", p, r.choice([404, 404, 404, 403, 401]), r.randint(150, 500), "python-requests/2.31")
                t += timedelta(seconds=gap)
        elif kind == "sqli_xss":
            for _ in range(r.randint(3, 25)):
                self.http(t, ip, "GET", r.choice(INJECTIONS).replace(" ", "%20"), r.choice([200, 400, 500, 403]),
                          r.randint(300, 4000), "sqlmap/1.7")
                t += timedelta(seconds=r.uniform(2, 30))
        elif kind == "credential_stuffing":
            for _ in range(r.randint(20, 150)):
                ok = r.random() < 0.02
                self.http(t, ip, "POST", "/login", 302 if ok else 401, 256 if ok else 512, "Mozilla/5.0")
                t += timedelta(seconds=r.uniform(0.5, 6))
        elif kind == "ssh_bruteforce":
            user = r.choice(["root", "admin"])
            for _ in range(r.randint(8, 60)):
                self.sshd(t, f"Failed password for {user} from {ip} port {r.randint(30000, 60000)} ssh2")
                t += timedelta(seconds=r.uniform(1, 8))
            if r.random() < 0.3:
                self.sshd(t, f"Accepted password for {user} from {ip} port {r.randint(30000, 60000)} ssh2")
        elif kind == "password_spray":
            for u in r.sample(SPRAY_USERS, r.randint(5, 10)):
                self.sshd(t, f"Invalid user {u} from {ip} port {r.randint(30000, 60000)}")
                port = r.randint(30000, 60000)
                self.sshd(t + timedelta(seconds=1), f"Failed password for invalid user {u} from {ip} port {port} ssh2")
                t += timedelta(seconds=r.uniform(20, 70))
        elif kind == "exfiltration":
            # a stolen session paging through the export API: every request succeeds (200),
            # so status-code rules see nothing unusual, but volume and repetition do stand out
            for page in range(r.randint(30, 120)):
                self.http(t, ip, "GET", f"/api/export?report=customers&page={page}", 200,
                          r.randint(400_000, 1_500_000), "Mozilla/5.0")
                t += timedelta(seconds=r.uniform(3, 12))
        self.labels.append({"day": f"{self.date:%Y-%m-%d}", "attack": kind, "ip": ip,
                            "start": f"{start:%Y-%m-%dT%H:%M:%SZ}", "end": f"{t:%Y-%m-%dT%H:%M:%SZ}"})


def generate(out_dir: str | Path, days: int = 5, seed: int = 7) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    first = datetime(2026, 11, 2, tzinfo=timezone.utc)
    labels = []
    for d in range(days):
        day = Day(first + timedelta(days=d), rng)
        day.normal()
        kinds = TRAIN_ATTACKS * 4
        if d == days - 1:
            kinds += TEST_ONLY_ATTACKS * 6
        for kind in kinds:
            day.attack(kind)
        name = f"{day.date:%Y-%m-%d}"
        (out / f"access-{name}.log").write_text("\n".join(line for _, line in sorted(day.web)) + "\n")
        (out / f"auth-{name}.log").write_text("\n".join(line for _, line in sorted(day.auth)) + "\n")
        labels += day.labels
    with open(out / "labels.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["day", "attack", "ip", "start", "end"])
        w.writeheader()
        w.writerows(labels)
    return out


if __name__ == "__main__":
    print(generate(sys.argv[1] if len(sys.argv) > 1 else "data"))
