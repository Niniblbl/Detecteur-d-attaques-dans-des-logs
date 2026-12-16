"""Génère des logs d'exemple réalistes contenant du trafic normal et des attaques.

Toutes les IP « attaquantes » appartiennent aux plages réservées à la documentation
(RFC 5737 : 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) : aucune vraie machine n'est visée.

    python exemples/generer_logs.py
"""

import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)  # mêmes fichiers à chaque exécution
HERE = Path(__file__).parent
START = datetime(2026, 12, 14, 8, 0, 0)

LEGIT_IPS = ["10.0.0.12", "10.0.0.25", "10.0.0.31"]
LEGIT_USERS = ["anita", "deploy", "backup"]
COMMON_USERS = ["root", "admin", "test", "oracle", "postgres", "ubuntu", "pi", "guest", "user", "ftp", "git"]


def syslog(t, msg):
    return f"{t:%b} {t.day:2d} {t:%H:%M:%S} srv-web01 sshd[{random.randint(1000, 65000)}]: {msg}"


def auth_log():
    lines, t = [], START
    # Trafic normal sur deux jours : connexions des admins, quelques fautes de frappe
    for _ in range(120):
        t += timedelta(minutes=random.randint(5, 40))
        ip, user = random.choice(LEGIT_IPS), random.choice(LEGIT_USERS)
        if random.random() < 0.08:
            lines.append((t, syslog(t, f"Failed password for {user} from {ip} port {random.randint(40000, 65000)} ssh2")))
            t += timedelta(seconds=8)
        lines.append((t, syslog(t, f"Accepted publickey for {user} from {ip} port {random.randint(40000, 65000)} ssh2")))

    # 1) Force brute sur root, sans succès
    t = START + timedelta(hours=3, minutes=12)
    for _ in range(40):
        t += timedelta(seconds=random.uniform(0.5, 2.5))
        lines.append((t, syslog(t, f"Failed password for root from 203.0.113.45 port {random.randint(40000, 65000)} ssh2")))

    # 2) Énumération de comptes : un essai par nom d'utilisateur courant
    t = START + timedelta(hours=9, minutes=40)
    for user in COMMON_USERS:
        t += timedelta(seconds=random.uniform(3, 9))
        port = random.randint(40000, 65000)
        if user == "root":
            lines.append((t, syslog(t, f"Failed password for root from 198.51.100.23 port {port} ssh2")))
        else:
            lines.append((t, syslog(t, f"Invalid user {user} from 198.51.100.23 port {port}")))
            lines.append((t, syslog(t, f"Failed password for invalid user {user} from 198.51.100.23 port {port} ssh2")))

    # 3) Force brute qui finit par réussir sur le compte « deploy » : compromission
    t = START + timedelta(hours=26, minutes=5)
    for _ in range(18):
        t += timedelta(seconds=random.uniform(1, 3))
        lines.append((t, syslog(t, f"Failed password for deploy from 192.0.2.77 port {random.randint(40000, 65000)} ssh2")))
    t += timedelta(seconds=2)
    lines.append((t, syslog(t, f"Accepted password for deploy from 192.0.2.77 port {random.randint(40000, 65000)} ssh2")))

    lines.sort(key=lambda x: x[0])
    return [line for _, line in lines]


AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
]
PAGES = ["/", "/index.php", "/produits.php?id=3", "/produits.php?id=7", "/contact.php", "/css/style.css",
         "/js/main.js", "/images/logo.png", "/recherche.php?q=panneaux", "/a-propos.php"]


def combined(t, ip, method, path, status, size, agent):
    return f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} +0100] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}"'


def access_log():
    lines, t = [], START
    # Trafic normal
    for _ in range(600):
        t += timedelta(seconds=random.randint(5, 240))
        ip = f"10.0.{random.randint(0, 3)}.{random.randint(2, 254)}"
        page = random.choice(PAGES)
        status = 404 if random.random() < 0.02 else 200
        lines.append((t, combined(t, ip, "GET", page, status, random.randint(300, 9000), random.choice(AGENTS))))

    # 1) Scan de répertoires avec gobuster
    t = START + timedelta(hours=5, minutes=2)
    for word in ["admin", "backup", "old", "test", "dev", "tmp", "uploads", "private", "db", "logs", "api", "v1",
                 "v2", "cgi-bin", "include", "config", "secret", "panel", "staging", "files", "data", "bak"]:
        t += timedelta(seconds=random.uniform(0.2, 1.5))
        lines.append((t, combined(t, "203.0.113.200", "GET", f"/{word}/", 404, 196, "gobuster/3.6")))

    # 2) Recherche de fichiers sensibles, dont un .env exposé par erreur
    t = START + timedelta(hours=7, minutes=30)
    for path, status in [("/.git/config", 404), ("/wp-login.php", 404), ("/phpmyadmin/", 404),
                         ("/.env", 200), ("/backup.zip", 404), ("/server-status", 403)]:
        t += timedelta(seconds=random.uniform(1, 4))
        lines.append((t, combined(t, "198.51.100.90", "GET", path, status, 240, AGENTS[0])))

    # 3) Injection SQL avec sqlmap, dont une requête qui renvoie 200
    t = START + timedelta(hours=11, minutes=15)
    for payload, status in [("1%27%20OR%20%271%27%3D%271", 500), ("1%20UNION%20SELECT%20username,password%20FROM%20users--", 200),
                            ("1%20AND%20SLEEP(5)", 200), ("1%27%3B%20DROP%20TABLE%20users--", 500)]:
        t += timedelta(seconds=random.uniform(1, 3))
        lines.append((t, combined(t, "192.0.2.150", "GET", f"/produits.php?id={payload}", status, 1200,
                                  "sqlmap/1.8.11#stable (https://sqlmap.org)")))

    # 4) XSS et traversée de répertoires à la main
    t = START + timedelta(hours=15, minutes=48)
    for path, status in [("/recherche.php?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E", 200),
                         ("/recherche.php?q=%3Csvg%20onload%3Dalert(1)%3E", 200),
                         ("/image.php?file=../../../../etc/passwd", 404),
                         ("/ping.php?host=127.0.0.1;cat%20/etc/passwd", 403)]:
        t += timedelta(seconds=random.uniform(4, 15))
        lines.append((t, combined(t, "203.0.113.66", "GET", path, status, 800, AGENTS[2])))

    lines.sort(key=lambda x: x[0])
    return [line for _, line in lines]


if __name__ == "__main__":
    (HERE / "auth.log").write_text("\n".join(auth_log()) + "\n", encoding="utf-8")
    (HERE / "access.log").write_text("\n".join(access_log()) + "\n", encoding="utf-8")
    print("Fichiers générés : exemples/auth.log et exemples/access.log")
