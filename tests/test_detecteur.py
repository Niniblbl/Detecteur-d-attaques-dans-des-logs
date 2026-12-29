"""Tests des parseurs, des règles et des rapports. Lancer avec : python -m pytest"""

from datetime import datetime, timedelta
from pathlib import Path

from detecteur import parsers
from detecteur.cli import main
from detecteur.report import to_html
from detecteur.rules import (Settings, densest_window, run_rules, ssh_bruteforce,
                             ssh_success_after_bruteforce, ssh_user_enumeration, web_attack_payloads,
                             web_scan, web_sensitive_files)

EXEMPLES = Path(__file__).parent.parent / "exemples"
T0 = datetime(2026, 12, 14, 10, 0, 0)


def ssh(kind, ip, user, seconds):
    t = T0 + timedelta(seconds=seconds)
    return parsers.SshEvent(t, ip, user, kind, 0, f"{kind} {user} {ip}")


def web(path, status=200, ip="192.0.2.1", seconds=0, agent="Mozilla/5.0"):
    t = T0 + timedelta(seconds=seconds)
    return parsers.WebEvent(t, ip, "GET", path, status, agent, 0, path)


# ---------------------------------------------------------------- parseurs

def test_parse_failed_password():
    e = parsers.parse_ssh_line(
        "Dec 16 10:15:32 srv sshd[1234]: Failed password for root from 203.0.113.5 port 52314 ssh2", 2026)
    assert (e.kind, e.user, e.ip, e.time) == ("failed", "root", "203.0.113.5", datetime(2026, 12, 16, 10, 15, 32))


def test_parse_invalid_user_variants():
    a = parsers.parse_ssh_line("Dec  1 08:00:00 srv sshd[1]: Failed password for invalid user oracle from 198.51.100.2 port 22 ssh2", 2026)
    b = parsers.parse_ssh_line("Dec  1 08:00:00 srv sshd[1]: Invalid user oracle from 198.51.100.2 port 22", 2026)
    assert a.kind == "invalid_user" and b.kind == "invalid_notice" and a.user == b.user == "oracle"


def test_parse_ignores_other_lines():
    assert parsers.parse_ssh_line("Dec 16 10:15:32 srv CRON[99]: pam_unix(cron:session): session opened", 2026) is None
    assert parsers.parse_web_line("ceci n'est pas un log") is None


def test_parse_web_line_and_decoding():
    e = parsers.parse_web_line('192.0.2.9 - - [14/Dec/2026:19:15:02 +0100] "GET /p.php?id=1%2527 HTTP/1.1" 500 12 "-" "sqlmap/1.8"')
    assert (e.ip, e.status, e.agent) == ("192.0.2.9", 500, "sqlmap/1.8")
    assert e.decoded_path == "/p.php?id=1'"  # double encodage déjoué


def test_guess_format():
    assert parsers.guess_format((EXEMPLES / "auth.log").read_text().splitlines()) == "ssh"
    assert parsers.guess_format((EXEMPLES / "access.log").read_text().splitlines()) == "web"


# ---------------------------------------------------------------- fenêtre glissante

def test_densest_window():
    times = [T0 + timedelta(seconds=s) for s in (0, 100, 101, 102, 103, 300)]
    assert densest_window(times, timedelta(seconds=10)) == (4, 1, 4)


# ---------------------------------------------------------------- règles SSH

def test_bruteforce_threshold():
    s = Settings(bruteforce_attempts=5, bruteforce_window=60)
    slow = [ssh("failed", "203.0.113.1", "root", i * 30) for i in range(5)]   # 5 échecs étalés sur 2 min
    fast = [ssh("failed", "203.0.113.2", "root", i * 2) for i in range(5)]    # 5 échecs en 8 s
    alerts = ssh_bruteforce(slow + fast, s)
    assert [a.ip for a in alerts] == ["203.0.113.2"]


def test_success_after_bruteforce_only_when_recent():
    s = Settings()
    attack = [ssh("failed", "192.0.2.7", "deploy", i) for i in range(6)] + [ssh("accepted", "192.0.2.7", "deploy", 10)]
    assert len(ssh_success_after_bruteforce(attack, s)) == 1
    # un utilisateur qui se trompe parfois sur plusieurs jours n'est pas une compromission
    typos = [ssh("failed", "10.0.0.5", "anita", i * 86400) for i in range(6)] + [ssh("accepted", "10.0.0.5", "anita", 6 * 86400)]
    assert ssh_success_after_bruteforce(typos, s) == []


def test_user_enumeration():
    evs = [ssh("invalid_user", "198.51.100.3", u, i) for i, u in enumerate(["admin", "test", "pi", "oracle"])]
    assert ssh_user_enumeration(evs, Settings(enumeration_users=4))[0].count == 4


# ---------------------------------------------------------------- règles web

def test_web_payloads():
    evs = [web("/p.php?id=1%20UNION%20SELECT%20password%20FROM%20users"),
           web("/s.php?q=%3Cscript%3Ealert(1)%3C/script%3E", status=404),
           web("/f.php?file=../../etc/passwd", status=403),
           web("/produits.php?id=3")]
    rules = {a.rule: a for a in web_attack_payloads(evs, Settings())}
    assert set(rules) == {"web_sql_injection", "web_xss", "web_path_traversal"}
    assert rules["web_sql_injection"].severity == "critique"  # réponse 200 : l'attaque a peut-être abouti


def test_web_scan_and_sensitive_files():
    scan = [web(f"/dir{i}/", status=404, ip="203.0.113.9", seconds=i) for i in range(20)]
    assert web_scan(scan, Settings(scan_404=15))[0].ip == "203.0.113.9"
    probes = [web("/.env", status=200, ip="198.51.100.4"), web("/.git/config", status=404, ip="198.51.100.4")]
    assert web_sensitive_files(probes, Settings())[0].severity == "haute"


def test_normal_traffic_raises_nothing():
    evs = [web(p, seconds=i * 30) for i, p in enumerate(["/", "/contact.php", "/produits.php?id=7", "/css/style.css"])]
    assert run_rules(evs, "web", Settings()) == []


# ---------------------------------------------------------------- rapports et CLI

def test_html_report_escapes_log_content():
    evs = [web("/s.php?q=<script>alert(1)</script>")]
    page = to_html(run_rules(evs, "web", Settings()), {"fichier": "x.log", "format": "web", "evenements": 1})
    assert "<script>alert(1)" not in page and "&lt;script&gt;" in page


def test_cli_on_examples(capsys):
    assert main([str(EXEMPLES / "auth.log"), "--annee", "2026", "--sans-couleur"]) == 1
    out = capsys.readouterr().out
    assert "Connexion réussie après une force brute" in out and "192.0.2.77" in out


def test_cli_missing_file(capsys):
    assert main(["fichier-inexistant.log"]) == 2


def test_parse_iso_timestamp_and_sshd_session():
    e = parsers.parse_ssh_line(
        "2026-12-16T10:15:32.481920+01:00 srv sshd-session[812]: Failed password for root from 203.0.113.5 port 4022 ssh2", 1999)
    assert e.time == datetime(2026, 12, 16, 10, 15, 32) and e.kind == "failed"  # l'année vient du log, pas du paramètre
    assert parsers.guess_format([e.raw]) == "ssh"


def test_read_gzip(tmp_path):
    import gzip
    archive = tmp_path / "auth.log.2.gz"
    with gzip.open(archive, "wt", encoding="utf-8") as f:
        f.write("Dec 16 10:15:32 srv sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2\n")
    assert len(list(parsers.iter_file(str(archive)))) == 1


# ---------------------------------------------------------------- liste blanche

def test_parse_allowlist_formats():
    from detecteur.allowlist import is_allowed, parse_allowlist
    nets = parse_allowlist(["# commentaire", "", "10.0.0.0/8", "192.0.2.10  # scanner interne", "2001:db8::/32"])
    assert len(nets) == 3
    assert is_allowed("10.20.30.40", nets) and is_allowed("192.0.2.10", nets) and is_allowed("2001:db8::1", nets)
    assert not is_allowed("192.0.2.11", nets) and not is_allowed("203.0.113.5", nets)
    assert not is_allowed("pas-une-ip", nets)


def test_parse_allowlist_rejects_garbage():
    import pytest
    from detecteur.allowlist import parse_allowlist
    with pytest.raises(ValueError, match="ligne 2"):
        parse_allowlist(["10.0.0.1", "10.0.0.300"])


def test_allowlisted_ip_raises_no_alert():
    from detecteur.allowlist import filter_events, parse_allowlist
    events = [ssh("failed", "10.0.0.5", "root", s) for s in range(10)]
    events += [ssh("failed", "203.0.113.5", "root", s) for s in range(10)]
    kept, removed = filter_events(events, parse_allowlist(["10.0.0.0/24"]))
    assert removed == 10
    assert [a.ip for a in ssh_bruteforce(kept, Settings())] == ["203.0.113.5"]


def test_cli_allowlist(tmp_path, capsys):
    allow = tmp_path / "confiance.txt"
    allow.write_text("192.0.2.77\n")
    main([str(EXEMPLES / "auth.log"), "--annee", "2026", "--sans-couleur", "--liste-blanche", str(allow)])
    out = capsys.readouterr().out
    assert "192.0.2.77" not in out and "écartés par la liste blanche" in out


def test_cli_allowlist_invalid(tmp_path, capsys):
    allow = tmp_path / "confiance.txt"
    allow.write_text("n'importe quoi\n")
    assert main([str(EXEMPLES / "auth.log"), "--liste-blanche", str(allow)]) == 2
    assert "ligne 1" in capsys.readouterr().err
