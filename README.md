# Log Attack Detector

![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![Tests](https://img.shields.io/badge/tests-pytest-informational)

*Version française : [README.fr.md](README.fr.md)*

A lightweight command-line tool that analyses **SSH** and **web server** logs (Apache, Nginx) and reports suspicious activity: brute-force attempts, compromised accounts, user enumeration, directory scans, SQL injection, XSS, path traversal and command injection.

Each alert comes with a severity level, the log lines that triggered it, and the matching **MITRE ATT&CK** technique. Reports can be printed to the console or exported as JSON or HTML.

## Motivation

A server exposed to the Internet receives hundreds of SSH login attempts every day, far too many to review by hand. The goal of this project is to separate background noise from the events that matter, and above all to answer one question quickly: **did any attack succeed?**

## Features

| Category | Detection | Severity | MITRE ATT&CK |
|---|---|---|---|
| SSH | Brute force (≥ 5 failures from one IP within 60 s) | High | T1110.001 |
| SSH | Successful login following a burst of failures | **Critical** | T1078 |
| SSH | User enumeration (≥ 4 non-existent usernames) | Medium | T1110.003 |
| Web | SQL injection, XSS, path traversal, command injection | High, or Critical if the server answered 2xx | T1190 |
| Web | Directory scanning (burst of 404 responses) | Medium | T1595.003 |
| Web | Probing for sensitive files (`.env`, `.git/`, backups, admin pages) | Low, or High if exposed (200) | T1083 |
| Web | Offensive tools identified by User-Agent (sqlmap, nikto, gobuster…) | Medium | T1595 |

Other features:
- **Automatic format detection** for `auth.log` (classic syslog and ISO 8601 timestamps, as used by Ubuntu 24.04) and Apache/Nginx *combined* access logs.
- **Rotated logs** (`.gz`) are read directly. Input can also come from standard input, for example `journalctl -u ssh | python -m detecteur -`.
- **Configurable thresholds**, so the tool can be tuned to an Internet-facing server or an internal one.
- **Script-friendly exit codes**: `1` if a high or critical alert is raised, `0` otherwise, `2` on error.
- **No third-party dependencies**: the Python standard library only.

## Quick start

```bash
git clone https://github.com/Niniblbl/Detecteur-d-attaques-dans-des-logs.git
cd Detecteur-d-attaques-dans-des-logs

python -m detecteur exemples/auth.log --annee 2026
python -m detecteur exemples/access.log --format html -o report.html
```

Sample output:

```
5 alerte(s) : 1 critique, 3 haute, 1 moyenne

CRITIQUE Connexion réussie après une force brute  [192.0.2.77]
         Le compte « deploy » s'est connecté après 18 échecs depuis la même IP. Le mot de passe a
         probablement été deviné : isoler la machine et changer le mot de passe.
         15/12 10:05:01 → 15/12 10:05:38 · MITRE T1078 Valid Accounts

HAUTE    Force brute SSH  [203.0.113.45]
         40 échecs de connexion en moins de 60 s (40 au total). Comptes visés : root.
```

The tool's interface and reports are in French.

## Usage on a real server

```bash
sudo python3 -m detecteur /var/log/auth.log
sudo python3 -m detecteur /var/log/nginx/access.log          # or /var/log/apache2/access.log
sudo python3 -m detecteur /var/log/auth.log.2.gz              # rotated log
journalctl -u ssh --since today | python3 -m detecteur -      # systems using journald only
```

Reading these files requires root or membership of the `adm` group.

Example of a daily cron job that only notifies when a serious alert is raised:

```bash
python3 -m detecteur /var/log/auth.log.1 --format json -o /tmp/alerts.json || mail -s "SSH alert" admin@example.com < /tmp/alerts.json
```

### Options

| Option | Description | Default |
|---|---|---|
| `--type auto\|ssh\|web` | Log format | `auto` |
| `--format console\|json\|html` | Report format | `console` |
| `-o FILE` | Write the report to a file | — |
| `--annee YEAR` | Year of syslog entries (classic syslog timestamps have no year) | current year |
| `--seuil-bruteforce N` / `--fenetre-bruteforce S` | Brute-force threshold and time window | 5 / 60 s |
| `--seuil-enumeration N` | Distinct invalid usernames | 4 |
| `--seuil-scan N` / `--fenetre-scan S` | 404 threshold and time window | 15 / 60 s |
| `--liste-blanche FILE` | Trusted IPs or CIDR networks (one per line, `#` for comments), never reported | none |

## How it works

```
detecteur/
├── parsers.py   parses log lines into timestamped events (regular expressions)
├── rules.py     detection rules, thresholds and MITRE ATT&CK mapping
├── report.py    console, JSON and HTML reports
└── cli.py       command-line interface
```

1. **Parsing.** Each line is matched against regular expressions. Unrecognised lines are counted and skipped, so a malformed log never crashes the analysis.
2. **Sliding window.** For brute force and scans, the tool finds, for each IP, the time window that contains the most events. This uses a two-pointer algorithm that runs in linear time. It avoids raising alerts for a user who mistypes a password three times over a day.
3. **Recent failures only.** For the "successful login after brute force" rule, only failures from the previous 10 minutes are counted. An administrator who mistyped their password a few times over several days is not flagged as compromised.
4. **Decoding.** URLs are decoded twice before signature matching, to catch double-encoded payloads (`%2527` → `'`).
5. **Safe reporting.** Log content is attacker-controlled, so everything is HTML-escaped in the report. Otherwise a `<script>` tag hidden in a URL would run in the analyst's browser. A test covers this case.

## Sample data

The files in `exemples/` are generated by `exemples/generer_logs.py`. They mix normal traffic with staged attacks. All attacker IP addresses belong to the ranges reserved for documentation (RFC 5737), so no real host is involved.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

The test suite covers the parsers, the sliding window, every rule (including the absence of false positives on normal traffic), HTML escaping and the command-line interface.

## Limitations and roadmap

- Web signatures only inspect the URL. POST bodies do not appear in access logs.
- The analysis runs on a file, not in real time. A `--follow` mode similar to `tail -f` is planned.
- The tool detects but does not block. It is meant to complement fail2ban or a firewall, not replace them.
- Planned: IP reputation (AbuseIPDB), Windows Security events (4624/4625) and export of the rules in Sigma format.

## Responsible use

Only analyse logs from systems you own or are authorised to audit. Logs contain IP addresses, which are personal data under the GDPR, so keep reports private.

## Author

**Anita Pessel**, Computer Science & Networks engineering student at ISEN Brest
[Interactive résumé](https://niniblbl.github.io/interractive_cv/) · [GitHub](https://github.com/Niniblbl)
