"""Lecture des fichiers de logs.

Deux formats sont pris en charge :
- les logs d'authentification SSH (``/var/log/auth.log`` sous Debian/Ubuntu) ;
- les logs d'accès web au format « combined » d'Apache et de Nginx.

Chaque ligne reconnue devient un événement (``SshEvent`` ou ``WebEvent``).
Les lignes qui ne correspondent à aucun format connu sont ignorées et comptées.
"""

from __future__ import annotations

import gzip
import re
import sys
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator
from urllib.parse import unquote_plus

# --------------------------------------------------------------------------
# SSH
# --------------------------------------------------------------------------

# Deux formats de date existent selon la configuration de rsyslog :
# - classique (Ubuntu 22.04 et avant) : "Dec 16 10:15:32 serveur sshd[1234]: Failed password ..."
# - ISO 8601 (Ubuntu 24.04, Debian 12) : "2026-12-16T10:15:32.123456+01:00 serveur sshd[1234]: ..."
# Depuis OpenSSH 9.8, le processus peut aussi s'appeler "sshd-session".
_SYSLOG_PREFIX = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s+(?P<message>.*)$"
)
_ISO_PREFIX = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+"
    r"(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s+(?P<message>.*)$"
)


def _match_syslog(line: str):
    return _SYSLOG_PREFIX.match(line) or _ISO_PREFIX.match(line)


# Messages sshd utiles, du plus précis au plus général.
_SSH_PATTERNS = [
    ("invalid_user", re.compile(r"^Failed password for invalid user (?P<user>\S+) from (?P<ip>\S+) port \d+")),
    ("failed", re.compile(r"^Failed (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port \d+")),
    ("accepted", re.compile(r"^Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port \d+")),
    # Ligne d'information émise juste avant l'échec : utile pour lister les noms testés,
    # mais ce n'est pas une tentative de plus (sinon chaque essai serait compté deux fois).
    ("invalid_notice", re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)")),
]

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


@dataclass(frozen=True)
class SshEvent:
    """Une tentative de connexion SSH."""

    time: datetime
    ip: str
    user: str
    kind: str  # "failed", "invalid_user", "invalid_notice" ou "accepted"
    line_no: int
    raw: str


def parse_ssh_line(line: str, year: int, line_no: int = 0) -> SshEvent | None:
    """Transforme une ligne d'auth.log en événement, ou renvoie None si elle n'est pas utile.

    Le format syslog ne contient pas l'année : elle est passée en paramètre.
    """
    head = _match_syslog(line.strip())
    if not head:
        return None
    message = head["message"]
    for kind, pattern in _SSH_PATTERNS:
        found = pattern.match(message)
        if found:
            if "iso" in head.groupdict():
                time = datetime.fromisoformat(head["iso"])  # l'année est dans la date
            else:
                month = _MONTHS.get(head["month"])
                if month is None:
                    return None
                hour, minute, second = (int(x) for x in head["time"].split(":"))
                time = datetime(year, month, int(head["day"]), hour, minute, second)
            return SshEvent(time, found["ip"], found["user"] or "(vide)", kind, line_no, line.rstrip("\n"))
    return None


# --------------------------------------------------------------------------
# Web (Apache / Nginx, format combined)
# --------------------------------------------------------------------------

# Exemple : 198.51.100.7 - - [16/Dec/2026:10:15:32 +0000] "GET /index.php?id=1 HTTP/1.1" 200 512 "-" "Mozilla/5.0"
_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
)


@dataclass(frozen=True)
class WebEvent:
    """Une requête HTTP reçue par le serveur."""

    time: datetime
    ip: str
    method: str
    path: str  # chemin brut, tel qu'il apparaît dans le log
    status: int
    agent: str
    line_no: int
    raw: str

    @property
    def decoded_path(self) -> str:
        """Chemin décodé deux fois (%2527 -> %27 -> '), pour déjouer le double encodage."""
        return unquote_plus(unquote_plus(self.path))


def parse_web_line(line: str, line_no: int = 0) -> WebEvent | None:
    """Transforme une ligne de log d'accès en événement, ou renvoie None si le format est inconnu."""
    found = _COMBINED.match(line.strip())
    if not found:
        return None
    try:
        time = datetime.strptime(found["time"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
    except ValueError:
        return None
    return WebEvent(
        time=time,
        ip=found["ip"],
        method=found["method"],
        path=found["path"],
        status=int(found["status"]),
        agent=found["agent"] or "",
        line_no=line_no,
        raw=line.rstrip("\n"),
    )


# --------------------------------------------------------------------------
# Détection automatique du format
# --------------------------------------------------------------------------

def guess_format(lines: Iterable[str], sample: int = 50) -> str:
    """Devine le format ("ssh" ou "web") à partir des premières lignes."""
    ssh = web = 0
    for i, line in enumerate(lines):
        if i >= sample:
            break
        if _match_syslog(line.strip()):
            ssh += 1
        elif _COMBINED.match(line.strip()):
            web += 1
    if ssh == web == 0:
        raise ValueError("Format de log non reconnu (ni auth.log SSH, ni log d'accès Apache/Nginx).")
    return "ssh" if ssh >= web else "web"


def read_events(lines: Iterable[str], fmt: str, year: int) -> tuple[list, int]:
    """Lit toutes les lignes et renvoie (événements, nombre de lignes ignorées)."""
    events, skipped = [], 0
    for line_no, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        event = parse_ssh_line(line, year, line_no) if fmt == "ssh" else parse_web_line(line, line_no)
        if event is None:
            skipped += 1
        else:
            events.append(event)
    events.sort(key=lambda e: e.time)
    return events, skipped


def iter_file(path: str) -> Iterator[str]:
    """Lit un fichier ligne par ligne, en tolérant les caractères mal encodés.

    - "-" lit l'entrée standard (ex. : journalctl -u ssh | python -m detecteur -)
    - un fichier .gz (ancien log archivé par logrotate) est décompressé à la volée
    """
    if path == "-":
        yield from sys.stdin
    elif path.endswith(".gz"):
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as handle:
            yield from handle
    else:
        with open(path, encoding="utf-8", errors="replace") as handle:
            yield from handle
