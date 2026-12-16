"""Règles de détection.

Chaque règle reçoit la liste des événements (triés par date) et renvoie des alertes.
Les seuils sont réglables via ``Settings`` (et donc via la ligne de commande).
Chaque alerte est rattachée à une technique MITRE ATT&CK pour la situer dans
le vocabulaire commun des équipes de sécurité.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable

from .parsers import SshEvent, WebEvent

SEVERITIES = ["critique", "haute", "moyenne", "basse"]


@dataclass
class Alert:
    rule: str
    severity: str  # "critique", "haute", "moyenne" ou "basse"
    ip: str
    title: str
    detail: str
    first_seen: datetime
    last_seen: datetime
    count: int
    mitre: str
    evidence: list[str] = field(default_factory=list)  # quelques lignes de log en exemple

    def to_dict(self) -> dict:
        return {
            "regle": self.rule,
            "severite": self.severity,
            "ip": self.ip,
            "titre": self.title,
            "detail": self.detail,
            "debut": self.first_seen.isoformat(sep=" "),
            "fin": self.last_seen.isoformat(sep=" "),
            "occurrences": self.count,
            "mitre": self.mitre,
            "exemples": self.evidence,
        }


@dataclass
class Settings:
    """Seuils de détection, modifiables selon le contexte du serveur."""

    bruteforce_attempts: int = 5        # échecs SSH ...
    bruteforce_window: int = 60         # ... en moins de N secondes
    success_lookback: int = 600         # échecs pris en compte avant une connexion réussie (secondes)
    enumeration_users: int = 4          # noms d'utilisateur inexistants différents testés par une IP
    scan_404: int = 15                  # réponses 404 ...
    scan_window: int = 60               # ... en moins de N secondes
    evidence_lines: int = 3             # lignes de log gardées comme preuve dans chaque alerte


def densest_window(times: list[datetime], window: timedelta) -> tuple[int, int, int]:
    """Trouve la fenêtre de durée ``window`` qui contient le plus d'événements.

    Algorithme à deux pointeurs, en O(n) sur une liste triée.
    Renvoie (nombre, indice de début, indice de fin).
    """
    best = (0, 0, 0)
    start = 0
    for end, time in enumerate(times):
        while time - times[start] > window:
            start += 1
        size = end - start + 1
        if size > best[0]:
            best = (size, start, end)
    return best


def _by_ip(events):
    groups = defaultdict(list)
    for event in events:
        groups[event.ip].append(event)
    return groups


def _evidence(events, settings: Settings) -> list[str]:
    return [e.raw for e in events[: settings.evidence_lines]]


# --------------------------------------------------------------------------
# Règles SSH
# --------------------------------------------------------------------------

FAILED_KINDS = {"failed", "invalid_user"}


def ssh_bruteforce(events: list[SshEvent], settings: Settings) -> list[Alert]:
    """Beaucoup d'échecs de connexion depuis une même IP en peu de temps."""
    alerts = []
    window = timedelta(seconds=settings.bruteforce_window)
    for ip, evs in _by_ip(e for e in events if e.kind in FAILED_KINDS).items():
        count, i, j = densest_window([e.time for e in evs], window)
        if count >= settings.bruteforce_attempts:
            burst = evs[i : j + 1]
            users = sorted({e.user for e in burst})
            alerts.append(Alert(
                rule="ssh_bruteforce",
                severity="haute",
                ip=ip,
                title="Force brute SSH",
                detail=(f"{count} échecs de connexion en moins de {settings.bruteforce_window} s "
                        f"({len(evs)} au total). Comptes visés : {', '.join(users[:6])}"
                        f"{'…' if len(users) > 6 else ''}."),
                first_seen=evs[0].time,
                last_seen=evs[-1].time,
                count=len(evs),
                mitre="T1110.001 Brute Force : Password Guessing",
                evidence=_evidence(burst, settings),
            ))
    return alerts


def ssh_success_after_bruteforce(events: list[SshEvent], settings: Settings) -> list[Alert]:
    """Une connexion réussit juste après une rafale d'échecs depuis la même IP : compte probablement compromis.

    On ne regarde que les échecs récents (``success_lookback`` secondes avant la connexion),
    pour ne pas confondre avec un utilisateur légitime qui se trompe de temps en temps.
    """
    alerts = []
    lookback = timedelta(seconds=settings.success_lookback)
    failures = defaultdict(list)
    for event in events:  # les événements sont déjà triés par date
        if event.kind in FAILED_KINDS:
            failures[event.ip].append(event)
        elif event.kind == "accepted":
            recent = [f for f in failures[event.ip] if event.time - f.time <= lookback]
            if len(recent) >= settings.bruteforce_attempts:
                alerts.append(Alert(
                    rule="ssh_success_after_bruteforce",
                    severity="critique",
                    ip=event.ip,
                    title="Connexion réussie après une force brute",
                    detail=(f"Le compte « {event.user} » s'est connecté après {len(recent)} échecs "
                            f"depuis la même IP. Le mot de passe a probablement été deviné : "
                            f"isoler la machine et changer le mot de passe."),
                    first_seen=recent[0].time,
                    last_seen=event.time,
                    count=len(recent) + 1,
                    mitre="T1078 Valid Accounts",
                    evidence=_evidence(recent[-2:], settings) + [event.raw],
                ))
            failures[event.ip].clear()  # la rafale est traitée : on repart de zéro pour cette IP
    return alerts


def ssh_user_enumeration(events: list[SshEvent], settings: Settings) -> list[Alert]:
    """Une IP essaie de nombreux noms d'utilisateur qui n'existent pas sur le serveur."""
    alerts = []
    invalid = [e for e in events if e.kind in {"invalid_user", "invalid_notice"}]
    for ip, evs in _by_ip(invalid).items():
        users = sorted({e.user for e in evs})
        if len(users) >= settings.enumeration_users:
            alerts.append(Alert(
                rule="ssh_user_enumeration",
                severity="moyenne",
                ip=ip,
                title="Énumération de comptes SSH",
                detail=(f"{len(users)} noms d'utilisateur inexistants testés : "
                        f"{', '.join(users[:8])}{'…' if len(users) > 8 else ''}."),
                first_seen=evs[0].time,
                last_seen=evs[-1].time,
                count=len(evs),
                mitre="T1110.003 Brute Force : Password Spraying",
                evidence=_evidence(evs, settings),
            ))
    return alerts


# --------------------------------------------------------------------------
# Règles web
# --------------------------------------------------------------------------

# Signatures d'attaques recherchées dans l'URL (une fois décodée).
WEB_SIGNATURES: dict[str, tuple[str, str, re.Pattern]] = {
    "sql_injection": (
        "Injection SQL", "haute",
        re.compile(r"(\bunion\b.{0,40}\bselect\b|'\s*or\s*'?\d*'?\s*=\s*'?\d|\bor\s+1\s*=\s*1\b|"
                   r"\bsleep\s*\(|\bbenchmark\s*\(|information_schema|;\s*drop\s+table|--\s*$)", re.I),
    ),
    "xss": (
        "Cross-Site Scripting (XSS)", "haute",
        re.compile(r"(<\s*script|javascript\s*:|on(error|load|mouseover)\s*=|<\s*svg[^>]*on\w+\s*=|"
                   r"document\.cookie|alert\s*\()", re.I),
    ),
    "path_traversal": (
        "Traversée de répertoires", "haute",
        re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|boot\.ini|win\.ini)", re.I),
    ),
    "command_injection": (
        "Injection de commandes", "haute",
        re.compile(r"(;|\||`|\$\()\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh)\b", re.I),
    ),
}

# Fichiers et pages que les robots de scan cherchent systématiquement.
SENSITIVE_PATHS = re.compile(
    r"^/(\.env|\.git/|\.svn/|\.htpasswd|\.ds_store|wp-login\.php|wp-admin|xmlrpc\.php|phpmyadmin|"
    r"pma/|admin\.php|config\.php\.bak|backup\.(zip|sql|tar\.gz)|server-status|actuator)",
    re.I,
)

# Outils d'attaque qui se signalent dans le User-Agent.
SCANNER_AGENTS = re.compile(r"(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|hydra|zgrab|nuclei)", re.I)


def web_attack_payloads(events: list[WebEvent], settings: Settings) -> list[Alert]:
    """Requêtes contenant une charge d'attaque connue (SQLi, XSS, traversée, injection de commande)."""
    hits = defaultdict(list)  # (ip, type) -> événements
    for event in events:
        path = event.decoded_path
        for key, (_, _, pattern) in WEB_SIGNATURES.items():
            if pattern.search(path):
                hits[(event.ip, key)].append(event)
    alerts = []
    for (ip, key), evs in hits.items():
        label, severity, _ = WEB_SIGNATURES[key]
        succeeded = [e for e in evs if 200 <= e.status < 300]
        detail = f"{len(evs)} requête(s) contenant une signature d'attaque : {label}."
        if succeeded:
            detail += f" {len(succeeded)} ont reçu une réponse 2xx : vérifier si l'attaque a abouti."
        alerts.append(Alert(
            rule=f"web_{key}",
            severity="critique" if succeeded and key != "xss" else severity,
            ip=ip,
            title=label,
            detail=detail,
            first_seen=evs[0].time,
            last_seen=evs[-1].time,
            count=len(evs),
            mitre="T1190 Exploit Public-Facing Application",
            evidence=_evidence(evs, settings),
        ))
    return alerts


def web_scan(events: list[WebEvent], settings: Settings) -> list[Alert]:
    """Beaucoup de pages inexistantes (404) demandées en peu de temps : scan de répertoires."""
    alerts = []
    window = timedelta(seconds=settings.scan_window)
    for ip, evs in _by_ip(e for e in events if e.status == 404).items():
        count, i, j = densest_window([e.time for e in evs], window)
        if count >= settings.scan_404:
            alerts.append(Alert(
                rule="web_scan",
                severity="moyenne",
                ip=ip,
                title="Scan de répertoires web",
                detail=f"{count} réponses 404 en moins de {settings.scan_window} s ({len(evs)} au total).",
                first_seen=evs[0].time,
                last_seen=evs[-1].time,
                count=len(evs),
                mitre="T1595.003 Active Scanning : Wordlist Scanning",
                evidence=_evidence(evs[i : j + 1], settings),
            ))
    return alerts


def web_sensitive_files(events: list[WebEvent], settings: Settings) -> list[Alert]:
    """Recherche de fichiers sensibles (.env, .git, sauvegardes, pages d'admin connues)."""
    alerts = []
    probes = [e for e in events if SENSITIVE_PATHS.search(e.path)]
    for ip, evs in _by_ip(probes).items():
        exposed = [e for e in evs if e.status == 200]
        paths = sorted({e.path.split("?")[0] for e in evs})
        detail = f"Fichiers sensibles demandés : {', '.join(paths[:6])}{'…' if len(paths) > 6 else ''}."
        if exposed:
            detail += " Au moins un a répondu 200 : le fichier est peut-être exposé publiquement."
        alerts.append(Alert(
            rule="web_sensitive_files",
            severity="haute" if exposed else "basse",
            ip=ip,
            title="Recherche de fichiers sensibles",
            detail=detail,
            first_seen=evs[0].time,
            last_seen=evs[-1].time,
            count=len(evs),
            mitre="T1083 File and Directory Discovery",
            evidence=_evidence(exposed or evs, settings),
        ))
    return alerts


def web_scanner_agent(events: list[WebEvent], settings: Settings) -> list[Alert]:
    """Outil d'attaque reconnu dans le User-Agent (sqlmap, nikto, nmap…)."""
    alerts = []
    for ip, evs in _by_ip(e for e in events if SCANNER_AGENTS.search(e.agent)).items():
        tools = sorted({SCANNER_AGENTS.search(e.agent).group(1).lower() for e in evs})
        alerts.append(Alert(
            rule="web_scanner_agent",
            severity="moyenne",
            ip=ip,
            title="Outil d'attaque identifié",
            detail=f"User-Agent d'outil offensif : {', '.join(tools)} ({len(evs)} requêtes).",
            first_seen=evs[0].time,
            last_seen=evs[-1].time,
            count=len(evs),
            mitre="T1595 Active Scanning",
            evidence=_evidence(evs, settings),
        ))
    return alerts


SSH_RULES: list[Callable] = [ssh_bruteforce, ssh_success_after_bruteforce, ssh_user_enumeration]
WEB_RULES: list[Callable] = [web_attack_payloads, web_scan, web_sensitive_files, web_scanner_agent]


def run_rules(events: list, fmt: str, settings: Settings) -> list[Alert]:
    """Applique toutes les règles du format et trie les alertes par gravité puis par date."""
    rules = SSH_RULES if fmt == "ssh" else WEB_RULES
    alerts = [alert for rule in rules for alert in rule(events, settings)]
    alerts.sort(key=lambda a: (SEVERITIES.index(a.severity), a.first_seen))
    return alerts
