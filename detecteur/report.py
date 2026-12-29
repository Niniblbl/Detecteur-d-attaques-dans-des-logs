"""Mise en forme des résultats : console, JSON ou page HTML autonome."""

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime

from .rules import SEVERITIES, Alert

_COLORS = {"critique": "\033[1;41;97m", "haute": "\033[1;31m", "moyenne": "\033[1;33m", "basse": "\033[1;36m"}
_RESET = "\033[0m"


def summary(alerts: list[Alert]) -> dict:
    by_severity = Counter(a.severity for a in alerts)
    by_ip = Counter()
    for alert in alerts:
        by_ip[alert.ip] += alert.count
    return {
        "alertes": len(alerts),
        "par_severite": {s: by_severity.get(s, 0) for s in SEVERITIES},
        "ip_les_plus_signalees": by_ip.most_common(5),
    }


def to_console(alerts: list[Alert], meta: dict, color: bool = True) -> str:
    paint = (lambda sev, text: f"{_COLORS[sev]}{text}{_RESET}") if color else (lambda sev, text: text)
    out = [
        f"Fichier analysé : {meta['fichier']} (format {meta['format']})",
        f"{meta['evenements']} événements lus, {meta['lignes_ignorees']} lignes ignorées.",
    ]
    if "evenements_liste_blanche" in meta:
        out.append(f"{meta['evenements_liste_blanche']} événements écartés par la liste blanche.")
    out.append("")
    if not alerts:
        out.append("Aucune activité suspecte détectée.")
        return "\n".join(out)
    stats = summary(alerts)
    counts = ", ".join(f"{n} {s}" for s, n in stats["par_severite"].items() if n)
    out.append(f"{stats['alertes']} alerte(s) : {counts}")
    out.append("")
    for alert in alerts:
        out.append(f"{paint(alert.severity, alert.severity.upper().ljust(8))} {alert.title}  [{alert.ip}]")
        out.append(f"         {alert.detail}")
        out.append(f"         {alert.first_seen:%d/%m %H:%M:%S} → {alert.last_seen:%d/%m %H:%M:%S}"
                   f" · MITRE {alert.mitre}")
        out.append("")
    return "\n".join(out)


def to_json(alerts: list[Alert], meta: dict) -> str:
    return json.dumps(
        {"analyse": meta, "resume": summary(alerts), "alertes": [a.to_dict() for a in alerts]},
        ensure_ascii=False, indent=2,
    )


def to_html(alerts: list[Alert], meta: dict) -> str:
    """Rapport HTML d'une seule page, sans dépendance externe. Tout le contenu du log est échappé."""
    e = html.escape
    stats = summary(alerts)
    counts = ", ".join(f"{n} {s}" for s, n in stats["par_severite"].items() if n) or "aucune"
    allowed = ""
    if "evenements_liste_blanche" in meta:
        allowed = f"{meta['evenements_liste_blanche']} écartés par la liste blanche - "
    ips = "".join(
        f"<tr><td>{e(ip)}</td><td>{n}</td></tr>" for ip, n in stats["ip_les_plus_signalees"]
    )
    rows = "".join(
        f"""<tr class="{a.severity}">
<td class="sev">{e(a.severity)}</td><td>{e(a.title)}</td><td>{e(a.ip)}</td>
<td>{a.first_seen:%d/%m %H:%M:%S}</td><td>{a.count}</td></tr>
<tr class="info"><td></td><td colspan="4">{e(a.detail)}<br><small>{e(a.mitre)}</small>
<pre>{e(chr(10).join(a.evidence))}</pre></td></tr>"""
        for a in alerts
    )
    table = (f"<table class=\"alerts\"><colgroup><col style=\"width:85px\"><col><col style=\"width:120px\"><col style=\"width:110px\"><col style=\"width:40px\"></colgroup><tr><th>Gravité</th><th>Alerte</th><th>IP</th><th>Début</th><th>Nb</th></tr>{rows}</table>"
             if alerts else "<p>Rien de suspect dans ce fichier.</p>")
    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rapport - {e(meta['fichier'])}</title>
<style>
body{{font:15px/1.45 Georgia,serif;max-width:900px;margin:30px auto;padding:0 15px;color:#222;background:#fff}}
h1{{font-size:22px;margin:0}}h2{{font-size:17px;margin:28px 0 8px;border-bottom:1px solid #999}}
p.meta{{color:#666;margin:4px 0 0}}
table{{border-collapse:collapse;width:100%;font:14px/1.4 Verdana,sans-serif}}
th{{text-align:left;border-bottom:2px solid #222;padding:4px 6px}}
td{{padding:4px 6px;vertical-align:top}}tr.info td{{border-bottom:1px solid #ddd;padding-bottom:10px;color:#444}}
td.sev{{font-weight:bold;text-transform:uppercase;font-size:12px;white-space:nowrap}}
.critique .sev{{color:#b00}}.haute .sev{{color:#c60}}.moyenne .sev{{color:#875f00}}.basse .sev{{color:#357}}
pre{{font-size:12px;background:#f4f4f4;padding:6px;margin:6px 0 0;white-space:pre-wrap;word-break:break-all}}
.alerts{{table-layout:fixed}}
small{{color:#777}}.ips{{width:auto}}.ips td:last-child{{text-align:right;padding-left:30px}}
@media (prefers-color-scheme:dark){{body{{background:#1a1a1a;color:#ddd}}th{{border-color:#ddd}}tr.info td{{color:#aaa;border-color:#333}}
pre{{background:#262626}}.critique .sev{{color:#f66}}.haute .sev{{color:#f93}}.moyenne .sev{{color:#db3}}.basse .sev{{color:#7ad}}}}
</style></head><body>
<h1>Rapport d'analyse de logs</h1>
<p class="meta">Fichier : {e(meta['fichier'])} ({e(meta['format'])}) - {meta['evenements']} événements lus -
{allowed}{datetime.now():%d/%m/%Y %H:%M}</p>
<h2>Résumé</h2>
<p>{stats['alertes']} alerte(s) : {counts}.</p>
{f'<table class="ips"><tr><th>IP les plus signalées</th><th>Occurrences</th></tr>{ips}</table>' if ips else ''}
<h2>Alertes</h2>
{table}
</body></html>
"""
