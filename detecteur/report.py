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
        "",
    ]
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
    cards = "".join(
        f'<div class="card {s}"><b>{stats["par_severite"][s]}</b><span>{s}</span></div>' for s in SEVERITIES
    )
    top = max((n for _, n in stats["ip_les_plus_signalees"]), default=1)
    bars = "".join(
        f'<div class="bar"><span>{e(ip)}</span><i style="width:{n / top * 100:.0f}%"></i><b>{n}</b></div>'
        for ip, n in stats["ip_les_plus_signalees"]
    ) or "<p>Aucune.</p>"
    rows = "".join(
        f"""<details class="alert {a.severity}"><summary><em>{e(a.severity)}</em><strong>{e(a.title)}</strong>
<code>{e(a.ip)}</code><time>{a.first_seen:%d/%m %H:%M:%S}</time></summary>
<p>{e(a.detail)}</p><p class="mitre">MITRE ATT&amp;CK : {e(a.mitre)} · {a.count} occurrence(s)</p>
<pre>{e(chr(10).join(a.evidence))}</pre></details>"""
        for a in alerts
    ) or '<p class="ok">Aucune activité suspecte détectée.</p>'
    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rapport d'analyse — {e(meta['fichier'])}</title>
<style>
:root{{color-scheme:light dark;--bg:light-dark(#f7f7f5,#121417);--ink:light-dark(#16181c,#eceef1);--soft:light-dark(#5d636c,#9aa1ab);
--panel:light-dark(#fff,#1b1e23);--line:light-dark(#e3e4e6,#2c3037);--crit:#d62839;--high:#e8590c;--med:#d9a400;--low:#1c7ed6}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}}
main{{max-width:1000px;margin:0 auto;padding:32px 16px}}h1{{font-size:32px;margin:0 0 4px}}h2{{margin:32px 0 12px}}
.meta{{color:var(--soft);margin:0}}.cards{{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-top:24px}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px;border-top:5px solid}}
.card b{{display:block;font-size:34px}}.card span{{color:var(--soft);text-transform:capitalize}}
.critique{{border-color:var(--crit)}}.haute{{border-color:var(--high)}}.moyenne{{border-color:var(--med)}}.basse{{border-color:var(--low)}}
.card.critique,.card.haute,.card.moyenne,.card.basse{{border-left-color:var(--line);border-right-color:var(--line);border-bottom-color:var(--line)}}
.bar{{display:grid;grid-template-columns:140px minmax(0,1fr) 50px;gap:10px;align-items:center;margin:6px 0}}
.bar i{{height:14px;background:var(--ink);border-radius:4px;opacity:.75}}.bar span{{font-family:ui-monospace,monospace}}
.alert{{background:var(--panel);border:1px solid var(--line);border-left:6px solid;border-radius:10px;margin:10px 0;padding:0 16px}}
.alert.critique{{border-left-color:var(--crit)}}.alert.haute{{border-left-color:var(--high)}}.alert.moyenne{{border-left-color:var(--med)}}.alert.basse{{border-left-color:var(--low)}}
summary{{display:flex;flex-wrap:wrap;gap:12px;align-items:center;padding:14px 0;cursor:pointer}}
summary em{{font-style:normal;font-weight:700;text-transform:uppercase;font-size:13px;width:80px}}summary time{{margin-left:auto;color:var(--soft)}}
pre{{background:var(--bg);border-radius:8px;padding:12px;overflow-x:auto;font-size:13px}}.mitre{{color:var(--soft)}}
@media(max-width:600px){{.cards{{grid-template-columns:repeat(2,minmax(0,1fr))}}.bar{{grid-template-columns:110px minmax(0,1fr) 40px}}}}
</style></head><body><main>
<h1>Rapport d'analyse de logs</h1>
<p class="meta">{e(meta['fichier'])} · format {e(meta['format'])} · {meta['evenements']} événements ·
généré le {datetime.now():%d/%m/%Y à %H:%M}</p>
<div class="cards">{cards}</div>
<h2>IP les plus signalées</h2>{bars}
<h2>Alertes</h2>{rows}
</main></body></html>
"""
