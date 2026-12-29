"""Point d'entrée en ligne de commande.

Exemples :
    python -m detecteur exemples/auth.log
    python -m detecteur exemples/access.log --format html -o rapport.html
    python -m detecteur /var/log/auth.log --seuil-bruteforce 10 --fenetre-bruteforce 120
    python -m detecteur /var/log/auth.log --liste-blanche ips_de_confiance.txt
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime

from . import parsers
from .allowlist import filter_events, load_allowlist
from .report import to_console, to_html, to_json
from .rules import Settings, run_rules


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="detecteur",
        description="Détecte les attaques (force brute, scans, injections…) dans des logs SSH ou web.",
    )
    p.add_argument("fichier", help="fichier de log à analyser (auth.log, access.log, .gz accepté, - pour l'entrée standard)")
    p.add_argument("--type", choices=["auto", "ssh", "web"], default="auto",
                   help="format du log (détecté automatiquement par défaut)")
    p.add_argument("--format", choices=["console", "json", "html"], default="console", dest="output",
                   help="format du rapport (console par défaut)")
    p.add_argument("-o", "--sortie", help="écrit le rapport dans ce fichier au lieu de l'afficher")
    p.add_argument("--annee", type=int, default=datetime.now().year,
                   help="année des logs SSH, absente du format syslog (année en cours par défaut)")
    p.add_argument("--liste-blanche", metavar="FICHIER",
                   help="IP ou réseaux CIDR de confiance (un par ligne) à ne jamais signaler")
    p.add_argument("--sans-couleur", action="store_true", help="désactive les couleurs dans la console")
    s = Settings()
    p.add_argument("--seuil-bruteforce", type=int, default=s.bruteforce_attempts,
                   help=f"échecs SSH déclenchant une alerte (défaut {s.bruteforce_attempts})")
    p.add_argument("--fenetre-bruteforce", type=int, default=s.bruteforce_window,
                   help=f"fenêtre de temps en secondes (défaut {s.bruteforce_window})")
    p.add_argument("--seuil-enumeration", type=int, default=s.enumeration_users,
                   help=f"noms d'utilisateur invalides différents (défaut {s.enumeration_users})")
    p.add_argument("--seuil-scan", type=int, default=s.scan_404,
                   help=f"réponses 404 déclenchant une alerte de scan (défaut {s.scan_404})")
    p.add_argument("--fenetre-scan", type=int, default=s.scan_window,
                   help=f"fenêtre de temps en secondes (défaut {s.scan_window})")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    allowlist = []
    if args.liste_blanche:
        try:
            allowlist = load_allowlist(args.liste_blanche)
        except OSError as err:
            print(f"Impossible de lire {args.liste_blanche} : {err.strerror}", file=sys.stderr)
            return 2
        except ValueError as err:
            print(f"Liste blanche invalide ({args.liste_blanche}), {err}", file=sys.stderr)
            return 2
    try:
        lines = list(parsers.iter_file(args.fichier))
    except OSError as err:
        print(f"Impossible de lire {args.fichier} : {err.strerror}", file=sys.stderr)
        return 2
    try:
        fmt = parsers.guess_format(lines) if args.type == "auto" else args.type
    except ValueError as err:
        print(err, file=sys.stderr)
        return 2

    events, skipped = parsers.read_events(lines, fmt, args.annee)
    # Filtré avant les règles : une IP de confiance ne compte ni dans les seuils ni dans les alertes.
    events, allowed = filter_events(events, allowlist)
    settings = Settings(
        bruteforce_attempts=args.seuil_bruteforce,
        bruteforce_window=args.fenetre_bruteforce,
        enumeration_users=args.seuil_enumeration,
        scan_404=args.seuil_scan,
        scan_window=args.fenetre_scan,
    )
    alerts = run_rules(events, fmt, settings)
    meta = {"fichier": args.fichier, "format": fmt, "evenements": len(events), "lignes_ignorees": skipped}
    if args.liste_blanche:
        meta["evenements_liste_blanche"] = allowed

    if args.output == "json":
        report = to_json(alerts, meta)
    elif args.output == "html":
        report = to_html(alerts, meta)
    else:
        report = to_console(alerts, meta, color=not args.sans_couleur and not args.sortie and sys.stdout.isatty())

    if args.sortie:
        with open(args.sortie, "w", encoding="utf-8") as handle:
            handle.write(report)
        print(f"Rapport écrit dans {args.sortie} ({len(alerts)} alerte(s)).")
    else:
        print(report)
    # Code de sortie utile dans un script : 1 si une alerte critique ou haute a été levée.
    return 1 if any(a.severity in ("critique", "haute") for a in alerts) else 0
