"""Liste blanche d'IP : adresses de confiance à ne jamais signaler.

Le fichier contient une adresse ou un réseau CIDR par ligne (IPv4 ou IPv6).
Les lignes vides et tout ce qui suit un ``#`` sont ignorés :

    # Supervision interne
    10.0.0.0/8
    192.0.2.10      # scanner de vulnérabilités de l'équipe sécurité
    2001:db8::/32
"""

from __future__ import annotations

import ipaddress
from typing import Iterable

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_allowlist(lines: Iterable[str]) -> list[Network]:
    """Transforme les lignes du fichier en réseaux.

    Une adresse seule devient un réseau d'une seule adresse (/32 ou /128).
    Lève ``ValueError`` en indiquant le numéro de la ligne invalide.
    """
    networks = []
    for number, line in enumerate(lines, start=1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        try:
            # strict=False accepte « 10.0.0.1/8 » en le ramenant à 10.0.0.0/8.
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            raise ValueError(f"ligne {number} : « {entry} » n'est ni une adresse IP ni un réseau CIDR") from None
    return networks


def load_allowlist(path: str) -> list[Network]:
    with open(path, encoding="utf-8") as handle:
        return parse_allowlist(handle)


def is_allowed(ip: str, networks: list[Network]) -> bool:
    """Vrai si ``ip`` appartient à l'un des réseaux. Une IP illisible n'est jamais autorisée."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # Une IPv4 n'est jamais « dans » un réseau IPv6 (et inversement) : on compare les versions d'abord.
    return any(address.version == net.version and address in net for net in networks)


def filter_events(events: list, networks: list[Network]) -> tuple[list, int]:
    """Retire les événements venant d'IP de confiance. Renvoie (événements gardés, nombre retirés)."""
    if not networks:
        return events, 0
    kept = [e for e in events if not is_allowed(e.ip, networks)]
    return kept, len(events) - len(kept)
