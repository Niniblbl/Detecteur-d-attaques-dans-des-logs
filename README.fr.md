# Détecteur d'attaques dans des logs

![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![Dépendances](https://img.shields.io/badge/d%C3%A9pendances-aucune-brightgreen) ![Tests](https://img.shields.io/badge/tests-pytest-informational)

*English version: [README.md](README.md)*

Outil en ligne de commande qui analyse les logs **SSH** et **serveur web** (Apache, Nginx) et signale les activités suspectes : force brute, comptes compromis, énumération d'utilisateurs, scans de répertoires, injection SQL, XSS, traversée de répertoires et injection de commandes.

Chaque alerte indique un niveau de gravité, les lignes de log qui l'ont déclenchée et la technique **MITRE ATT&CK** correspondante. Les rapports s'affichent dans la console ou s'exportent en JSON et en HTML.

## Contexte

Un serveur exposé sur Internet reçoit des centaines de tentatives de connexion SSH chaque jour, bien trop pour être examinées à la main. L'objectif du projet est de séparer le bruit de fond des événements importants, et surtout de répondre vite à une question : **une attaque a-t-elle abouti ?**

## Fonctionnalités

| Catégorie | Détection | Gravité | MITRE ATT&CK |
|---|---|---|---|
| SSH | Force brute (≥ 5 échecs depuis une IP en moins de 60 s) | Haute | T1110.001 |
| SSH | Connexion réussie après une rafale d'échecs | **Critique** | T1078 |
| SSH | Énumération de comptes (≥ 4 noms d'utilisateur inexistants) | Moyenne | T1110.003 |
| Web | Injection SQL, XSS, traversée de répertoires, injection de commandes | Haute, ou critique si le serveur a répondu 2xx | T1190 |
| Web | Scan de répertoires (rafale de réponses 404) | Moyenne | T1595.003 |
| Web | Recherche de fichiers sensibles (`.env`, `.git/`, sauvegardes, pages d'admin) | Basse, ou haute si exposé (200) | T1083 |
| Web | Outils offensifs identifiés par leur User-Agent (sqlmap, nikto, gobuster…) | Moyenne | T1595 |

Autres fonctionnalités :
- **Détection automatique du format** : `auth.log` (dates syslog classiques et ISO 8601, comme sous Ubuntu 24.04) et logs d'accès Apache/Nginx au format *combined*.
- **Logs archivés** (`.gz`) lus directement. L'entrée peut aussi venir de l'entrée standard, par exemple `journalctl -u ssh | python -m detecteur -`.
- **Seuils réglables**, pour adapter l'outil à un serveur exposé sur Internet ou à un serveur interne.
- **Codes de sortie utilisables dans un script** : `1` si une alerte haute ou critique est levée, `0` sinon, `2` en cas d'erreur.
- **Aucune dépendance externe** : uniquement la bibliothèque standard de Python.

## Démarrage rapide

```bash
git clone https://github.com/Niniblbl/Detecteur-d-attaques-dans-des-logs.git
cd Detecteur-d-attaques-dans-des-logs

python -m detecteur exemples/auth.log --annee 2026
python -m detecteur exemples/access.log --format html -o rapport.html
```

Exemple de sortie :

```
5 alerte(s) : 1 critique, 3 haute, 1 moyenne

CRITIQUE Connexion réussie après une force brute  [192.0.2.77]
         Le compte « deploy » s'est connecté après 18 échecs depuis la même IP. Le mot de passe a
         probablement été deviné : isoler la machine et changer le mot de passe.
         15/12 10:05:01 → 15/12 10:05:38 · MITRE T1078 Valid Accounts

HAUTE    Force brute SSH  [203.0.113.45]
         40 échecs de connexion en moins de 60 s (40 au total). Comptes visés : root.
```

## Utilisation sur un vrai serveur

```bash
sudo python3 -m detecteur /var/log/auth.log
sudo python3 -m detecteur /var/log/nginx/access.log          # ou /var/log/apache2/access.log
sudo python3 -m detecteur /var/log/auth.log.2.gz              # log archivé
journalctl -u ssh --since today | python3 -m detecteur -      # systèmes sous journald uniquement
```

La lecture de ces fichiers nécessite les droits root ou l'appartenance au groupe `adm`.

Exemple de tâche cron quotidienne qui ne prévient qu'en cas d'alerte grave :

```bash
python3 -m detecteur /var/log/auth.log.1 --format json -o /tmp/alertes.json || mail -s "Alerte SSH" admin@example.com < /tmp/alertes.json
```

### Options

| Option | Description | Défaut |
|---|---|---|
| `--type auto\|ssh\|web` | Format du log | `auto` |
| `--format console\|json\|html` | Format du rapport | `console` |
| `-o FICHIER` | Écrit le rapport dans un fichier | — |
| `--annee ANNÉE` | Année des entrées syslog (les dates syslog classiques n'indiquent pas l'année) | année en cours |
| `--seuil-bruteforce N` / `--fenetre-bruteforce S` | Seuil et fenêtre de la force brute | 5 / 60 s |
| `--seuil-enumeration N` | Noms d'utilisateur invalides différents | 4 |
| `--seuil-scan N` / `--fenetre-scan S` | Seuil de réponses 404 et fenêtre | 15 / 60 s |
| `--liste-blanche FICHIER` | IP ou réseaux CIDR de confiance (un par ligne, `#` pour commenter), jamais signalés | aucune |

## Fonctionnement

```
detecteur/
├── parsers.py   lecture des lignes en événements datés (expressions régulières)
├── rules.py     règles de détection, seuils et correspondance MITRE ATT&CK
├── report.py    rapports console, JSON et HTML
└── cli.py       interface en ligne de commande
```

1. **Lecture.** Chaque ligne est comparée à des expressions régulières. Les lignes non reconnues sont comptées et ignorées : un log abîmé ne fait jamais planter l'analyse.
2. **Fenêtre glissante.** Pour la force brute et les scans, l'outil cherche pour chaque IP la fenêtre de temps qui contient le plus d'événements. Il utilise pour cela un algorithme à deux pointeurs, linéaire. On évite ainsi de lever une alerte pour un utilisateur qui se trompe trois fois de mot de passe dans la journée.
3. **Échecs récents uniquement.** Pour la règle « connexion réussie après une force brute », seuls les échecs des 10 dernières minutes comptent. Un administrateur qui s'est trompé quelques fois sur plusieurs jours n'est pas signalé comme compromis.
4. **Décodage.** Les URL sont décodées deux fois avant la recherche de signatures, pour repérer les charges doublement encodées (`%2527` → `'`).
5. **Rapport sûr.** Le contenu des logs est contrôlé par l'attaquant, il est donc échappé dans le rapport HTML. Sinon, une balise `<script>` cachée dans une URL s'exécuterait dans le navigateur de l'analyste. Un test couvre ce cas.

## Données d'exemple

Les fichiers du dossier `exemples/` sont générés par `exemples/generer_logs.py`. Ils mélangent trafic normal et attaques mises en scène. Toutes les adresses IP attaquantes appartiennent aux plages réservées à la documentation (RFC 5737) : aucune machine réelle n'est concernée.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

Les tests couvrent les parseurs, la fenêtre glissante, chaque règle (y compris l'absence de faux positifs sur du trafic normal), l'échappement HTML et l'interface en ligne de commande.

## Limites et évolutions prévues

- Les signatures web n'inspectent que l'URL : le contenu des requêtes POST n'apparaît pas dans les logs d'accès.
- L'analyse porte sur un fichier, pas sur un flux en temps réel. Un mode `--suivre`, équivalent de `tail -f`, est prévu.
- L'outil détecte mais ne bloque pas. Il complète fail2ban ou un pare-feu, il ne les remplace pas.
- Prévu : la réputation des IP (AbuseIPDB), les événements de sécurité Windows (4624/4625) et l'export des règles au format Sigma.

## Utilisation responsable

N'analysez que les logs de systèmes qui vous appartiennent ou que vous êtes autorisé·e à auditer. Les logs contiennent des adresses IP, qui sont des données personnelles au sens du RGPD : gardez les rapports confidentiels.

## Auteure

**Anita Pessel**, étudiante ingénieure en informatique et réseaux à l'ISEN Brest
[CV interactif](https://niniblbl.github.io/interractive_cv/) · [GitHub](https://github.com/Niniblbl)
