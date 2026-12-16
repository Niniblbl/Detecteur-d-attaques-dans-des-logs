# Détecteur d'attaques dans des logs

Outil en ligne de commande, écrit en Python sans aucune dépendance, qui lit des logs **SSH** (`auth.log`) ou **web** (Apache et Nginx) et repère les attaques : force brute, compte compromis, énumération d'utilisateurs, scans, injections SQL, XSS, traversée de répertoires, recherche de fichiers sensibles.

Chaque alerte a une gravité, des lignes de log en preuve et la technique **MITRE ATT&CK** correspondante. Le rapport sort dans la console, en JSON (pour un SIEM ou un script) ou en page HTML.

![Rapport HTML généré à partir du log web d'exemple](docs/rapport.png)

## Démarrage rapide

```bash
git clone https://github.com/Niniblbl/Detecteur-d-attaques-dans-des-logs.git
cd Detecteur-d-attaques-dans-des-logs

python -m detecteur exemples/auth.log --annee 2026
python -m detecteur exemples/access.log --format html -o rapport.html
```

Résultat sur le log SSH d'exemple :

```
Fichier analysé : exemples/auth.log (format ssh)
211 événements lus, 0 lignes ignorées.

5 alerte(s) : 1 critique, 3 haute, 1 moyenne

CRITIQUE Connexion réussie après une force brute  [192.0.2.77]
         Le compte « deploy » s'est connecté après 18 échecs depuis la même IP. Le mot de passe a
         probablement été deviné : isoler la machine et changer le mot de passe.
         15/12 10:05:01 → 15/12 10:05:38 · MITRE T1078 Valid Accounts

HAUTE    Force brute SSH  [203.0.113.45]
         40 échecs de connexion en moins de 60 s (40 au total). Comptes visés : root.
         14/12 11:12:02 → 14/12 11:12:57 · MITRE T1110.001 Brute Force : Password Guessing
...
```

Python 3.10 ou plus récent suffit, aucun `pip install` n'est nécessaire.

## Ce qui est détecté

| Règle | Log | Gravité | Comment | MITRE ATT&CK |
|---|---|---|---|---|
| Force brute SSH | SSH | Haute | ≥ 5 échecs depuis une IP en moins de 60 s | T1110.001 |
| Connexion après force brute | SSH | **Critique** | Connexion réussie précédée d'une rafale d'échecs récents depuis la même IP | T1078 |
| Énumération de comptes | SSH | Moyenne | ≥ 4 noms d'utilisateur inexistants testés par une IP | T1110.003 |
| Injection SQL | Web | Haute, ou critique si réponse 2xx | `UNION SELECT`, `' OR '1'='1`, `SLEEP(`, `DROP TABLE`… | T1190 |
| XSS | Web | Haute | `<script`, `onerror=`, `javascript:`, `document.cookie`… | T1190 |
| Traversée de répertoires | Web | Haute, ou critique si réponse 2xx | `../`, `/etc/passwd`, `win.ini`… | T1190 |
| Injection de commandes | Web | Haute, ou critique si réponse 2xx | `;cat`, `\|id`, `$(whoami)`… | T1190 |
| Scan de répertoires | Web | Moyenne | ≥ 15 réponses 404 depuis une IP en moins de 60 s | T1595.003 |
| Fichiers sensibles | Web | Basse, ou haute si réponse 200 | `/.env`, `/.git/`, `wp-login.php`, `phpmyadmin`, sauvegardes… | T1083 |
| Outil d'attaque | Web | Moyenne | User-Agent de sqlmap, nikto, nmap, gobuster, wpscan… | T1595 |

Quand une requête malveillante reçoit une réponse 2xx, la gravité monte : l'attaque a peut-être abouti, c'est la première chose à vérifier.

## Options

```
python -m detecteur FICHIER [--type auto|ssh|web] [--format console|json|html] [-o SORTIE]
                            [--annee 2026] [--seuil-bruteforce 5] [--fenetre-bruteforce 60]
                            [--seuil-enumeration 4] [--seuil-scan 15] [--fenetre-scan 60]
```

- Le format du log est **détecté automatiquement**.
- Les logs syslog n'indiquent pas l'année : `--annee` la précise (année en cours par défaut).
- Les seuils s'adaptent au serveur : un serveur exposé sur Internet reçoit des tentatives en permanence, un serveur interne beaucoup moins.
- **Code de sortie** : `1` si une alerte haute ou critique est levée, `0` sinon, `2` en cas d'erreur. On peut donc l'utiliser dans un script ou une tâche planifiée (cron) :
  ```bash
  python -m detecteur /var/log/auth.log --format json -o /tmp/alertes.json || echo "Alerte !" | mail -s "SSH" admin@exemple.fr
  ```

## Comment ça marche

```
detecteur/
├── parsers.py   lecture des lignes (expressions régulières) → événements datés
├── rules.py     règles de détection, seuils, correspondance MITRE ATT&CK
├── report.py    rapports console, JSON et HTML
└── cli.py       ligne de commande
exemples/        logs d'exemple et le script qui les génère
tests/           tests automatisés (pytest)
```

1. **Lecture** : chaque ligne est découpée par une expression régulière. Les lignes inconnues sont ignorées et comptées, l'outil ne plante pas sur un log abîmé.
2. **Fenêtre glissante** : pour la force brute et les scans, l'outil cherche la période de N secondes qui contient le plus d'événements pour chaque IP. C'est un algorithme à deux pointeurs, linéaire, donc rapide même sur de gros fichiers.
3. **Signatures** : les URL sont décodées deux fois (`%2527` → `%27` → `'`) avant d'être comparées aux motifs d'attaque, pour déjouer le double encodage.
4. **Sécurité du rapport** : le contenu des logs est contrôlé par l'attaquant. Il est donc échappé avant d'être affiché dans le rapport HTML, sinon un simple `<script>` dans une URL s'exécuterait chez la personne qui lit le rapport. Un test le vérifie.

## Logs d'exemple

`exemples/auth.log` et `exemples/access.log` mélangent du trafic normal et des attaques mises en scène : force brute, énumération, compte compromis, scan gobuster, sqlmap, XSS, `.env` exposé…

Toutes les IP attaquantes appartiennent aux plages **réservées à la documentation** (RFC 5737). Pour régénérer les fichiers :

```bash
python exemples/generer_logs.py
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

Les tests couvrent les parseurs, la fenêtre glissante, chaque règle (y compris l'absence de faux positifs sur du trafic normal ou un utilisateur qui se trompe de mot de passe de temps en temps), l'échappement du rapport HTML et la ligne de commande.

## Limites et pistes d'amélioration

- Les signatures web détectent les attaques connues et visibles dans l'URL. Les charges envoyées en POST n'apparaissent pas dans un log d'accès.
- Pas de suivi en temps réel : l'analyse se fait sur un fichier. Une évolution possible serait un mode `--suivre` qui lit le log en continu comme `tail -f`.
- Les pistes suivantes : enrichir les IP (géolocalisation, réputation via AbuseIPDB), exporter les règles au format Sigma, prendre en charge les logs Windows (événements 4625 et 4624).

## Auteure

Anita Pessel, étudiante ingénieure informatique et réseaux à l'ISEN Brest. [Mon CV interactif](https://niniblbl.github.io/interractive_cv/)
