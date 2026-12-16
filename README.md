# Détecteur d'attaques dans des logs

Un petit outil en Python qui lit des logs de serveur et signale ce qui ressemble à une attaque.

J'ai commencé ce projet parce qu'en regardant le `auth.log` d'une machine exposée sur Internet, on voit défiler des centaines de tentatives de connexion SSH par jour, et c'est impossible à suivre à l'œil. Je voulais un outil qui fasse le tri : qu'est-ce qui est du bruit de fond, qu'est-ce qui mérite qu'on s'y arrête, et surtout est-ce qu'une attaque a réussi.

Il prend en charge deux types de logs :
- les logs SSH (`/var/log/auth.log` sur Debian/Ubuntu)
- les logs d'accès web d'Apache ou de Nginx

Pas de dépendance à installer, juste Python 3.10 ou plus.

## Utilisation

```bash
python -m detecteur exemples/auth.log --annee 2026
```

Ce qui donne :

```
5 alerte(s) : 1 critique, 3 haute, 1 moyenne

CRITIQUE Connexion réussie après une force brute  [192.0.2.77]
         Le compte « deploy » s'est connecté après 18 échecs depuis la même IP. Le mot de passe a
         probablement été deviné : isoler la machine et changer le mot de passe.

HAUTE    Force brute SSH  [203.0.113.45]
         40 échecs de connexion en moins de 60 s (40 au total). Comptes visés : root.
...
```

On peut aussi sortir un rapport HTML ou du JSON :

```bash
python -m detecteur exemples/access.log --format html -o rapport.html
python -m detecteur exemples/access.log --format json -o rapport.json
```


Le format du log est reconnu tout seul. Les seuils se règlent en ligne de commande (`--seuil-bruteforce`, `--fenetre-bruteforce`, etc., voir `--help`), parce qu'un serveur ouvert sur Internet et un serveur interne n'ont pas du tout le même niveau de bruit.

Le programme renvoie le code 1 s'il trouve une alerte grave, ce qui permet de l'utiliser dans un script ou une tâche cron.

## Sur un vrai serveur

```bash
git clone https://github.com/Niniblbl/Detecteur-d-attaques-dans-des-logs.git /opt/detecteur
cd /opt/detecteur
sudo python3 -m detecteur /var/log/auth.log
sudo python3 -m detecteur /var/log/nginx/access.log      # ou /var/log/apache2/access.log
```

- Les deux formats de date de `auth.log` sont reconnus : l'ancien (`Dec 16 10:15:32`) et l'ISO utilisé par défaut depuis Ubuntu 24.04 (`2026-12-16T10:15:32.123456+01:00`).
- Les anciens logs archivés (`auth.log.2.gz`) se lisent directement.
- Sans `auth.log` (système qui n'utilise que journald) : `journalctl -u ssh --since today | python3 -m detecteur -`
- Pour ne pas lancer l'outil en root, on peut ajouter son utilisateur au groupe `adm`, qui a le droit de lire ces logs.

## Ce qu'il détecte

Côté SSH :
- la force brute (beaucoup d'échecs depuis une même IP en peu de temps)
- une connexion qui réussit juste après une série d'échecs : c'est l'alerte la plus importante, le mot de passe a sans doute été trouvé
- l'énumération de comptes (une IP qui essaie admin, oracle, pi, test…)

Côté web :
- injections SQL, XSS, traversée de répertoires (`../../etc/passwd`), injection de commandes
- les scans de répertoires (rafale de 404)
- la recherche de fichiers sensibles (`.env`, `.git/`, `wp-login.php`, sauvegardes…)
- les outils d'attaque qui se trahissent dans leur User-Agent (sqlmap, nikto, gobuster…)

Si une requête malveillante a reçu une réponse 200, l'alerte passe en gravité plus élevée, puisque l'attaque a peut-être fonctionné. Chaque règle est associée à sa technique MITRE ATT&CK (T1110 pour la force brute, T1190 pour les attaques web, etc.).

## Quelques choix techniques

- Pour la force brute et les scans, je cherche pour chaque IP la fenêtre de 60 secondes qui contient le plus d'événements (une fenêtre glissante avec deux pointeurs). Ça évite de déclencher une alerte pour quelqu'un qui se trompe de mot de passe trois fois dans la journée.
- Pour la connexion après force brute, seuls les échecs des 10 dernières minutes comptent. Sinon, un admin qui s'est trompé 5 fois en deux jours passerait pour un compte compromis.
- Les URL sont décodées deux fois avant d'être analysées, pour attraper le double encodage (`%2527` → `'`).
- Le contenu des logs est écrit par l'attaquant, donc il est échappé dans le rapport HTML. Sinon, un `<script>` glissé dans une URL s'exécuterait dans le navigateur de la personne qui lit le rapport.

## Organisation du code

```
detecteur/parsers.py   lecture des lignes de log
detecteur/rules.py     les règles de détection
detecteur/report.py    rapports console, JSON, HTML
detecteur/cli.py       ligne de commande
exemples/              logs d'exemple + le script qui les génère
tests/                 tests (pytest)
```

## Les logs d'exemple

Les fichiers du dossier `exemples/` sont générés par `exemples/generer_logs.py` : du trafic normal avec quelques attaques mélangées dedans. Les IP des « attaquants » viennent des plages réservées à la documentation (RFC 5737), elles ne correspondent à aucune vraie machine.

## Tests

```bash
pip install pytest
python -m pytest
```

## Ce que j'aimerais ajouter

- un mode qui suit le log en temps réel, comme `tail -f`
- la réputation des IP (AbuseIPDB) et leur pays
- les journaux Windows (événements 4625 et 4624)
- l'export des règles au format Sigma

Les signatures web restent basiques : elles ne voient que ce qui passe dans l'URL, pas le contenu des requêtes POST.

---

Anita Pessel, étudiante en informatique et réseaux à l'ISEN Brest · [mon CV](https://niniblbl.github.io/interractive_cv/)
