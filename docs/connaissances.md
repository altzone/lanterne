# Base de connaissances

Lanterne devine le type d'un appareil (caméra, imprimante, objet connecté...) en croisant des indices : ports ouverts, bannières, annonces Bonjour ou UPnP, SNMP, nom d'hôte, constructeur de l'adresse MAC. Une partie de ces indices vient de **données**, pas de code : c'est la base de connaissances, dans `internal/kb/data/`. Elle est embarquée dans l'exécutable ; Lanterne ne télécharge rien.

Corriger ou compléter la base ne demande pas de savoir programmer : ce sont des fichiers texte.

## Les quatre couches

| Couche | Fichier | Ce qu'elle sait | Origine |
|---|---|---|---|
| Constructeurs | `vendors.tsv` | « une adresse MAC Meross est presque toujours un objet connecté » | propre à Lanterne |
| Règles | `rules.json`, `homeassistant.json.gz` | un nom d'usine, un préfixe MAC, un service Bonjour ou un champ UPnP désignent un produit | Lanterne, et tables de découverte de Home Assistant |
| Bannières | `recog.json.gz` | une bannière HTTP, SSH, SNMP, FTP, Telnet, RTSP ou un certificat désignent un produit | Rapid7 Recog |
| Règles apprises | `connaissances.json` (dossier de données du poste) | les corrections faites par l'utilisateur | l'utilisateur |

Chaque couche est une *famille d'indices*. Plusieurs indices d'une même famille ne s'additionnent pas (seul le plus fort compte) ; des familles différentes qui désignent le même type se renforcent. Un constructeur seul ne donne donc jamais une certitude, et un indice direct (une bannière, un service annoncé) l'emporte sur lui.

## Constructeurs : `vendors.tsv`

Une ligne par constructeur, colonnes séparées par des **tabulations** :

```
clé	type	niveau	autre-type	marque	note
```

- **clé** : suite de mots à retrouver, entiers et dans cet ordre, dans la raison sociale du registre IEEE (celle que Lanterne affiche comme constructeur de l'adresse MAC). La casse et la ponctuation sont ignorées. `^` en tête : la raison sociale doit commencer par ces mots. `=` en tête : elle doit être exactement celle-ci.
- **type** : `router` `firewall` `switch` `ap` `computer` `server` `phone` `tablet` `printer` `nas` `camera` `tv` `speaker` `console` `iot` `voip` `ups` `industrial`.
- **niveau** :
  - `sure` : au moins neuf appareils sur dix de ce constructeur sont de ce type ;
  - `likely` : ce type domine, d'autres existent (les indiquer dans *autre-type*) ;
  - `mixed` : marque présente dans plusieurs familles. Seul, cet indice ne suffit pas à afficher un type ; il départage quand d'autres indices existent.
- **marque** : le nom que le public connaît (`Meross` pour « Chengdu Meross Technology Co., Ltd. »).

Exemples :

```
meross	iot	sure		Meross
^axis communications	camera	sure		Axis
=ring llc	camera	likely	iot	Ring
```

La ligne la plus précise l'emporte : raison sociale exacte, puis la plus longue suite de mots.

Le fichier a deux parties. La première, écrite à la main, tient les marques courantes et l'emporte en cas de doute. La seconde classe une à une environ 2 900 raisons sociales du registre ; elle vient d'un classement assisté de six des huit tranches du registre, dont à peu près la moitié a été relue une seconde fois (les lignes non relues ne dépassent pas `likely`). Elle contient certainement des erreurs : une ligne fausse se corrige ou se supprime.

Deux règles de prudence :

1. Une clé courte attrape trop. Les mots sont comparés entiers (`ring` ne reconnaît pas « Engineering »), mais `ring` reconnaîtrait toute société dont le nom contient le mot « Ring ». Dans le doute, préférer `^` ou `=`.
2. Un constructeur qui fabrique de tout (Samsung, Sony, Huawei, Xiaomi) est `mixed` ou absent. Une mauvaise certitude est pire qu'un « inconnu ».

Les tests refusent une clé qui ne correspond à aucune raison sociale du registre :

```bash
go test ./internal/kb
```

## Règles : `rules.json`

Une règle croise plusieurs signaux ; toutes les conditions présentes doivent être vraies.

```json
{"id": "shelly", "type": "iot", "score": 85, "vendor": "Shelly", "note": "Shelly", "host": "shelly*"}
```

| Champ | Rôle |
|---|---|
| `id` | identifiant unique |
| `type`, `score` | type désigné et force de l'indice, de 1 à 100 |
| `vendor`, `model`, `os` | renseignés sur la fiche si rien de plus précis n'est connu |
| `note` | texte affiché dans « Pourquoi ce type ? » |
| `host` | nom d'hôte court (sans domaine) |
| `mac` | adresse MAC en hexadécimal sans séparateur : `60A4B7*` |
| `mdns` | type de service Bonjour : `_hap._tcp` |
| `name` | nom d'instance Bonjour |
| `txt` | propriétés TXT du même service : `{"md": "Eve*"}` |
| `upnp` | champs de la description UPnP : `manufacturer`, `devicetype`, `modelname`, `modelnumber`, `modeldescription`, `friendlyname`, `server`, `st` |

Les motifs acceptent `*`, `?` et les classes `[abc]` ; la casse est ignorée. Les noms saisis par l'utilisateur et ceux lus dans un certificat ne sont jamais confrontés aux règles.

Repères pour le score : 85 quand le signal est un nom d'usine sans ambiguïté, 60 quand il désigne une famille de produits, 30 pour un simple indice.

## Données importées

`recog.json.gz` et `homeassistant.json.gz` sont fabriqués par `tools/kbgen` à partir de deux projets libres :

- [Rapid7 Recog](https://github.com/rapid7/recog) (BSD 2-Clause) : empreintes de bannières. Seuls les jeux utiles à un réseau local sont repris ; chaque expression est recompilée et rejouée sur ses exemples avant d'être gardée.
- [Home Assistant](https://github.com/home-assistant/core) (Apache 2.0) : tables de découverte DHCP, Zeroconf et SSDP de ses intégrations. `tools/kbgen/ha-domains.tsv` associe chaque intégration à un type d'appareil ; les règles trop larges (service générique seul, nom d'hôte de moins de quatre lettres) sont écartées.

Pour les mettre à jour :

```bash
git clone --depth 1 https://github.com/rapid7/recog
```

```bash
go run ./tools/kbgen -recog recog/xml -recog-rev "<commit> (<date>)" -ha <dossier contenant dhcp.py, zeroconf.py et ssdp.py> -ha-rev "<branche> (<date>)"
```

Les trois fichiers `dhcp.py`, `zeroconf.py` et `ssdp.py` se trouvent dans `homeassistant/generated/` du dépôt Home Assistant. Ces deux fichiers `.gz` ne se modifient pas à la main : une correction se fait dans `ha-domains.tsv`, dans le générateur, ou par une règle de `rules.json`.

## Règles apprises sur le poste

Quand on corrige le type d'un appareil dans sa fiche, Lanterne propose d'appliquer ce type à tous les appareils du même constructeur, ou du même modèle. La règle est enregistrée dans `connaissances.json`, dans le dossier de données de Lanterne (`%AppData%\Lanterne`), et s'applique aux scans suivants. Elle pèse plus que les indices indirects, moins qu'une correction faite sur une fiche précise.

Réglages → Base de connaissances liste ces règles et permet de les supprimer.

## Proposer une amélioration

Dans la fiche d'un appareil, **Copier l'empreinte anonymisée** met dans le presse-papiers ce qu'il faut pour écrire une règle :

- gardé : les trois premiers octets de l'adresse MAC et la raison sociale du constructeur, les types de service Bonjour et les propriétés qui décrivent le produit, les champs UPnP du modèle, les bannières, les ports, le type deviné et les raisons ;
- retiré : adresse IP, adresse MAC complète, numéros de série, identifiants uniques, et tout nom d'hôte qui n'a pas la forme d'un nom d'usine (il est remplacé par `?`).

Relisez l'empreinte avant de la partager : un texte libre saisi dans un appareil (le nom donné à une enceinte, par exemple) peut se trouver dans une bannière.

Une contribution est ensuite une ligne dans `vendors.tsv` ou une règle dans `rules.json`, accompagnée de l'empreinte qui la justifie.
