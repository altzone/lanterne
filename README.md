<div align="center">

<img src="build/appicon.png" width="96" alt="">

# Lanterne

**Scanner et inventaire du réseau local pour Windows.**<br>
Un seul exécutable, sans installation, en français et en anglais.

**Français** · [English](README.en.md)

[![Dernière version](https://img.shields.io/github/v/release/altzone/lanterne?label=version)](https://github.com/altzone/lanterne/releases/latest)
[![Tests](https://github.com/altzone/lanterne/actions/workflows/ci.yml/badge.svg)](https://github.com/altzone/lanterne/actions/workflows/ci.yml)
[![Licence MIT](https://img.shields.io/badge/licence-MIT-blue)](LICENSE)

### [Obtenir dans le Microsoft Store](https://apps.microsoft.com/detail/9pgkxgmn2q93) · [Téléchargement direct](https://github.com/altzone/lanterne/releases/latest)

</div>

![Liste des appareils trouvés par un scan](docs/img/fr/appareils.png)

Lanterne trouve tout ce qui est branché sur votre réseau — ordinateurs, téléphones, imprimantes, caméras, box, objets connectés — et dit pour chacun ce que c'est, qui l'a fabriqué et quels services il expose. Il garde l'historique, compare les scans et prévient quand un appareil apparaît ou disparaît.

## Télécharger

**Par le Microsoft Store** (le plus simple) : [Lan-terne dans le Microsoft Store](https://apps.microsoft.com/detail/9pgkxgmn2q93). L'installation se fait sans avertissement de Windows ni question du pare-feu, et les mises à jour sont automatiques. C'est la même application ; « Lan-terne » est son nom dans le Store.

**Par téléchargement direct**, un exécutable seul :

| Votre PC | Fichier |
|---|---|
| Processeur Intel ou AMD (le cas le plus courant) | [`Lanterne-amd64.exe`](https://github.com/altzone/lanterne/releases/latest/download/Lanterne-amd64.exe) |
| Processeur ARM (Snapdragon) | [`Lanterne-arm64.exe`](https://github.com/altzone/lanterne/releases/latest/download/Lanterne-arm64.exe) |

Il n'y a rien à installer : lancez le fichier. Il faut Windows 10 ou 11 avec le moteur WebView2, présent d'origine sur Windows 11 et sur tout Windows 10 à jour. Aucun droit administrateur n'est nécessaire.

Au premier lancement de l'exécutable, Windows pose deux questions :

- **« Windows a protégé votre ordinateur »** : l'exécutable n'est pas signé. Cliquez sur *Informations complémentaires*, puis *Exécuter quand même*.
- **Pare-feu** : autorisez Lanterne sur les **réseaux privés**, sinon les réponses aux annonces (mDNS, SSDP, WS-Discovery…) n'arrivent pas.

Toutes les versions, leurs notes et leurs sommes de contrôle sont sur la page des [versions](https://github.com/altzone/lanterne/releases). Les exécutables y sont construits par GitHub à partir des sources de ce dépôt ; pour vérifier un fichier téléchargé, comparez le résultat de cette commande avec `SHA256SUMS.txt` :

```powershell
Get-FileHash .\Lanterne-amd64.exe
```

## Ce que fait Lanterne

- **Trouver les appareils** par ARP, ping et sondes TCP : un réseau de 254 adresses est balayé en quelques secondes. Plages libres : `192.168.1.0/24`, `10.0.0.1-50`, adresses isolées.
- **Les nommer** : constructeur d'après l'adresse MAC, adresses **privées aléatoires** des téléphones récents, **machines virtuelles** (VMware, Hyper-V, Proxmox, Docker…).
- **Dire ce que c'est** : routeur, switch, point d'accès, NAS, imprimante, caméra, téléphone, TV, console, onduleur, objet connecté… avec un indice de confiance et les indices retenus. Un type corrigé à la main peut s'appliquer à tout un constructeur ou à un modèle.
- **Lister les services** : ports TCP ouverts puis identification active (SSH, HTTP, SMB, RDP, bases de données, MQTT, RTSP, SIP, IPP…). Trois profils : rapide, standard, approfondi.
- **Auditer SSL / TLS** : certificat, chaîne de confiance, concordance du nom, versions SSL 2.0 à TLS 1.3, suites faibles, STARTTLS. Une note de A à F et la liste des certificats à renouveler.
- **Lire le SNMP** (v1, v2c, v3) : système, interfaces, consommables d'imprimante, onduleurs, la **topologie** — voisins LLDP et CDP, port de switch de chaque appareil — et le **routage** des routeurs : groupes VRRP et HSRP, voisins OSPF, sessions BGP, table de routage.
- **Écouter les annonces** : mDNS/Bonjour, SSDP/UPnP, WS-Discovery, NetBIOS, LLMNR, MikroTik, Ubiquiti, Hikvision, Dahua, TP-Link Kasa, DHCP.
- **Repérer les routeurs redondants** : VRRP, CARP, HSRP et GLBP reconnus à l'adresse MAC de la passerelle ; annonces HSRP, GLBP et RIP écoutées sur le lien.
- **Interroger la box** (UPnP IGD, NAT-PMP) : adresse IP publique, état de la connexion, **redirections de ports actives**. Signale un routeur qui laisse n'importe quel appareil ouvrir un port vers Internet.
- **Repérer les partages** Windows, Samba et Mac, et ceux qui se lisent **sans mot de passe**.
- **Suivre le réseau dans le temps** : historique, comparaison de deux scans, surveillance périodique avec notification Windows.
- **Une boîte à outils** pour un appareil du scan ou n'importe quelle adresse : ping **ICMP, ARP ou TCP** (bascule automatique quand l'appareil ignore le ping), traceroute, test de ports TCP, **scan UDP léger** (25 services interrogés dans leur protocole), DNS, réveil suivi, plan d'adressage, calcul de sous-réseau, identification d'une adresse MAC.
- **Un terminal SSH et Telnet intégré**, en onglets : mot de passe ou clé privée, clé de l'hôte vérifiée à chaque connexion, mode « matériel ancien » pour les vieux équipements, texte de la session enregistrable. Aucun mot de passe n'est gardé.
- **Agir et exporter** : interface web, Bureau à distance, Wake-on-LAN ; export CSV, JSON et rapport HTML imprimable.

## Aperçu

| | |
|---|---|
| ![Adresse MAC privée](docs/img/fr/mac-privee.png) Adresses MAC privées des téléphones | ![Passerelle](docs/img/fr/passerelle.png) Ce que le routeur expose : IP publique, redirections de ports |
| ![SSL / TLS](docs/img/fr/tls.png) Audit SSL / TLS et certificats | ![Partages](docs/img/fr/partages.png) Partages Windows et Mac, thème clair |
| ![Topologie](docs/img/fr/topologie.png) Topologie relevée en SNMP, LLDP et CDP | ![Outils](docs/img/fr/outils.png) Boîte à outils : ici le plan d'adressage |
| ![Terminal](docs/img/fr/terminal.png) Terminal SSH et Telnet intégré | ![Routage](docs/img/fr/routage.png) Routage lu en SNMP : VRRP, OSPF, BGP, routes |

Les captures montrent le réseau de démonstration intégré : il se parcourt sans rien scanner, depuis la liste vide ou depuis Réglages → *Afficher le réseau de démonstration*.

## Respect du réseau et de vos données

- Lanterne ne fait que **lire** : il n'écrit sur aucun partage et ne modifie aucun réglage de routeur. Dans le terminal, seul ce que vous tapez part vers l'appareil.
- **Aucune télémétrie**, aucune mise à jour automatique, aucun appel à Internet. Tout reste dans un dossier de votre profil Windows.
- Les mots de passe enregistrés (compte des partages, SNMPv3) sont chiffrés par Windows (DPAPI) ; les exports n'emportent ni communauté SNMP ni nom de compte.
- Pour lister les partages, Lanterne utilise par défaut votre session Windows, auprès d'adresses privées seulement. **Désactivez ce réglage sur un réseau que vous ne maîtrisez pas** (hôtel, salon, réseau d'un client).

N'utilisez Lanterne que sur des réseaux que vous administrez ou pour lesquels vous avez une autorisation.

Le détail est dans [docs/fonctionnement.md](docs/fonctionnement.md) et dans la [politique de confidentialité](docs/confidentialite.md).

## Outils facultatifs

Lanterne fonctionne entièrement seul. Deux outils, s'ils sont installés, ajoutent chacun une possibilité :

- **[Npcap](https://npcap.com/)** : écoute de LLDP et CDP sur le câble, pour connaître le switch et le port sur lesquels le poste est branché ;
- **[Nmap](https://nmap.org/)** : empreinte du système d'exploitation dans le profil approfondi.

Réglages → Outils facultatifs ouvre leur page de téléchargement officielle. Lanterne ne les installe pas lui-même : la licence de Npcap l'interdit.

## En cas de problème

Réglages → Diagnostic → *Lancer le diagnostic* vérifie chaque mécanisme dont le scan dépend et produit un rapport texte, sans nom de poste ni adresse publique. Si la fenêtre ne s'ouvre pas :

```bash
Lanterne-amd64.exe --diag
```

Si Lanterne se ferme tout seul, le lancement suivant propose de copier un résumé de la cause ou d'enregistrer le rapport complet. Joignez l'un ou l'autre à un [signalement](https://github.com/altzone/lanterne/issues).

## Documentation

| | |
|---|---|
| [Fonctionnement](docs/fonctionnement.md) | Suivi des appareils, adresse MAC manquante, surveillance, données, partages et identifiants, diagnostic |
| [Base de connaissances](docs/connaissances.md) | Comment Lanterne reconnaît un type d'appareil, et comment corriger ou enrichir ses données |
| [Confidentialité](docs/confidentialite.md) | Politique de confidentialité |
| [Microsoft Store](docs/microsoft-store.md) | Fabrication du paquet du Store et envoi d'une mise à jour |
| [macOS](docs/macos.md) | Version Mac en préparation : l'essayer, ce qui change par rapport à Windows, signature |
| [Journal des versions](CHANGELOG.md) | Ce qui change d'une version à l'autre |

## Compiler depuis les sources

Outils : [Go](https://go.dev/dl/), [Node.js](https://nodejs.org/) 20 ou plus récent, et Wails. Aucun compilateur C n'est nécessaire ; la construction fonctionne depuis Windows, Linux ou macOS.

```bash
go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1
```

```bash
wails build -platform windows/amd64,windows/arm64
```

Les exécutables sont produits dans `build/bin/`. Les tests :

```bash
go test ./...
```

> `go.mod` exige Go 1.26.11 ; une installation plus ancienne télécharge d'elle-même cette version. Ne redescendez pas sous 1.26.2 : Go 1.26.0 et 1.26.1 corrompent la mémoire sous Windows pendant la lecture d'une réponse UDP, et Lanterne tombait au premier scan. Un test le vérifie.

Pour travailler sur l'interface sans Windows, `cmd/lanterne-dev` la sert dans un navigateur avec le vrai moteur de scan ; `-demo` charge un réseau fictif complet :

```bash
cd frontend && npm install && npm run build && cd ..
```

```bash
go run ./cmd/lanterne-dev -demo
```

Puis ouvrez <http://127.0.0.1:8765>.

Publier une version : mettre le numéro à jour (`wails.json`, `app/app.go`, `frontend/package.json`), ajouter sa section à `CHANGELOG.md`, puis lancer **Publication** dans l'onglet [Actions](https://github.com/altzone/lanterne/actions/workflows/release.yml) (*Run workflow*), ou pousser l'étiquette `v1.2.3`. GitHub construit les exécutables, vérifie qu'ils démarrent et crée la page de la version.

<details>
<summary>Organisation du dépôt</summary>

```
main.go                 point d'entrée Windows (fenêtre Wails)
app/                    méthodes exposées à l'interface, surveillance, notifications
cmd/lanterne-dev/       serveur de développement (navigateur)
frontend/               interface React + TypeScript
internal/
  engine/               orchestration d'un scan
  hostdisc/             détection des hôtes (ARP, ICMP, TCP)
  netinfo/              interfaces réseau et analyse des plages
  oui/                  registre IEEE embarqué, nature des adresses MAC
  portscan/  services/  ports ouverts et identification des services
  tlsaudit/             audit SSL / TLS
  snmp/                 SNMP v1 / v2c / v3 et topologie
  discovery/            protocoles d'annonce
  igd/                  passerelle : UPnP IGD et NAT-PMP
  shares/               partages SMB, AFP, Time Machine
  classify/             type, système et modèle de chaque appareil
  kb/                   base de connaissances : constructeurs, règles, bannières
  nmap/                 pilotage facultatif de Nmap
  store/                réglages, appareils connus, historique
  safefile/             écriture sûre des fichiers de données
  export/               CSV, JSON, rapport HTML
  secret/               chiffrement des mots de passe (DPAPI)
  diag/                 diagnostic du poste
  crashlog/             journal des arrêts anormaux
  winpkg/               détection de l'installation par le Microsoft Store
  demo/                 réseau de démonstration
tools/ouigen/           fabrique le registre des constructeurs
tools/kbgen/            importe les données de Recog et de Home Assistant
tools/msix/             prépare et fabrique le paquet Microsoft Store
tools/captures/         refait les captures d'écran sur le réseau de démonstration
.github/workflows/      tests sur Linux et Windows, publication des versions
docs/                   documentation et captures d'écran
```

Le registre des constructeurs se met à jour à partir des fichiers CSV de l'[IEEE](https://standards.ieee.org/products-programs/regauth/) :

```bash
go run ./tools/ouigen oui.csv mam.csv oui36.csv
```

</details>

## Contribuer

Les signalements et les propositions sont les bienvenus dans les [tickets](https://github.com/altzone/lanterne/issues). Un appareil mal reconnu se corrige souvent par une ligne de données : voir [docs/connaissances.md](docs/connaissances.md), et le bouton *Copier l'empreinte anonymisée* de la fiche d'un appareil, qui fournit ce qu'il faut joindre.

## Licence

[MIT](LICENSE). Les composants tiers et leurs licences sont listés dans [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
