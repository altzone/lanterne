# Lanterne

Scanner et inventaire du réseau local pour Windows (x64 et ARM64).
Un seul exécutable d'environ 15 Mo, sans installation, interface en français et en anglais.

*English summary at the [end of this page](#english-summary).*

![Liste des appareils](docs/appareils.png)

## Ce que fait Lanterne

| Domaine | Détail |
|---|---|
| **Détection des hôtes** | ARP, ICMP et sondes TCP en parallèle ; un /24 est balayé en quelques secondes. Plages libres : `192.168.1.0/24`, `10.0.0.1-50`, adresses isolées. Sur un poste à plusieurs cartes, chaque cible est interrogée depuis la carte de son sous-réseau ; à travers un VPN, où l'ARP ne prouve rien, seuls l'ICMP et le TCP décident. Les demandes ARP sont étalées plutôt que lancées d'un bloc, et une adresse restée muette est interrogée une seconde fois : en Wi-Fi, un appareil en veille manque facilement la première. Le réseau proposé par défaut est celui de la carte Ethernet ou Wi-Fi, pas celui du VPN. |
| **Adresses MAC** | Constructeur d'après le registre IEEE embarqué (MA-L, MA-M, MA-S). Repère les adresses **privées aléatoires** des iPhone, Android et Windows récents, et les plages des **machines virtuelles** (VMware, Hyper-V, Proxmox, VirtualBox, Docker…). |
| **Type d'appareil** | Routeur, switch, point d'accès, NAS, imprimante, caméra, téléphone, TV, console, onduleur, objet connecté… avec un indice de confiance et la liste des indices retenus. S'appuie sur une [base de connaissances](docs/connaissances.md) embarquée (constructeurs, noms d'usine, bannières) que l'on peut corriger : un type rectifié à la main s'applique, si on le veut, à tout le constructeur ou au modèle. |
| **Ports et services** | Scan TCP rapide puis identification active : SSH, HTTP(S), SMB, RDP, LDAP, bases de données, MQTT, RTSP, SIP, IPP… Trois profils : rapide, standard, approfondi. |
| **SSL / TLS** | Certificat (sujet, émetteur, dates, SAN, clé, signature), chaîne de confiance, concordance du nom, versions SSL 2.0 à TLS 1.3, suites faibles, STARTTLS (SMTP, IMAP, POP3, FTP, LDAP, PostgreSQL, RDP). Note de A à F et vue d'ensemble des certificats, les plus urgents d'abord. |
| **SNMP** | v1, v2c et v3. Système, interfaces et débits, consommables d'imprimante, onduleurs, et **topologie** : tables ARP et de commutation, voisins LLDP et CDP, port de switch de chaque appareil. |
| **Protocoles d'annonce** | mDNS/Bonjour, SSDP/UPnP, WS-Discovery, NetBIOS, LLMNR, MikroTik (MNDP), Ubiquiti, Hikvision (SADP), Dahua, TP-Link Kasa, DHCP, et LLDP / CDP en écoute directe quand Npcap est installé. Un journal montre chaque annonce reçue. |
| **Passerelle** | Si le routeur parle UPnP IGD ou NAT-PMP : adresse IP publique, état et type de connexion, débits, **redirections de ports actives**, pare-feu IPv6, et toutes les valeurs que chaque service accepte de donner. Signale quand le routeur laisse n'importe quel appareil ouvrir un port vers Internet. |
| **Partages** | Partages Windows et Samba (SMB), volumes Mac (AFP), disques Time Machine annoncés. Indique ceux qui se lisent **sans mot de passe**. |
| **Historique** | Chaque scan est conservé ; deux scans se comparent (apparus, disparus, modifiés). Les passages de la surveillance ont leur propre limite et ne chassent pas les scans lancés à la main. |
| **Surveillance** | Rescan périodique avec notification Windows quand un appareil apparaît, disparaît ou change. Elle se met en pause quand le PC quitte le réseau surveillé. |
| **Actions rapides** | Interface web, Bureau à distance, SSH, partages, ping continu, traceroute, Wake-on-LAN. |
| **Export** | CSV (tableur), JSON complet, rapport HTML imprimable. Aucun n'emporte la communauté SNMP ni le nom du compte utilisés pour interroger les appareils. |
| **Nmap (facultatif)** | S'il est installé, le profil approfondi l'utilise pour l'empreinte du système. Lanterne fonctionne entièrement sans lui. |

## Aperçu

| | |
|---|---|
| ![Adresse MAC privée](docs/mac-privee.png) Adresses MAC privées des téléphones | ![Passerelle](docs/passerelle.png) Ce que le routeur expose : IP publique, redirections de ports |
| ![SSL / TLS](docs/tls.png) Audit SSL / TLS et certificats | ![Partages](docs/partages.png) Partages Windows et Mac, thème clair |
| ![Topologie](docs/topologie.png) Topologie relevée en SNMP, LLDP et CDP | |

Les captures montrent le réseau de démonstration intégré.

## Installation

1. Téléchargez `Lanterne-amd64.exe` (PC Intel / AMD) ou `Lanterne-arm64.exe` (PC ARM, Snapdragon).
2. Lancez-le. Aucune installation, aucun droit administrateur.

Prérequis : Windows 10 ou 11 avec le moteur **WebView2** (présent d'origine sur Windows 11 et sur tout Windows 10 à jour).

Au premier scan, le pare-feu Windows demande s'il faut autoriser Lanterne : acceptez pour les **réseaux privés**, sinon les réponses aux annonces (mDNS, SSDP, WS-Discovery…) n'arrivent pas.

L'exécutable n'est pas signé : au premier lancement, Windows peut afficher « Windows a protégé votre ordinateur » (*Informations complémentaires* → *Exécuter quand même*). Une distribution par le Microsoft Store, signée et sans question du pare-feu, est préparée : voir [docs/microsoft-store.md](docs/microsoft-store.md).

Compléments facultatifs :

- **[Npcap](https://npcap.com/)** : permet d'écouter LLDP et CDP directement sur le câble, pour connaître le switch et le port sur lesquels le poste est branché. Si Npcap a été installé avec l'option « réservé aux administrateurs », Lanterne ne s'en sert que lancé en administrateur et le dit dans Réglages → Outils ; il ne demande jamais d'élévation de lui-même. Fermez Lanterne avant de mettre Npcap à jour.
- **[Nmap](https://nmap.org/)** : empreinte du système d'exploitation dans le profil approfondi. Son installeur propose aussi Npcap.

Tant qu'un de ces outils manque, Réglages → Outils facultatifs propose un bouton vers sa page de téléchargement officielle, et *Vérifier à nouveau* le détecte une fois installé, sans relancer Lanterne. Lanterne ne les installe pas lui-même, et ce n'est pas un oubli : Npcap n'est pas un logiciel libre — il est gratuit jusqu'à 5 postes, mais sa licence interdit de le redistribuer, réserve l'installation sans dialogue à son édition payante et demande que chacun le télécharge soi-même ; quant au paquet `winget` de Nmap, il est resté à la version 7.80 de 2019, la dernière dont l'installeur acceptait de tourner sans dialogue.

## Si quelque chose ne marche pas

Lanterne embarque un **diagnostic** : Réglages → Diagnostic → *Lancer le diagnostic*. Il vérifie sur le poste chaque mécanisme dont le scan dépend (ARP, ping, sondes TCP et UDP, protocoles d'annonce, Npcap, chiffrement, session Windows, notifications) et produit un rapport texte à enregistrer ou à copier.

Si la fenêtre ne s'ouvre pas, le même diagnostic se lance sans elle ; le rapport est écrit à côté de l'exécutable puis ouvert dans le Bloc-notes :

```bash
Lanterne-amd64.exe --diag
```

Le rapport ne contient ni nom de poste, ni nom de compte, ni adresse IP publique ; les adresses MAC y sont réduites à leur préfixe constructeur.

Si Lanterne se ferme tout seul, la cause est écrite dans un journal (`crash.log`, dans le dossier de données). Au lancement suivant, un bandeau propose deux choses :

- **Copier le résumé** : quelques lignes à coller dans un message — la version de Lanterne et de Go, la cause de l'arrêt et la suite d'appels fautive ;
- **Enregistrer le rapport complet** : un fichier texte avec la trace entière (elle fait couramment plusieurs milliers de lignes), les erreurs internes rattrapées et le dernier diagnostic.

Le résumé figure aussi dans le rapport de diagnostic.

## Comment un appareil est reconnu d'un scan à l'autre

Un appareil est suivi par l'adresse MAC de sa carte réseau, à défaut par son adresse IP.

- **Il change d'adresse IP** (nouveau bail DHCP) : c'est le même appareil, signalé « modifié ». Ses nom, notes et type corrigé le suivent.
- **Une adresse IP est reprise par un autre appareil** : la fiche repart de zéro, rien n'est hérité du précédent, et l'arrivant est signalé « nouveau ».
- **Plusieurs adresses répondent avec la même MAC** (appareils derrière un répéteur Wi-Fi, machine virtuelle en pont sur une carte Wi-Fi, alias) : chaque adresse a sa propre fiche et ses propres annotations.
- **Adresse MAC aléatoire** : un téléphone qui change de MAC est, pour Lanterne comme pour le routeur, un nouvel appareil.

### Quand l'adresse MAC manque

Tout appareil branché sur le même réseau que le poste a une adresse MAC, et Lanterne doit pouvoir la lire. Trois moyens se relaient : la demande ARP du balayage (posée deux fois), une demande ARP adressée à l'appareil seul quand il s'est fait connaître autrement (annonce mDNS ou SSDP, réponse à une sonde), puis la table de voisinage de Windows, relue après le test des ports et à la fin du scan — pour parler à l'appareil, Windows a dû apprendre son adresse. La colonne « Détecté par » dit lequel a servi : `arp` (l'appareil a répondu à Lanterne) ou `neighbor` (seul Windows le savait).

Il reste deux cas où la colonne est vide, et la fiche dit lequel :

- **hors du réseau de ce poste** : l'appareil est joint à travers un routeur ou un VPN. Une adresse MAC ne franchit pas un routeur ; c'est une limite du réseau, pas de Lanterne. Avec SNMP activé sur le routeur ou le switch, leurs tables ARP la donnent parfois quand même ;
- **non obtenue pendant ce scan** : l'appareil s'est annoncé mais n'a répondu à aucune demande, et Windows n'a pas eu à lui parler. Un nouveau scan la trouve en général.

Quand la MAC d'un appareil jusque-là suivi par son adresse IP apparaît, sa fiche garde son nom, ses notes et son type corrigé.

### Surveillance

La surveillance note le réseau où vous la lancez (sa plage d'adresses et la carte de son routeur). Elle saute ses passages, sans rien signaler, quand le PC n'est plus sur ce réseau ou se trouve sur un autre réseau qui utilise les mêmes adresses ; la raison est affichée dans l'écran Surveillance. Si tous les appareils cessent de répondre d'un coup, c'est la connexion du PC qui est mise en cause, pas chaque appareil. Après un changement de routeur, arrêtez puis relancez la surveillance.

## Vos données

Tout est dans le dossier de données (Réglages → Données en affiche l'emplacement) : `settings.json` (réglages), `devices.json` (appareils connus, noms et notes), `connaissances.json` (règles apprises), `scans/` (historique).

- Chaque fichier est remplacé d'un bloc, après avoir été écrit entièrement à côté : une coupure de courant ne laisse pas un fichier à moitié écrit. La version précédente est gardée sous le même nom suivi de `.bak`.
- Un fichier illisible au lancement n'est jamais écrasé : il est mis de côté (`.corrompu`), la version précédente est reprise si elle existe, et Lanterne le dit au lancement et dans Réglages → Données.
- Pour repartir de zéro : Réglages → Données → **Réinitialiser toutes les données**. Après confirmation, Lanterne arrête ce qui tourne (scan, surveillance, écoute), efface les réglages et les mots de passe enregistrés, les appareils connus, l'historique, les règles apprises, les journaux d'erreurs, avec leurs copies `.bak` et `.corrompu`, puis se recharge comme à un premier lancement. Les fichiers que vous avez exportés ne sont pas touchés. Il ne reste dans le dossier que `crash.log` (une ligne d'en-tête tant que rien ne tombe) et `webview/`, le cache du composant d'affichage de Windows, qui ne contient rien de vos scans ; pour les retirer aussi, fermez Lanterne et supprimez le dossier.

## Ce que Lanterne envoie sur le réseau

Lanterne ne fait que **lire**. Il n'écrit sur aucun partage, ne modifie aucun réglage de routeur et n'envoie rien hors du réseau scanné.

- Les requêtes SNMP sont des lectures (`GET`, `GETNEXT`, `GETBULK`).
- En UPnP, seules les actions de lecture sans argument sont appelées, plus la lecture des redirections de ports par index. Si une passerelle renvoie un secret (mot de passe, clé Wi-Fi), sa valeur n'est pas conservée.
- Le port 9100 des imprimantes n'est jamais interrogé en PJL : sur une imprimante à tickets, la requête sortirait sur papier.
- Aucune télémétrie, aucune mise à jour automatique, aucun appel à Internet.

### Partages et identifiants

Pour lister les partages, Lanterne se présente aux hôtes qui exposent SMB, dans cet ordre : votre session Windows, le compte saisi dans les réglages s'il y en a un, puis le compte invité et la session anonyme.

- **Session Windows** (activée par défaut) : comme l'Explorateur, Windows s'identifie avec votre compte. Lanterne ne le fait qu'auprès d'adresses privées. Sur un réseau que vous ne maîtrisez pas (hôtel, salon, réseau d'un client), désactivez ce réglage : un hôte malveillant pourrait recevoir une preuve d'authentification NTLM à votre nom.
- **Compte de domaine** : dans un domaine, tous les postes font valider le mot de passe par le même contrôleur, et un mot de passe périmé présenté à trente postes verrouillerait le compte. Quand le compte des réglages désigne un domaine (`DOMAINE\nom`, `nom@domaine`) ou que ce poste est membre d'un domaine, Lanterne le présente donc à un hôte à la fois tant qu'aucun ne l'a accepté, et cesse de le présenter pour le reste du scan après trois refus. Les hôtes concernés l'indiquent dans leur fiche.
- **Partages ouverts à tous** : quand la liste a été obtenue avec votre session ou votre compte, Lanterne la redemande sans identité (invité, puis anonyme) pour repérer ce qui se lit sans mot de passe. Un serveur qui rabat en « invité » les comptes qu'il ne connaît pas est affiché comme tel.
- **Ouvrir dans l'Explorateur** : l'Explorateur présente lui aussi votre session à l'hôte. Le bouton n'ouvre donc qu'un dossier partagé relevé sur un appareil vu par un scan depuis le lancement de Lanterne, à une adresse privée — jamais une imprimante, ni une adresse de la démonstration ou d'un scan rouvert depuis l'historique, où un autre appareil peut répondre aujourd'hui.
- **Compte des réglages** : son mot de passe, comme ceux de SNMPv3, est chiffré par Windows (DPAPI). Seul votre compte, sur ce poste, peut le relire. Si Windows ne peut pas chiffrer (session ouverte sans le profil de l'utilisateur), le mot de passe n'est pas enregistré du tout, jamais en clair ; un mot de passe que Windows ne sait pas relire est conservé tel quel en attendant une nouvelle saisie.
- Les communautés SNMP v1 / v2c sont enregistrées en clair dans `%AppData%\Lanterne\settings.json`.

N'utilisez Lanterne que sur des réseaux que vous administrez ou pour lesquels vous avez une autorisation.

## Compiler depuis les sources

Outils : [Go](https://go.dev/dl/), [Node.js](https://nodejs.org/) 20 ou plus récent, et l'outil Wails. `go.mod` exige Go 1.26.11 : une installation de Go plus ancienne télécharge d'elle-même cette version à la première compilation.

> Ne redescendez pas cette exigence sous 1.26.2. Go 1.26.0 et 1.26.1 corrompent la mémoire sous Windows quand une réponse UDP arrive au mauvais moment : Lanterne tombait au premier scan (`0xc0000005` dans `internal/poll`). Un test (`TestToolchainHasWindowsUDPFix`) refuse une version fautive.


```bash
go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1
```

Construire les deux exécutables Windows (possible depuis Windows, Linux ou macOS, sans compilateur C) :

```bash
wails build -platform windows/amd64,windows/arm64
```

Les fichiers sont produits dans `build/bin/`.

Lancer les tests :

```bash
go test ./...
```

### Travailler sur l'interface sans Windows

`cmd/lanterne-dev` sert l'interface dans un navigateur et y branche le vrai moteur de scan :

```bash
cd frontend && npm install && npm run build && cd ..
```

```bash
go run ./cmd/lanterne-dev -demo
```

Puis ouvrez <http://127.0.0.1:8765>. L'option `-demo` charge un réseau fictif complet.

## Organisation du dépôt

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
docs/connaissances.md   format de la base de connaissances, comment y contribuer
docs/microsoft-store.md publication sur le Microsoft Store
docs/confidentialite.md politique de confidentialité (français, anglais)
```

Mettre à jour le registre des constructeurs à partir des fichiers CSV de l'[IEEE](https://standards.ieee.org/products-programs/regauth/) :

```bash
go run ./tools/ouigen oui.csv mam.csv oui36.csv
```

La base de connaissances (types d'appareil par constructeur, règles, bannières) est décrite dans [docs/connaissances.md](docs/connaissances.md), avec la commande qui régénère les données importées.

## Licence

[MIT](LICENSE). Les composants tiers et leurs licences sont listés dans [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## English summary

Lanterne is a local network scanner and inventory tool for Windows (x64 and ARM64): one ~15 MB executable, no installer, French and English interface.

It finds hosts (ARP, ICMP, TCP), names the MAC vendor, flags private random and virtual MAC addresses, guesses the device type, identifies open services, audits SSL/TLS and certificates, reads SNMP v1/v2c/v3 including LLDP/CDP topology, listens to a dozen announcement protocols (mDNS, SSDP, WS-Discovery, NetBIOS, MikroTik, Ubiquiti, Hikvision, Dahua…), reads what a UPnP or NAT-PMP gateway exposes (public address, port forwards), lists Windows and Mac shares, keeps a history, compares scans, monitors the network and exports to CSV, JSON and HTML.

Lanterne is read-only: it never writes to a share and never changes a router setting. Share listing uses your Windows session by default, on private addresses only; turn it off in settings on networks you do not control. Only scan networks you administer or are authorised to test.

If something does not work, run the built-in diagnostics (Settings → Diagnostics, or `Lanterne-amd64.exe --diag`): it checks every mechanism scanning relies on and writes a text report.

Device types rely on an embedded knowledge base (MAC vendors, factory host names, banner fingerprints from Rapid7 Recog, discovery tables from Home Assistant). It is plain data you can correct, and a type fixed by hand can be applied to a whole vendor or model: see [docs/connaissances.md](docs/connaissances.md) (in French).

To start over, use Settings → Data → *Reset all data*: it erases settings and saved passwords, known devices, history, learned rules and error logs.

Build with `wails build -platform windows/amd64,windows/arm64`; run the tests with `go test ./...`. Go 1.26.2 or later is required (`go.mod` pins 1.26.11): Go 1.26.0 and 1.26.1 corrupt memory on Windows during UDP reads, which crashed Lanterne on the first scan.
