# Fiche du Microsoft Store

Les textes et les images à déposer dans le Partner Center, *Descriptions dans le Store*, une fois pour le français et une fois pour l'anglais. Le Store n'accepte que du texte brut : les blocs ci-dessous se copient tels quels.

Limites du Store : 10 000 caractères pour la description ; 20 fonctionnalités de 200 caractères ; 7 termes de recherche de 30 caractères, 21 mots différents au plus.

## Images

| Fichier | Emplacement dans le Partner Center |
|---|---|
| [`logo-720x1080.png`](logo-720x1080.png) | Logos du Store → *Poster art* 2:3 |
| [`logo-1080x1080.png`](logo-1080x1080.png) | Logos du Store → *Box art* 1:1 |
| [`vignette-300.png`](vignette-300.png) | Logos du Store → icône de vignette d'application 1:1, 300 × 300 |
| [`vignette-150.png`](vignette-150.png) | icône 150 × 150 |
| [`vignette-71.png`](vignette-71.png) | icône 71 × 71 |
| `../img/fr/*.png`, `../img/en/*.png` | captures d'écran (bureau), dans la langue de la fiche |

Les cinq images se refont avec `node tools/captures/logos-store.js docs/store`.

## Français

### Description

```text
Lan-terne trouve tout ce qui est branché sur votre réseau local — ordinateurs, téléphones, imprimantes, caméras, box, objets connectés — et dit pour chacun ce que c'est, qui l'a fabriqué et quels services il expose. Il garde l'historique, compare les scans et vous prévient quand un appareil apparaît ou disparaît.

UN SCAN, ET VOUS SAVEZ CE QU'IL Y A SUR VOTRE RÉSEAU
• Un réseau de 254 adresses est balayé en quelques secondes, par ARP, ping et sondes TCP.
• Chaque appareil reçoit un type : routeur, switch, point d'accès, NAS, imprimante, caméra, téléphone, TV, console, onduleur, objet connecté… avec un indice de confiance et les indices retenus.
• Le constructeur est lu dans l'adresse MAC. Les adresses privées aléatoires des téléphones récents et les machines virtuelles sont signalées comme telles.

CE QUE CHAQUE APPAREIL EXPOSE
• Ports TCP ouverts et identification des services : SSH, HTTP, SMB, RDP, bases de données, MQTT, RTSP, SIP, IPP…
• Audit SSL / TLS : certificat, chaîne de confiance, versions de SSL 2.0 à TLS 1.3, suites faibles. Une note de A à F et la liste des certificats à renouveler.
• Partages Windows, Samba et Mac, et ceux qui se lisent sans mot de passe.
• Ce que la box laisse passer : adresse IP publique, redirections de ports actives, et une alerte si n'importe quel appareil peut ouvrir un port vers Internet.

POUR ALLER PLUS LOIN
• SNMP v1, v2c et v3 : système, interfaces, consommables d'imprimante, onduleurs, et la topologie du réseau (voisins LLDP et CDP, port de switch de chaque appareil).
• Écoute des annonces : mDNS/Bonjour, SSDP/UPnP, WS-Discovery, NetBIOS, LLMNR, MikroTik, Ubiquiti, Hikvision, Dahua, TP-Link Kasa, DHCP.
• Surveillance périodique avec notification Windows, historique et comparaison de deux scans.
• Actions directes : interface web, Bureau à distance, SSH, ping continu, traceroute, Wake-on-LAN.
• Export CSV, JSON et rapport HTML imprimable.

RESPECT DU RÉSEAU ET DE VOS DONNÉES
• Lan-terne ne fait que lire : il n'écrit sur aucun partage et ne modifie aucun réglage de routeur.
• Aucune télémétrie, aucune publicité, aucun compte, aucun appel à Internet. Tout reste sur votre PC.
• Les mots de passe enregistrés sont chiffrés par Windows.
• Aucun droit administrateur n'est nécessaire, aucun pilote n'est installé.

BON À SAVOIR
• En français et en anglais, thème clair ou sombre.
• Un réseau de démonstration permet de parcourir tous les écrans sans rien scanner.
• Deux outils tiers facultatifs, à installer séparément, ajoutent chacun une possibilité : Nmap (empreinte du système d'exploitation) et Npcap (écoute de LLDP et CDP sur le câble). Lan-terne fonctionne entièrement sans eux.
• Logiciel libre sous licence MIT ; le code source est public.

N'utilisez Lan-terne que sur des réseaux que vous administrez ou pour lesquels vous avez une autorisation.
```

### Fonctionnalités du produit

Une ligne par champ.

```text
Trouve tous les appareils du réseau local en quelques secondes (ARP, ping, sondes TCP)
Plages libres : 192.168.1.0/24, 10.0.0.1-50, adresses isolées
Reconnaît le type de chaque appareil : routeur, NAS, imprimante, caméra, téléphone, TV, objet connecté…
Constructeur d'après l'adresse MAC, adresses privées des téléphones, machines virtuelles
Ports TCP ouverts et identification des services, en trois profils : rapide, standard, approfondi
Audit SSL / TLS noté de A à F, avec la liste des certificats à renouveler
Partages Windows, Samba et Mac, et ceux qui se lisent sans mot de passe
Adresse IP publique et redirections de ports actives de la box (UPnP IGD, NAT-PMP)
Alerte quand le routeur laisse n'importe quel appareil ouvrir un port vers Internet
SNMP v1, v2c et v3 : système, interfaces, consommables d'imprimante, onduleurs
Topologie du réseau : voisins LLDP et CDP, port de switch de chaque appareil
Écoute de mDNS/Bonjour, SSDP/UPnP, WS-Discovery, NetBIOS, LLMNR et des annonces des constructeurs
Surveillance périodique avec notification Windows quand un appareil apparaît ou disparaît
Historique et comparaison de deux scans
Nom, notes et type corrigé pour chaque appareil, conservés d'un scan à l'autre
Actions directes : interface web, Bureau à distance, SSH, ping continu, traceroute, Wake-on-LAN
Export CSV, JSON et rapport HTML imprimable
Aucune télémétrie, aucun compte, aucun appel à Internet : tout reste sur votre PC
Lecture seule, sans droit administrateur ni pilote
En français et en anglais, thème clair ou sombre, réseau de démonstration intégré
```

### Termes de recherche

```text
scanner réseau
scan IP
réseau local
inventaire réseau
appareils connectés
ports ouverts
wifi
```

## English

### Description

```text
Lan-terne finds everything connected to your local network — computers, phones, printers, cameras, routers, smart devices — and tells you what each one is, who made it and which services it exposes. It keeps a history, compares scans and warns you when a device appears or disappears.

ONE SCAN, AND YOU KNOW WHAT IS ON YOUR NETWORK
• A 254-address network is swept in a few seconds with ARP, ping and TCP probes.
• Every device gets a type: router, switch, access point, NAS, printer, camera, phone, TV, console, UPS, smart device… with a confidence score and the clues it is based on.
• The vendor is read from the MAC address. Private random addresses of recent phones and virtual machines are flagged as such.

WHAT EACH DEVICE EXPOSES
• Open TCP ports and service identification: SSH, HTTP, SMB, RDP, databases, MQTT, RTSP, SIP, IPP…
• SSL / TLS audit: certificate, chain of trust, SSL 2.0 to TLS 1.3, weak suites. A grade from A to F and the list of certificates to renew.
• Windows, Samba and Mac shares, and those that can be read without a password.
• What your router lets through: public IP address, active port forwards, and a warning if any device can open a port to the Internet.

GOING FURTHER
• SNMP v1, v2c and v3: system, interfaces, printer supplies, UPS, and the network topology (LLDP and CDP neighbors, the switch port of each device).
• Listens to announcements: mDNS/Bonjour, SSDP/UPnP, WS-Discovery, NetBIOS, LLMNR, MikroTik, Ubiquiti, Hikvision, Dahua, TP-Link Kasa, DHCP.
• Periodic monitoring with Windows notifications, history, and comparison of two scans.
• Direct actions: web interface, Remote Desktop, SSH, continuous ping, traceroute, Wake-on-LAN.
• CSV and JSON export, printable HTML report.

RESPECT FOR YOUR NETWORK AND YOUR DATA
• Lan-terne only reads: it writes to no share and changes no router setting.
• No telemetry, no ads, no account, no call to the Internet. Everything stays on your PC.
• Saved passwords are encrypted by Windows.
• No administrator rights are required and no driver is installed.

GOOD TO KNOW
• In English and French, light or dark theme.
• A demo network lets you browse every screen without scanning anything.
• Two optional third-party tools, installed separately, each add one capability: Nmap (operating-system fingerprinting) and Npcap (listening to LLDP and CDP on the wire). Lan-terne works fully without them.
• Free software under the MIT license; the source code is public.

Only use Lan-terne on networks you administer or are authorized to test.
```

### Product features

One line per field.

```text
Finds every device on the local network in seconds (ARP, ping, TCP probes)
Free-form ranges: 192.168.1.0/24, 10.0.0.1-50, single addresses
Identifies each device type: router, NAS, printer, camera, phone, TV, smart device…
Vendor from the MAC address, private addresses of phones, virtual machines
Open TCP ports and service identification, in three profiles: quick, standard, deep
SSL / TLS audit graded A to F, with the list of certificates to renew
Windows, Samba and Mac shares, and those readable without a password
Public IP address and active port forwards of the router (UPnP IGD, NAT-PMP)
Warns when the router lets any device open a port to the Internet
SNMP v1, v2c and v3: system, interfaces, printer supplies, UPS
Network topology: LLDP and CDP neighbors, switch port of each device
Listens to mDNS/Bonjour, SSDP/UPnP, WS-Discovery, NetBIOS, LLMNR and vendor announcements
Periodic monitoring with a Windows notification when a device appears or disappears
History and comparison of two scans
Name, notes and corrected type for each device, kept from one scan to the next
Direct actions: web interface, Remote Desktop, SSH, continuous ping, traceroute, Wake-on-LAN
CSV and JSON export, printable HTML report
No telemetry, no account, no call to the Internet: everything stays on your PC
Read-only, with no administrator rights and no driver
In English and French, light or dark theme, built-in demo network
```

### Search terms

```text
network scanner
IP scanner
LAN scanner
network inventory
port scanner
connected devices
wifi
```
