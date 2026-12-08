# Fiche du Microsoft Store

La fiche publiée : <https://apps.microsoft.com/detail/9pgkxgmn2q93>.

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
• SNMP v1, v2c et v3 : système, interfaces, consommables d'imprimante, onduleurs, la topologie du réseau (voisins LLDP et CDP, port de switch de chaque appareil) et le routage des routeurs (VRRP, HSRP, OSPF, BGP, table de routage).
• Écoute des annonces : mDNS/Bonjour, SSDP/UPnP, WS-Discovery, NetBIOS, LLMNR, MikroTik, Ubiquiti, Hikvision, Dahua, TP-Link Kasa, DHCP.
• Surveillance périodique avec notification Windows, historique et comparaison de deux scans.
• Terminal SSH et Telnet intégré, en onglets, avec vérification de la clé de l'hôte.
• Actions directes : interface web, Bureau à distance, ping continu, traceroute, Wake-on-LAN.
• Export CSV, JSON et rapport HTML imprimable.

RESPECT DU RÉSEAU ET DE VOS DONNÉES
• Lan-terne ne fait que lire : il n'écrit sur aucun partage et ne modifie aucun réglage de routeur. Dans le terminal, seul ce que vous tapez part vers l'appareil.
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

Une ligne par champ ; les plus parlantes seulement, le Store en accepte jusqu'à 20.

```text
Trouve tous les appareils connectés à votre réseau en quelques secondes
Indique le nom, la marque et le type de chaque appareil
Liste les ports ouverts et les services de chaque appareil
Vérifie la sécurité SSL / TLS et signale les certificats à renouveler
Repère les dossiers partagés lisibles sans mot de passe
Montre les ports que votre box ouvre vers Internet
Prévient quand un appareil apparaît ou disparaît
Garde l'historique et compare deux scans
Exporte en CSV, JSON ou rapport imprimable
Boîte à outils : ping ICMP, ARP ou TCP, ports, services UDP, DNS, plan d'adressage
Terminal SSH et Telnet intégré, en onglets, sans mot de passe enregistré
Aucune télémétrie, aucun compte : tout reste sur votre PC
```

### Nouveautés de cette version (1.1.0)

À coller dans le champ « Nouveautés de cette version » de la mise à jour.

```text
Terminal SSH et Telnet intégré : sessions en onglets, mot de passe ou clé privée, clé de l'hôte vérifiée à chaque connexion, mode « matériel ancien ». Aucun mot de passe n'est enregistré.
Nouvelle boîte à outils, pour un appareil du scan ou n'importe quelle adresse :
- Ping ICMP, ARP ou TCP : quand un appareil ignore le ping classique, Lanterne bascule tout seul sur ARP puis TCP.
- Services UDP : 25 services (DNS, NTP, SNMP, VPN, SIP…) interrogés en deux secondes.
- Ports TCP : ouvert, fermé ou filtré.
- DNS, réveil par le réseau avec attente de la réponse, plan d'adressage, calcul de sous-réseau, identification d'une adresse MAC.
Routeurs redondants : VRRP, CARP, HSRP et GLBP sont reconnus.
Nouvel onglet « Routage » sur les routeurs qui répondent en SNMP : groupes VRRP et HSRP, voisins OSPF, sessions BGP, table de routage.
Correction : le graphique du ping continu ne déborde plus de la fenêtre.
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
• SNMP v1, v2c and v3: system, interfaces, printer supplies, UPS, the network topology (LLDP and CDP neighbors, the switch port of each device) and the routing of routers (VRRP, HSRP, OSPF, BGP, routing table).
• Listens to announcements: mDNS/Bonjour, SSDP/UPnP, WS-Discovery, NetBIOS, LLMNR, MikroTik, Ubiquiti, Hikvision, Dahua, TP-Link Kasa, DHCP.
• Periodic monitoring with Windows notifications, history, and comparison of two scans.
• Built-in SSH and Telnet terminal, in tabs, with host key verification.
• Direct actions: web interface, Remote Desktop, continuous ping, traceroute, Wake-on-LAN.
• CSV and JSON export, printable HTML report.

RESPECT FOR YOUR NETWORK AND YOUR DATA
• Lan-terne only reads: it writes to no share and changes no router setting. In the terminal, only what you type goes to the device.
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
Finds every device connected to your network in seconds
Shows the name, brand and type of each device
Lists the open ports and services of each device
Checks SSL / TLS security and flags certificates to renew
Spots shared folders that can be read without a password
Shows the ports your router opens to the Internet
Warns you when a device appears or disappears
Keeps a history and compares two scans
Exports to CSV, JSON or a printable report
Toolbox: ICMP, ARP or TCP ping, ports, UDP services, DNS, address plan
Built-in SSH and Telnet terminal, in tabs, with no password saved
No telemetry, no account: everything stays on your PC
```

### What's new in this version (1.1.0)

To paste into the “What's new in this version” field of the update.

```text
Built-in SSH and Telnet terminal: sessions in tabs, password or private key, host key checked on every connection, "old equipment" mode. No password is ever saved.
New toolbox, for a scanned device or any address:
- ICMP, ARP or TCP ping: when a device ignores regular ping, Lanterne falls back to ARP, then TCP, on its own.
- UDP services: 25 services (DNS, NTP, SNMP, VPN, SIP…) queried in two seconds.
- TCP ports: open, closed or filtered.
- DNS, Wake-on-LAN with waiting for the answer, address plan, subnet calculator, MAC address identification.
Redundant routers: VRRP, CARP, HSRP and GLBP are recognised.
New "Routing" tab on routers that answer SNMP: VRRP and HSRP groups, OSPF neighbors, BGP sessions, routing table.
Fix: the continuous ping chart no longer overflows the window.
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
