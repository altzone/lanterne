# Journal des versions · Changelog

Les exécutables de chaque version sont sur la page des [versions](https://github.com/altzone/lanterne/releases).
The executables of each version are on the [releases](https://github.com/altzone/lanterne/releases) page.

## 1.2.0

**Français** — Lanterne sur Mac.

- **Préversion macOS.** `Lanterne-macos.dmg` : une application universelle (Apple Silicon et Intel), pour macOS 12 et suivants, avec les mêmes vues que sur Windows : scan, fiches, terminal SSH et Telnet, boîte à outils, SNMP, routage, topologie, surveillance. Les adresses MAC viennent de la table ARP du système, le ping se fait sans droits administrateur, les mots de passe enregistrés sont chiffrés par une clé gardée dans le trousseau. Les partages s'ouvrent dans le Finder, le bureau à distance dans Windows App, SSH dans le Terminal. L'application n'est pas encore notarisée par Apple : la première ouverture passe par Réglages Système → Confidentialité et sécurité → *Ouvrir quand même*. Détails : [docs/macos.md](docs/macos.md).
- Windows : rien ne change, à part quelques textes du diagnostic.

**English** — Lanterne on the Mac.

- **macOS preview.** `Lanterne-macos.dmg`: a universal app (Apple Silicon and Intel), for macOS 12 and later, with the same views as on Windows: scan, device sheets, SSH and Telnet terminal, toolbox, SNMP, routing, topology, monitoring. MAC addresses come from the system ARP table, ping works without administrator rights, saved passwords are encrypted with a key kept in the keychain. Shares open in the Finder, remote desktop in Windows App, SSH in Terminal. The app is not notarized by Apple yet: the first launch goes through System Settings → Privacy & Security → *Open Anyway*. Details (in French): [docs/macos.md](docs/macos.md).
- Windows: nothing changes, apart from a few diagnostic texts.

## 1.1.0

**Français** — la boîte à outils, le terminal et le routage.

- **Terminal SSH et Telnet intégré.** Une nouvelle vue « Terminal » ouvre des sessions dans des onglets, sans quitter Lanterne : depuis le menu d'un appareil, ou vers n'importe quelle adresse. Mot de passe ou clé privée (OpenSSH, avec ou sans phrase secrète) ; à la première connexion, l'empreinte de la clé de l'hôte est montrée et doit être approuvée, puis vérifiée à chaque fois — une clé qui change arrête tout. Un mode « matériel ancien » admet les algorithmes que de vieux commutateurs demandent encore. Copier, coller, 10 000 lignes d'historique, enregistrement du texte de la session, reconnexion. Aucun mot de passe n'est enregistré. PuTTY, s'il est installé, reste à un clic.
- **Nouvelle vue « Outils »** : neuf outils pour un appareil du scan ou n'importe quelle adresse, tous en lecture seule.
- **Ping ICMP, ARP ou TCP.** Beaucoup d'appareils ignorent le ping classique alors qu'ils sont là. En mode Auto, Lanterne essaie l'écho ICMP, puis une question ARP (même réseau), puis une connexion TCP, garde ce qui répond et le dit. Chaque méthode peut aussi être choisie à la main ; la gigue s'ajoute aux statistiques.
- **Services UDP, scan léger.** Vingt-cinq services (DNS, NTP, SNMP, NetBIOS, VPN IPsec et OpenVPN, SIP, IPMI, mDNS, SSDP, RIP, KNX, BACnet…) reçoivent chacun une vraie question de leur protocole ; seul ce qui répond est listé, en deux secondes. Les services trouvés s'ajoutent à la fiche de l'appareil.
- **Ports TCP** : un port, une liste ou les 65 535 ports d'un hôte. Jusqu'à 64 ports, chacun reçoit son verdict : ouvert, fermé ou filtré.
- **Routeurs redondants.** L'adresse MAC d'une passerelle dit si c'est un routeur virtuel VRRP (ou CARP), HSRP ou GLBP, et sous quel numéro de groupe. L'écoute des annonces HSRP, GLBP et RIP montre quels routeurs se partagent la passerelle, lequel la tient, avec quelle priorité, et quelles routes sont annoncées.
- **Onglet « Routage » sur les routeurs.** Quand un routeur répond en SNMP, sa fiche gagne un onglet qui montre ce qu'il sait : groupes **VRRP** et **HSRP** (état, priorité, adresse et MAC virtuelles, routeur actif), **OSPF** (router ID, aires, interfaces, voisins et état de chaque adjacence), **BGP** (AS local, pairs, état et ancienneté de chaque session) et la **table de routage** (256 routes au plus). Lecture seule : Lanterne interroge le routeur, elle ne parle aucun protocole de routage.
- **DNS** (nom vers adresses, alias, MX, NS, TXT ; adresse vers nom ; serveur au choix), **réveil suivi** (Wake-on-LAN, puis attente de la réponse), **plan d'adressage** (adresses prises et plages libres), **calcul de sous-réseau**, **identification d'une adresse MAC**.
- **Ping continu** : pendant la première minute, le graphique affichait de grands carrés qui débordaient de la fenêtre. Il est corrigé, et son échelle est maintenant indiquée (5 ms, 10 ms, 20 ms…).

**English** — the toolbox, the terminal and routing.

- **Built-in SSH and Telnet terminal.** A new “Terminal” view opens sessions in tabs, without leaving Lanterne: from a device's menu, or to any address. Password or private key (OpenSSH, with or without a passphrase); on the first connection the host key fingerprint is shown and must be approved, then checked every time — a key that changes stops everything. An “old equipment” mode allows the algorithms old switches still require. Copy, paste, 10,000 lines of scrollback, saving the session text, reconnecting. No password is ever saved. PuTTY, if installed, stays one click away.
- **New “Tools” view**: nine tools for a scanned device or any address, all read-only.
- **ICMP, ARP or TCP ping.** Many devices ignore regular ping while being up. In Auto mode, Lanterne tries ICMP echo, then an ARP request (same network), then a TCP connection, keeps whatever answers and says which. Each method can also be picked by hand; jitter joins the statistics.
- **UDP services, light scan.** Twenty-five services (DNS, NTP, SNMP, NetBIOS, IPsec and OpenVPN, SIP, IPMI, mDNS, SSDP, RIP, KNX, BACnet…) each get a genuine question in their own protocol; only what answers is listed, in two seconds. Services found are added to the device panel.
- **TCP ports**: one port, a list, or all 65,535 ports of a host. Up to 64 ports, each gets its verdict: open, closed or filtered.
- **Redundant routers.** A gateway's MAC address tells whether it is a VRRP (or CARP), HSRP or GLBP virtual router, and its group number. Listening to HSRP, GLBP and RIP announcements shows which routers share the gateway, which one holds it, with what priority, and which routes are advertised.
- **“Routing” tab on routers.** When a router answers SNMP, its sheet gains a tab showing what it knows: **VRRP** and **HSRP** groups (state, priority, virtual address and MAC, active router), **OSPF** (router ID, areas, interfaces, neighbours and the state of each adjacency), **BGP** (local AS, peers, state and age of each session) and the **routing table** (256 routes at most). Read-only: Lanterne queries the router, it speaks no routing protocol.
- **DNS** (name to addresses, aliases, MX, NS, TXT; address to name; server of your choice), **wake and wait** (Wake-on-LAN, then waiting for the answer), **address plan** (used addresses and free ranges), **subnet calculator**, **MAC address identification**.
- **Continuous ping**: during the first minute, the chart showed large squares that overflowed the window. It is fixed, and its scale is now shown (5 ms, 10 ms, 20 ms…).

## 1.0.1

**Français** — première version publiée.

- **Adresse MAC des appareils muets à l'ARP.** Des appareils présents sur le réseau (enceintes, boîtiers TV…) étaient listés sans adresse MAC : ils n'avaient pas répondu à la demande ARP du balayage et n'étaient connus que par leurs annonces. Les demandes sont maintenant étalées, une adresse restée muette est interrogée une seconde fois, et un appareil connu par ses annonces est interrogé seul, puis cherché dans la table de voisinage de Windows.
- Quand l'adresse MAC manque encore, la fiche dit pourquoi : appareil derrière un routeur ou un VPN, ou adresse non obtenue pendant ce scan.
- Un appareil suivi jusque-là par son adresse IP garde son nom, ses notes et son type quand son adresse MAC apparaît.
- Paquet Microsoft Store : la règle de pare-feu est déclarée là où Windows l'attend.

**English** — first published version.

- **MAC address of devices that ignore ARP.** Some devices present on the network (speakers, TV boxes…) were listed without a MAC address: they had not answered the ARP request of the sweep and were only known through their announcements. Requests are now spread out, a silent address is asked a second time, and a device known through its announcements is asked alone, then looked up in the Windows neighbour table.
- When the MAC address is still missing, the device panel says why: device behind a router or a VPN, or address not obtained during this scan.
- A device that was tracked by its IP address keeps its name, notes and type when its MAC address appears.
- Microsoft Store package: the firewall rule is declared where Windows expects it.

## 1.0.0

**Français** — version d'essai, non publiée.

- Arrêt brutal au début d'un scan corrigé : Go 1.26.0 corrompait la mémoire sous Windows pendant la lecture d'une réponse UDP. Lanterne est compilé avec Go 1.26.11.
- Après un arrêt brutal : un résumé court à copier et le rapport complet à enregistrer dans un fichier.
- Réglages → Données : *Réinitialiser toutes les données*.
- Réglages → Outils facultatifs : boutons vers les pages officielles de Nmap et de Npcap, et *Vérifier à nouveau* ; l'état de Npcap (réservé aux administrateurs, en panne) est affiché tel qu'il est.

**English** — test build, not published.

- Fixed a crash at the start of a scan: Go 1.26.0 corrupted memory on Windows while reading a UDP reply. Lanterne is built with Go 1.26.11.
- After a crash: a short summary to copy and the full report to save to a file.
- Settings → Data: *Reset all data*.
- Settings → Optional tools: buttons to the official Nmap and Npcap pages, and *Check again*; the state of Npcap (administrators only, broken) is shown as it is.
