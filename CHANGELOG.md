# Journal des versions · Changelog

Les exécutables de chaque version sont sur la page des [versions](https://github.com/altzone/lanterne/releases).
The executables of each version are on the [releases](https://github.com/altzone/lanterne/releases) page.

## À venir · Unreleased

- **Ping continu** : pendant la première minute, le graphique affichait de grands carrés qui débordaient de la fenêtre. Il est corrigé, et son échelle est maintenant indiquée (5 ms, 10 ms, 20 ms…).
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
