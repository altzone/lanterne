# Politique de confidentialité / Privacy policy

*Version française, puis English version below.*

## Français

Lanterne est un logiciel qui tourne entièrement sur votre ordinateur. Il sert à inventorier les appareils de votre réseau local.

**Lanterne ne collecte aucune donnée et n'en transmet aucune à son auteur ni à un tiers.** Il ne contient ni télémétrie, ni publicité, ni compte utilisateur, ni mise à jour automatique faite par lui-même, et n'appelle aucun serveur sur Internet.

### Ce que Lanterne fait sur le réseau

Pour trouver et décrire les appareils, Lanterne interroge les adresses du réseau que vous lui demandez de scanner (par défaut, votre réseau local) : ARP, ping, ouverture de ports, protocoles d'annonce (mDNS, SSDP, NetBIOS, WS-Discovery…), SNMP, lecture de la liste des partages, questions à votre routeur. Ces échanges restent entre votre ordinateur et ces appareils.

Pour connaître le nom des appareils, Lanterne demande à Windows de résoudre leurs adresses (DNS inverse). Ces questions vont au serveur DNS configuré sur votre ordinateur, qui est en général votre routeur.

Les outils (ping, traceroute, test de ports, services UDP, DNS) visent l'adresse ou le nom que vous saisissez. Si vous leur donnez une adresse extérieure à votre réseau, les paquets partent vers elle, et vers elle seule ; l'outil DNS pose sa question au serveur DNS de votre ordinateur ou à celui que vous indiquez. Lanterne ne contacte jamais de lui-même une adresse que vous n'avez pas demandée.

Le terminal (SSH, Telnet) se connecte à l'appareil que vous désignez et ne lui envoie que ce que vous tapez ou collez. Telnet transmet tout en clair, mot de passe compris : c'est le protocole qui le veut, et Lanterne le rappelle.

### Ce que Lanterne enregistre

Le résultat des scans, la liste des appareils connus, vos réglages et les noms ou notes que vous donnez aux appareils sont enregistrés dans le dossier de données de Lanterne, sur votre ordinateur, et nulle part ailleurs. Les mots de passe que vous saisissez (compte pour les partages, SNMPv3) y sont chiffrés par Windows (DPAPI) ; les communautés SNMP v1/v2c y sont en clair. Pour le terminal, Lanterne garde les clés d'hôte SSH que vous approuvez et la liste des connexions récentes (adresse, port, nom d'utilisateur, chemin du fichier de clé) ; les mots de passe et phrases secrètes saisis dans le terminal ne sont jamais enregistrés.

Désinstaller Lanterne (version Microsoft Store) supprime ce dossier. Avec l'exécutable distribué seul, supprimez `%AppData%\Lanterne`.

### Ce que vous choisissez de partager

Les exports (CSV, JSON, HTML), le rapport de diagnostic et l'« empreinte anonymisée » d'un appareil sont des fichiers ou des textes que vous créez vous-même : ils ne quittent votre ordinateur que si vous les envoyez. Les exports ne contiennent pas les identifiants que Lanterne utilise pour interroger les appareils (mot de passe, communauté SNMP, nom de compte). Relisez-les avant de les partager : un export décrit votre réseau.

### Contact

Pour toute question : ouvrez un ticket sur la page du projet.

## English

Lanterne runs entirely on your computer. It builds an inventory of the devices on your local network.

**Lanterne collects no data and sends none to its author or to any third party.** It contains no telemetry, no advertising, no user account, no self-update mechanism, and it calls no server on the Internet.

### What Lanterne does on the network

To find and describe devices, Lanterne queries the addresses of the network you ask it to scan (by default, your local network): ARP, ping, port checks, announcement protocols (mDNS, SSDP, NetBIOS, WS-Discovery…), SNMP, share listing, questions to your router. These exchanges stay between your computer and those devices.

To learn device names, Lanterne asks Windows to resolve their addresses (reverse DNS). These queries go to the DNS server configured on your computer, which is usually your router.

The tools (ping, traceroute, port test, UDP services, DNS) target the address or name you type. If you give them an address outside your network, packets go to it, and to it alone; the DNS tool asks the DNS server of your computer or the one you enter. Lanterne never contacts on its own an address you did not ask for.

The terminal (SSH, Telnet) connects to the device you name and sends it only what you type or paste. Telnet sends everything in clear text, password included: that is how the protocol works, and Lanterne says so.

### What Lanterne stores

Scan results, the list of known devices, your settings and the names or notes you give to devices are stored in Lanterne's data folder, on your computer, and nowhere else. Passwords you enter (account for shares, SNMPv3) are encrypted there by Windows (DPAPI); SNMP v1/v2c community strings are stored in clear text. For the terminal, Lanterne keeps the SSH host keys you approve and the list of recent connections (address, port, user name, key file path); passwords and passphrases typed in the terminal are never saved.

Uninstalling Lanterne (Microsoft Store version) deletes this folder. With the standalone executable, delete `%AppData%\Lanterne`.

### What you choose to share

Exports (CSV, JSON, HTML), the diagnostic report and a device's "anonymised fingerprint" are files or texts that you create yourself: they leave your computer only if you send them. Exports do not contain the credentials Lanterne uses to query devices (password, SNMP community string, account name). Read them before sharing: an export describes your network.

### Contact

For any question, open an issue on the project page.
