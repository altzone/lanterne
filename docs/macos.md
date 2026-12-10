# Lanterne sur macOS

Version en cours de préparation. L'intégration continue construit à chaque envoi une application universelle (Apple Silicon et Intel), pour macOS 12 Monterey et suivants : artefact `lanterne-macos` du workflow **CI**, qui contient `Lanterne-macos.dmg`.

## Essayer la version de la CI

Tant que les certificats Apple ne sont pas en place, l'application n'est pas signée et macOS refuse de l'ouvrir d'un double-clic.

1. Ouvrir `Lanterne-macos.dmg` et glisser **Lanterne** dans **Applications**.
2. Dans le Finder, clic droit sur Lanterne → **Ouvrir**, puis confirmer. Sur les versions récentes de macOS, si ce choix n'est pas proposé : Réglages Système → Confidentialité et sécurité → **Ouvrir quand même**.
3. Au premier scan, macOS demande l'accès au **réseau local** : il faut l'accepter, sans quoi aucun appareil ne répond.

## Ce qui change par rapport à Windows

| | Windows | macOS |
|---|---|---|
| Adresses MAC | ARP actif, puis table ARP | table ARP du système, lue après les sondes |
| Ping | ICMP | ICMP sans droits administrateur |
| Mots de passe enregistrés | chiffrés par DPAPI | chiffrés par une clé gardée dans le trousseau |
| Partages | Explorateur, session Windows | Finder (`smb://`), compte saisi ou invité |
| Bureau à distance | mstsc | Windows App de Microsoft (`rdp://`) |
| SSH hors de Lanterne | PuTTY ou OpenSSH | Terminal (`ssh://`) |
| Telnet hors de Lanterne | PuTTY | non (macOS n'a plus de client Telnet) : terminal intégré |
| Écoute LLDP / CDP directe | avec Npcap | non (droits administrateur) : lu en SNMP |
| Ping ARP (outil) | oui | non : ICMP puis TCP |
| Nmap | facultatif | facultatif (`brew install nmap`) |

Le terminal intégré, l'audit TLS, le SNMP, la topologie, l'onglet Routage, la boîte à outils et la surveillance sont les mêmes.

Les données sont dans `~/Library/Application Support/Lanterne`.

## Distribution

1. **Hors Store** : application signée avec un certificat *Developer ID Application* et notarisée par Apple, distribuée en `.dmg` avec les versions GitHub.
2. **Mac App Store** : même code, dans le bac à sable d'Apple (accès réseau autorisé, Nmap non disponible).

Les deux demandent un compte Apple Developer ; l'identifiant de l'application est `net.altzone.lanterne`.
