# Composants tiers / Third-party notices

Lanterne est distribué sous licence MIT. Il embarque ou utilise les composants suivants, chacun sous sa propre licence.

Lanterne is released under the MIT licence. It bundles or uses the following components, each under its own licence.

## Dans l'exécutable / In the executable

| Composant | Usage | Licence |
|---|---|---|
| [Wails](https://github.com/wailsapp/wails) v2 | Fenêtre et pont Go ↔ interface | MIT |
| [go-webview2](https://github.com/wailsapp/go-webview2) | Liaison WebView2 | MIT |
| [gosnmp](https://github.com/gosnmp/gosnmp) | SNMP v1 / v2c / v3 | BSD 2-Clause |
| [miekg/dns](https://github.com/miekg/dns) | Messages DNS (mDNS, LLMNR, DNS inverse) | BSD 3-Clause |
| [go-smb2](https://github.com/hirochachacha/go-smb2) | Client SMB 2 / 3 | BSD 2-Clause |
| [geoffgarside/ber](https://github.com/geoffgarside/ber) | Décodage BER (dépendance de go-smb2) | BSD 3-Clause |
| golang.org/x/net, x/sys, x/crypto, x/text | Bibliothèques Go (dont le client SSH du terminal) | BSD 3-Clause |
| [React](https://react.dev/) | Interface | MIT |
| [Lucide](https://lucide.dev/) | Icônes | ISC |
| [xterm.js](https://xtermjs.org/) | Écran du terminal intégré | MIT |

Les autres modules listés dans `go.mod` et `frontend/package-lock.json` sont des dépendances de ces composants ; leurs licences (MIT, BSD, Apache 2.0, ISC) sont consultables dans leurs dépôts respectifs.

## Données / Data

- **Registre des constructeurs (OUI)** : `internal/oui/data/oui.txt.gz` est dérivé du registre public de l'IEEE Registration Authority (MA-L, MA-M, MA-S). *Derived from the public IEEE Registration Authority registry.*
- **Empreintes de bannières** : `internal/kb/data/recog.json.gz` est dérivé de [Rapid7 Recog](https://github.com/rapid7/recog) (licence BSD 2-Clause, texte dans `docs/licences/Recog-BSD-2-Clause.txt`). Les empreintes sont filtrées et converties par `tools/kbgen`. *Derived from Rapid7 Recog, BSD 2-Clause; fingerprints are filtered and converted by `tools/kbgen`.*
- **Règles de découverte** : `internal/kb/data/homeassistant.json.gz` est dérivé des tables de découverte (DHCP, Zeroconf, SSDP) de [Home Assistant](https://github.com/home-assistant/core) (licence Apache 2.0, texte dans `docs/licences/Apache-2.0.txt`). Les règles sont filtrées, converties et associées à un type d'appareil par `tools/kbgen`. *Derived from the Home Assistant discovery tables, Apache 2.0; rules are filtered, converted and mapped to a device type by `tools/kbgen`.*
- **Table des constructeurs** : `internal/kb/data/vendors.tsv` et `internal/kb/data/rules.json` sont propres à Lanterne (licence MIT). *Lanterne's own data, MIT.*

## Outils de construction / Build tools

Vite (MIT) et TypeScript (Apache 2.0) servent à construire l'interface et ne sont pas distribués avec l'exécutable.

## Logiciels facultatifs / Optional software

Lanterne peut piloter [Nmap](https://nmap.org/) et utiliser [Npcap](https://npcap.com/) s'ils sont installés sur le poste. Ils ne sont ni inclus ni redistribués ; chacun reste soumis à sa propre licence.
