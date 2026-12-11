# Publier Lanterne sur le Microsoft Store

Lanterne est publié sur le Microsoft Store depuis décembre 2026, sous le nom « Lan-terne » : <https://apps.microsoft.com/detail/9pgkxgmn2q93>.

Le Store est la voie retenue pour distribuer Lanterne sans avertissement de Windows :

- le paquet est **signé par le Store** : pas d'écran SmartScreen « Windows a protégé votre ordinateur », pas de certificat à acheter ;
- la **règle de pare-feu** est posée à l'installation : Windows ne pose plus la question au premier scan ;
- les mises à jour et la désinstallation sont gérées par Windows.

L'exécutable distribué seul (`Lanterne-amd64.exe`, `Lanterne-arm64.exe`) continue d'exister ; il n'est pas signé.

Ce document décrit ce qui est dans le dépôt, puis les étapes à faire à la main dans le Partner Center. Les libellés du Partner Center changent souvent : ceux cités ici sont indicatifs.

## Ce qui est dans le dépôt

| Fichier | Rôle |
|---|---|
| `tools/msix/AppxManifest.xml` | modèle du manifeste du paquet |
| `tools/msix/` (`go run ./tools/msix`) | prépare le contenu du paquet : exécutable, manifeste, images à toutes les tailles tirées de `build/appicon.png`, licences ; avec `-pack`, fabrique le paquet |
| `.github/workflows/ci.yml`, travail « Paquet Microsoft Store » | fabrique le paquet à chaque envoi et le dépose dans l'artefact `lanterne-store` |
| `internal/winpkg/` | permet à Lanterne de savoir qu'il tourne sous forme de paquet |

Le paquet est un `.msixbundle` qui réunit la version x64 et la version ARM64 ; le Store donne à chaque PC celle qui lui convient.

### Ce que le manifeste déclare

- `runFullTrust` : Lanterne est une application de bureau classique, pas une application en bac à sable. Le Store demande de justifier cette capacité (texte plus bas).
- Une règle de pare-feu : **UDP entrant, vers Lanterne seulement**, sur tous les profils de réseau. Ce sont les réponses et les annonces des appareils (mDNS, SSDP, NetBIOS, WS-Discovery…). Aucun port TCP n'est ouvert. « Tous les profils » parce que Windows classe par défaut un nouveau réseau, même domestique, comme « public » ; pour restreindre aux réseaux privés, remplacer `Profile="all"` par `Profile="domainAndPrivate"` dans le modèle (la question du pare-feu reviendra alors sur les réseaux « publics »).
- Un alias : `lanterne` dans un terminal lance l'application. Il sert surtout à `lanterne --diag`.
- Windows 10 version 1809 au minimum.

### Ce qui change pour l'application installée depuis le Store

- **Dossier de données.** Windows redirige ce qu'un paquet écrit sous `%AppData%` vers `%LocalAppData%\Packages\<famille du paquet>\LocalCache\Roaming\Lanterne`. Réglages → Données affiche le chemin réel. Ce dossier est supprimé à la désinstallation.
- **Notifications.** Elles sont émises sous l'identité du paquet, sans la clé de registre que l'exécutable seul doit créer.
- **Diagnostic sans fenêtre.** `lanterne --diag` ; le rapport ne peut pas être écrit à côté de l'exécutable (dossier protégé), il va dans le dossier temporaire et s'ouvre dans le Bloc-notes. Sa première ligne indique « paquet … ».
- **WebView2.** Présent d'origine sur Windows 11 et sur un Windows 10 à jour ; le paquet ne l'installe pas.

À chaque envoi, l'intégration continue fabrique le paquet avec les outils de Microsoft, l'installe sur un Windows x64 et y lance le diagnostic sous l'identité du paquet. Vérifié sur un PC avec la version installée depuis le Store (décembre 2026) : le premier scan ne fait pas apparaître la question du pare-feu. Les notifications et le dossier de données restent à vérifier à la main (voir « Essayer sur son poste »).

## Étapes dans le Partner Center

### 1. Ouvrir un compte développeur

Partir de la page d'inscription du Store, [developer.microsoft.com/store/register](https://developer.microsoft.com/store/register), avec un compte Microsoft personnel, type de compte **Particulier** (*Individual*). Par ce chemin, l'inscription d'un particulier est gratuite depuis septembre 2025 ; Microsoft vérifie l'identité avec une pièce d'identité officielle et un autoportrait.

L'ancien parcours d'inscription existe encore et reste payant (environ 19 $, une seule fois). Si une étape de paiement apparaît, c'est lui : repartir de la page ci-dessus avant de payer.

### 2. Réserver le nom

*Apps and games* → *New product* → *MSIX or PWA app* → réserver le nom. C'est ce nom, exactement, que le paquet doit porter (`-display-name`) ; le nom réservé pour Lanterne est « Lan-terne ». Un second nom peut être réservé plus tard (*Gérer les noms d'application*).

### 3. Relever l'identité du produit

*Product management* → *Product identity* donne trois valeurs :

| Partner Center | Option de l'outil | Variable du dépôt GitHub |
|---|---|---|
| `Package/Identity/Name` | `-name` | `MSIX_NAME` |
| `Package/Identity/Publisher` (`CN=…`) | `-publisher` | `MSIX_PUBLISHER` |
| `Package/Properties/PublisherDisplayName` | `-publisher-name` | `MSIX_PUBLISHER_NAME` |
| nom réservé (« Lan-terne » pour ce dépôt) | `-display-name` | `MSIX_DISPLAY_NAME`, facultative : sans elle, l'intégration continue met « Lan-terne » |

Ces valeurs ne sont pas des secrets (elles sont lisibles dans tout paquet publié). Dans GitHub : *Settings* → *Secrets and variables* → *Actions* → onglet *Variables*. Tant qu'elles manquent, le paquet porte une identité d'essai que le Store refuse.

### 4. Choisir la version

Le Store impose deux règles :

- le **premier nombre ne peut pas être 0** : la première version publiée sera au moins `1.0.0` ;
- le quatrième nombre lui est réservé et reste à 0 : l'outil l'ajoute lui-même (`1.0.0` devient `1.0.0.0`).

Lanterne est en `1.2.0`. La version `1.0.1` est celle qui a été publiée la première, puis la `1.1.0` comme une mise à jour (Partner Center → le produit → *Mettre à jour*), avec le texte « Nouveautés de cette version » de [store/fiche.md](store/fiche.md). La `1.2.0` ajoute surtout l'application Mac : pour Windows, elle ne change que des textes du diagnostic, et l'envoyer au Store n'a rien d'urgent.

Chaque envoi doit porter une version plus grande que le précédent. La version se change à deux endroits, qu'un test garde identiques : `productVersion` dans `wails.json` et `Version` dans `app/app.go` (et, pour la cohérence, `version` dans `frontend/package.json`).

### 5. Fabriquer le paquet

Par l'intégration continue : l'artefact `lanterne-store` du travail « Paquet Microsoft Store » contient `Lanterne_<version>.msixbundle`.

Ou sur un PC Windows, avec le [SDK Windows](https://developer.microsoft.com/windows/downloads/windows-sdk/) installé (il fournit MakeAppx et MakePri) :

```bash
wails build -platform windows/amd64,windows/arm64 -skipbindings -s
```

```bash
go run ./tools/msix -pack -name "<Name>" -publisher "<Publisher>" -publisher-name "<PublisherDisplayName>"
```

Le résultat est `build\msix\Lanterne_<version>.msixbundle`. Il n'est pas signé : le Store le signe.

### 6. Essayer sur son poste

Avant d'envoyer quoi que ce soit, installer le paquet tel quel, sans signature. Windows l'accepte en mode développeur (Paramètres → Système → Espace développeurs) :

```bash
go run ./tools/msix -register
```

Lanterne apparaît dans le menu Démarrer. À vérifier :

1. le premier scan ne fait **pas** apparaître la question du pare-feu, et trouve autant d'appareils que l'exécutable seul ;
2. le diagnostic (Réglages → Diagnostic → *Lancer le diagnostic*) envoie une notification d'essai : elle s'affiche au nom de Lanterne ;
3. `lanterne --diag` dans un terminal produit un rapport dont la première ligne contient « paquet » ;
4. Réglages → Données affiche un dossier de données qui existe.

Pour le retirer :

```bash
Get-AppxPackage *Lanterne* | Remove-AppxPackage
```

### 7. Envoyer

Dans la soumission du produit :

- **Packages** : déposer le `.msixbundle`. Famille d'appareils : *Windows 10/11 Desktop*.
- **Properties** : catégorie *Utilities & tools*. Adresse de la politique de confidentialité : `https://github.com/altzone/lanterne/blob/main/docs/confidentialite.md` (page publique, en français et en anglais).
- **Age ratings** : questionnaire ; Lanterne n'a ni contenu, ni achat, ni échange entre utilisateurs.
- **Store listings** : une fiche en français et une en anglais (le paquet déclare les deux langues) ; au moins une capture d'écran chacune. Les captures de `docs/img/fr/` et `docs/img/en/` conviennent (2720 × 1640 pixels). La description, les fonctionnalités, les termes de recherche et les logos sont prêts dans [store/fiche.md](store/fiche.md).
- **Submission options** → *Restricted capabilities* : justifier `runFullTrust` (texte ci-dessous). Y mettre aussi les notes pour les testeurs.

La certification prend en général quelques jours ouvrés.

### Textes à recopier

Justification de `runFullTrust` (en anglais, c'est ce que lisent les examinateurs) :

> Lanterne is a classic Win32 desktop application (Go with a WebView2 window) packaged as MSIX, so it requires runFullTrust. It discovers the devices on the user's own local network with system networking APIs that are not available to sandboxed apps: ARP requests (SendARP, GetIpNetTable), ICMP echo (IcmpSendEcho), and UDP/TCP sockets for local discovery protocols (mDNS, SSDP, WS-Discovery, NetBIOS) and port checks. It installs no driver and no service, never asks for administrator rights, and stores its data only in its own application data folder. It contains no telemetry and makes no connection outside the local network.

Notes pour la certification :

> Lanterne scans the local network the PC is connected to and lists the devices it finds (type, vendor, open services). To test: start the app and press "Scan" — results appear within about a minute. No account or sign-in is needed. If the test machine has no neighbours on its network, use "View a demo network" on the empty device list (or Settings → "Show the demo network") to browse every screen with fictitious devices. The interface is available in French and English (Settings → Language). Features that rely on optional third-party software (Nmap, Npcap) are simply unavailable when it is not installed. The package declares one firewall rule (inbound UDP for the app only) so that replies to local discovery queries reach the app.

## Mettre à jour

Augmenter la version, laisser l'intégration continue fabriquer le paquet, créer une nouvelle soumission (*Update*) et y remplacer le paquet. L'identité (`Name`, `Publisher`) ne doit jamais changer : un paquet d'une autre identité serait une autre application.
