
---

Lanterne est aussi dans le [Microsoft Store](https://apps.microsoft.com/detail/9pgkxgmn2q93), sous le nom « Lan-terne » : installation sans avertissement de Windows, mises à jour automatiques.

Lanterne is also in the [Microsoft Store](https://apps.microsoft.com/detail/9pgkxgmn2q93), listed as "Lan-terne": no Windows warning at install, automatic updates.

### Quel fichier télécharger · Which file to download

| | |
|---|---|
| PC Intel ou AMD (le cas le plus courant) · Intel or AMD PC (the usual case) | `Lanterne-amd64.exe` |
| PC ARM (Snapdragon) · ARM PC (Snapdragon) | `Lanterne-arm64.exe` |
| Mac (Apple Silicon ou Intel, macOS 12 ou plus) — préversion · Mac (Apple Silicon or Intel, macOS 12 or later) — preview | `Lanterne-macos.dmg` |

Il n'y a rien à installer : lancez le fichier. L'exécutable n'est pas signé ; si Windows affiche « Windows a protégé votre ordinateur », cliquez sur *Informations complémentaires*, puis *Exécuter quand même*.

There is nothing to install: just run the file. The executable is not signed; if Windows shows "Windows protected your PC", click *More info*, then *Run anyway*.

**Mac** : glissez Lanterne dans Applications. L'application n'est pas encore notarisée par Apple : à la première ouverture, fermez le message, puis Réglages Système → Confidentialité et sécurité → *Ouvrir quand même*. Acceptez l'accès au réseau local. Détails : [docs/macos.md](https://github.com/altzone/lanterne/blob/main/docs/macos.md).

**Mac**: drag Lanterne to Applications. The app is not notarized by Apple yet: on first launch, close the message, then System Settings → Privacy & Security → *Open Anyway*. Allow local network access.

Ces fichiers ont été construits par GitHub Actions à partir des sources de cette version. Leurs empreintes SHA-256 sont dans `SHA256SUMS.txt` ; pour vérifier · These files were built by GitHub Actions from the sources of this version. Their SHA-256 hashes are in `SHA256SUMS.txt`; to check:

```powershell
Get-FileHash .\Lanterne-amd64.exe
```

Sur Mac · On a Mac:

```bash
shasum -a 256 Lanterne-macos.dmg
```
