
---

Lanterne est aussi dans le [Microsoft Store](https://apps.microsoft.com/detail/9pgkxgmn2q93), sous le nom « Lan-terne » : installation sans avertissement de Windows, mises à jour automatiques.

Lanterne is also in the [Microsoft Store](https://apps.microsoft.com/detail/9pgkxgmn2q93), listed as "Lan-terne": no Windows warning at install, automatic updates.

### Quel fichier télécharger · Which file to download

| | |
|---|---|
| PC Intel ou AMD (le cas le plus courant) · Intel or AMD PC (the usual case) | `Lanterne-amd64.exe` |
| PC ARM (Snapdragon) · ARM PC (Snapdragon) | `Lanterne-arm64.exe` |

Il n'y a rien à installer : lancez le fichier. L'exécutable n'est pas signé ; si Windows affiche « Windows a protégé votre ordinateur », cliquez sur *Informations complémentaires*, puis *Exécuter quand même*.

There is nothing to install: just run the file. The executable is not signed; if Windows shows "Windows protected your PC", click *More info*, then *Run anyway*.

Ces fichiers ont été construits par GitHub Actions à partir des sources de cette version. Leurs empreintes SHA-256 sont dans `SHA256SUMS.txt` ; pour vérifier · These files were built by GitHub Actions from the sources of this version. Their SHA-256 hashes are in `SHA256SUMS.txt`; to check:

```powershell
Get-FileHash .\Lanterne-amd64.exe
```
