// Package winpkg dit si Lanterne tourne sous forme de paquet Windows (MSIX,
// la forme distribuée par le Microsoft Store) et ce que cela change :
// l'identité sous laquelle Windows connaît l'application, et l'endroit réel
// des fichiers écrits sous AppData.
package winpkg

import (
	"os"
	"path/filepath"
	"strings"
)

// RealPath rend l'emplacement réel d'un fichier ou d'un dossier que Windows a
// détourné. Les écritures d'un paquet sous AppData vont en réalité dans
// %LOCALAPPDATA%\Packages\<famille>\LocalCache : le paquet ne voit pas la
// différence, mais un programme extérieur (l'Explorateur, le Bloc-notes) ne
// trouve le fichier que là. Hors paquet, ou si rien n'a été détourné, le
// chemin est rendu tel quel.
func RealPath(path string) string {
	return realPath(path, FamilyName(), os.Getenv("LOCALAPPDATA"), os.Getenv("APPDATA"), exists)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func realPath(path, family, local, roaming string, exists func(string) bool) string {
	if family == "" || local == "" {
		return path
	}
	cache := filepath.Join(local, "Packages", family, "LocalCache")
	for _, m := range []struct{ from, to string }{{roaming, "Roaming"}, {local, "Local"}} {
		rel, ok := below(path, m.from)
		if !ok {
			continue
		}
		if real := filepath.Join(cache, m.to, rel); exists(real) {
			return real
		}
	}
	return path
}

// below rend le chemin de path relatif à dir, s'il s'y trouve. Windows ne
// distingue pas la casse des noms de fichier.
func below(path, dir string) (string, bool) {
	if dir == "" {
		return "", false
	}
	path, dir = filepath.Clean(path), filepath.Clean(dir)
	if len(path) <= len(dir) || !strings.EqualFold(path[:len(dir)], dir) || !os.IsPathSeparator(path[len(dir)]) {
		return "", false
	}
	return path[len(dir)+1:], true
}
