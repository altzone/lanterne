package winpkg

import (
	"path/filepath"
	"testing"
)

func TestRealPath(t *testing.T) {
	local := filepath.FromSlash("/u/AppData/Local")
	roaming := filepath.FromSlash("/u/AppData/Roaming")
	const fam = "Editeur.Lanterne_abc123"
	cache := filepath.Join(local, "Packages", fam, "LocalCache")
	present := map[string]bool{
		filepath.Join(cache, "Roaming", "Lanterne"):          true,
		filepath.Join(cache, "Local", "Temp", "rapport.txt"): true,
	}
	exists := func(p string) bool { return present[p] }

	cases := []struct{ name, family, in, want string }{
		{"hors paquet", "", filepath.Join(roaming, "Lanterne"), filepath.Join(roaming, "Lanterne")},
		{"dossier de données", fam, filepath.Join(roaming, "Lanterne"), filepath.Join(cache, "Roaming", "Lanterne")},
		{"casse différente", fam, filepath.FromSlash("/U/appdata/ROAMING/Lanterne"), filepath.Join(cache, "Roaming", "Lanterne")},
		{"fichier temporaire", fam, filepath.Join(local, "Temp", "rapport.txt"), filepath.Join(cache, "Local", "Temp", "rapport.txt")},
		{"non détourné", fam, filepath.Join(roaming, "Autre", "x.txt"), filepath.Join(roaming, "Autre", "x.txt")},
		{"ailleurs", fam, filepath.FromSlash("/u/Documents/rapport.txt"), filepath.FromSlash("/u/Documents/rapport.txt")},
		{"préfixe trompeur", fam, roaming + "X", roaming + "X"},
		{"le dossier lui-même", fam, roaming, roaming},
		{"déjà réel", fam, filepath.Join(cache, "Roaming", "Lanterne"), filepath.Join(cache, "Roaming", "Lanterne")},
	}
	for _, c := range cases {
		if got := realPath(c.in, c.family, local, roaming, exists); got != c.want {
			t.Errorf("%s : %q → %q, attendu %q", c.name, c.in, got, c.want)
		}
	}
	if got := realPath(filepath.Join(roaming, "Lanterne"), fam, "", roaming, exists); got != filepath.Join(roaming, "Lanterne") {
		t.Errorf("sans LOCALAPPDATA : %q", got)
	}
}
