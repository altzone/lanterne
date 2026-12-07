//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindProgram(t *testing.T) {
	sys := t.TempDir()
	win := t.TempDir()
	for _, f := range []string{filepath.Join(sys, "cmd.exe"), filepath.Join(win, "explorer.exe")} {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(sys, "dossier.exe"), 0o700); err != nil {
		t.Fatal(err)
	}
	dirs := []string{sys, win}
	cases := map[string]string{
		"cmd.exe":      filepath.Join(sys, "cmd.exe"),
		"explorer.exe": filepath.Join(win, "explorer.exe"),
		"absent.exe":   "absent.exe",
		"dossier.exe":  "dossier.exe",
		// Un chemin déjà donné n'est pas réinterprété.
		filepath.Join("ailleurs", "cmd.exe"): filepath.Join("ailleurs", "cmd.exe"),
	}
	for name, want := range cases {
		if got := findProgram(name, dirs); got != want {
			t.Errorf("%s : %q, attendu %q", name, got, want)
		}
	}
}

// Les programmes de Windows sont lancés par leur chemin complet.
func TestSystemProgramIsAbsolute(t *testing.T) {
	for _, name := range []string{"cmd.exe", "explorer.exe"} {
		got := systemProgram(name)
		if !filepath.IsAbs(got) {
			t.Errorf("%s : chemin %q non absolu", name, got)
		}
	}
	if p, err := sshPath(); err == nil && !filepath.IsAbs(p) {
		t.Errorf("client SSH : chemin %q non absolu", p)
	}
}

func TestToastVerdict(t *testing.T) {
	if err := toastVerdict("", nil); err != nil {
		t.Errorf("réussite : %v", err)
	}
	err := toastVerdict("bruit\r\nerror=Le type est introuvable.\r\n", errors.New("exit status 1"))
	if err == nil || err.Error() != "Le type est introuvable." {
		t.Errorf("erreur du script : %v", err)
	}
	err = toastVerdict("  sortie\r\n  inattendue ", errors.New("exit status 5"))
	if err == nil || err.Error() != "exit status 5 sortie inattendue" {
		t.Errorf("échec sans message : %v", err)
	}
	if err := toastVerdict("error="+strings.Repeat("x", 1000), nil); err == nil || len(err.Error()) != 300 {
		t.Errorf("message non borné : %v", err)
	}
}

func TestExplorerLine(t *testing.T) {
	const exe = `C:\Windows\explorer.exe`
	for path, want := range map[string]string{
		`\\192.168.1.5\Public`:                `"C:\Windows\explorer.exe" "\\192.168.1.5\Public"`,
		`\\192.168.1.5\Photos, vacances=2024`: `"C:\Windows\explorer.exe" "\\192.168.1.5\Photos, vacances=2024"`,
		`\\192.168.1.5\a,/select,b`:           `"C:\Windows\explorer.exe" "\\192.168.1.5\a,/select,b"`,
	} {
		got, err := explorerLine(exe, []string{path})
		if err != nil || got != want {
			t.Errorf("%q : %q, %v ; attendu %q", path, got, err, want)
		}
	}
	for _, bad := range []string{"", `\\nas\a" /e,"C:\`, `\\nas\partage\`} {
		if got, err := explorerLine(exe, []string{bad}); err == nil {
			t.Errorf("%q accepté : %q", bad, got)
		}
	}
}

func TestFits(t *testing.T) {
	cases := []struct {
		areaW, areaH int
		want         bool
	}{
		{1920, 1040, true}, // 1920 × 1080 à 100 %
		{1536, 824, false}, // 1920 × 1080 à 125 %
		{1366, 728, false}, // portable 1366 × 768
		{1440, 900, true},  // tout juste
		{2560, 1400, true}, // grand écran
		{1440, 899, false}, // un pixel de moins
	}
	for _, c := range cases {
		if got := fits(1440, 900, c.areaW, c.areaH); got != c.want {
			t.Errorf("zone %d × %d : %v, attendu %v", c.areaW, c.areaH, got, c.want)
		}
	}
}

// workArea interroge Windows : la taille rendue doit être plausible.
func TestWorkArea(t *testing.T) {
	w, h, ok := workArea()
	if !ok {
		t.Skip("zone de travail indisponible (session sans bureau)")
	}
	if w < 320 || h < 200 || w > 20000 || h > 20000 {
		t.Errorf("zone de travail invraisemblable : %d × %d", w, h)
	}
	t.Logf("zone de travail : %d × %d, fenêtre %v", w, h, startState(1440, 900))
}
