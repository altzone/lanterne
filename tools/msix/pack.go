package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// runner lance un outil et rend son erreur : remplacé dans les tests.
type runner func(name string, args ...string) error

func execRunner(name string, args ...string) error {
	fmt.Println(">", filepath.Base(name), strings.Join(args, " "))
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s : %w", filepath.Base(name), err)
	}
	return nil
}

func packAndRegister(out string, archList []string, version, sdk string, doPack, doRegister bool) error {
	if runtime.GOOS != "windows" {
		return errors.New("-pack et -register demandent Windows et son SDK ; les dossiers préparés ci-dessus peuvent y être copiés")
	}
	if sdk == "" {
		var err error
		if sdk, err = findSDK(sdkRoots()); err != nil {
			return err
		}
	}
	host := "x64"
	if runtime.GOARCH == "arm64" {
		host = "arm64"
	}
	if doPack {
		bundle, err := pack(out, archList, version, sdk, execRunner)
		if err != nil {
			return err
		}
		fmt.Println("Paquet à envoyer au Partner Center :", bundle)
	} else if err := makePri(out, host, sdk, execRunner); err != nil {
		return err
	}
	if doRegister {
		return register(filepath.Join(out, host, "AppxManifest.xml"), execRunner)
	}
	return nil
}

// pack fabrique un .msix par architecture, puis le .msixbundle qui les
// réunit : c'est ce dernier que le Store attend. Aucun n'est signé, le Store
// s'en charge.
func pack(out string, archList []string, version, sdk string, run runner) (string, error) {
	makeappx := filepath.Join(sdk, "makeappx.exe")
	packages := filepath.Join(out, "paquets")
	if err := os.RemoveAll(packages); err != nil {
		return "", err
	}
	if err := os.MkdirAll(packages, 0o755); err != nil {
		return "", err
	}
	for _, arch := range archList {
		if err := makePri(out, arch, sdk, run); err != nil {
			return "", err
		}
		msix := filepath.Join(packages, fmt.Sprintf("Lanterne_%s_%s.msix", version, arch))
		if err := run(makeappx, "pack", "/d", filepath.Join(out, arch), "/p", msix, "/o"); err != nil {
			return "", err
		}
	}
	bundle := filepath.Join(out, fmt.Sprintf("Lanterne_%s.msixbundle", version))
	if err := run(makeappx, "bundle", "/d", packages, "/p", bundle, "/bv", version, "/o"); err != nil {
		return "", err
	}
	return bundle, nil
}

var packagingBlock = regexp.MustCompile(`(?s)[ \t]*<packaging>.*?</packaging>[ \t]*\r?\n?`)

// makePri fabrique resources.pri, l'index qui dit à Windows quelle image
// prendre selon l'échelle de l'écran et la taille demandée. Sans lui, les
// images nommées « .scale-200 » ou « .targetsize-24 » ne sont pas trouvées.
func makePri(out, arch, sdk string, run runner) error {
	makepri := filepath.Join(sdk, "makepri.exe")
	layout := filepath.Join(out, arch)
	config := filepath.Join(out, "priconfig-"+arch+".xml")
	if err := run(makepri, "createconfig", "/cf", config, "/dq", "fr-FR", "/o"); err != nil {
		return err
	}
	// La configuration par défaut répartit les ressources en plusieurs
	// fichiers, par langue et par échelle, pour des paquets de ressources
	// séparés. Lanterne n'a qu'un paquet par architecture : tout va dans
	// un seul index.
	data, err := os.ReadFile(config)
	if err != nil {
		return err
	}
	if stripped := packagingBlock.ReplaceAll(data, nil); len(stripped) != len(data) {
		if err := os.WriteFile(config, stripped, 0o644); err != nil {
			return err
		}
	}
	pri := filepath.Join(layout, "resources.pri")
	if err := os.Remove(pri); err != nil && !os.IsNotExist(err) {
		return err
	}
	return run(makepri, "new", "/pr", layout, "/cf", config, "/mn", filepath.Join(layout, "AppxManifest.xml"), "/of", pri, "/o")
}

// register installe le dossier préparé tel quel, sans paquet ni signature :
// Windows l'accepte en mode développeur. C'est l'essai le plus proche de ce
// que fera le Store (identité de paquet, règle de pare-feu, dossiers
// redirigés).
func register(manifest string, run runner) error {
	abs, err := filepath.Abs(manifest)
	if err != nil {
		return err
	}
	script := "Add-AppxPackage -Register '" + strings.ReplaceAll(abs, "'", "''") + "' -ForceApplicationShutdown"
	if err := run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script); err != nil {
		return fmt.Errorf("%w\nL'installation sans signature demande le mode développeur : Paramètres → Système → Espace développeurs", err)
	}
	fmt.Println("Lanterne (paquet d'essai) est installé : il apparaît dans le menu Démarrer.")
	fmt.Println("Pour le retirer : Get-AppxPackage *Lanterne* | Remove-AppxPackage")
	return nil
}

// ---------------------------------------------------------------------------
// SDK Windows

func sdkRoots() []string {
	var roots []string
	for _, key := range []string{"ProgramFiles(x86)", "ProgramFiles"} {
		if dir := os.Getenv(key); dir != "" {
			roots = append(roots, filepath.Join(dir, "Windows Kits", "10", "bin"))
		}
	}
	return roots
}

// findSDK rend le dossier d'outils du SDK le plus récent qui contient
// makeappx.exe et makepri.exe. Les outils x64 sont préférés : ils tournent
// aussi, émulés, sur ARM64, et tous les SDK n'ont pas de version ARM.
func findSDK(roots []string) (string, error) {
	type candidate struct {
		version []int
		dir     string
	}
	var found []candidate
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			version := parseVersion(e.Name())
			if !e.IsDir() || version == nil {
				continue
			}
			for _, arch := range []string{"x64", "x86", "arm64"} {
				dir := filepath.Join(root, e.Name(), arch)
				if isFile(filepath.Join(dir, "makeappx.exe")) && isFile(filepath.Join(dir, "makepri.exe")) {
					found = append(found, candidate{version, dir})
					break
				}
			}
		}
	}
	if len(found) == 0 {
		return "", errors.New("SDK Windows introuvable (makeappx.exe, makepri.exe) : l'installer avec « winget install Microsoft.WindowsSDK.10.0.26100 », ou passer -sdk <dossier>")
	}
	sort.SliceStable(found, func(i, j int) bool { return lessVersion(found[j].version, found[i].version) })
	return found[0].dir, nil
}

func isFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// parseVersion lit « 10.0.26100.0 » ; nil si ce n'est pas une version.
func parseVersion(s string) []int {
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return nil
	}
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil
		}
		out[i] = n
	}
	return out
}

func lessVersion(a, b []int) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}
