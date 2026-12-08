package main

import (
	"encoding/xml"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackageVersion(t *testing.T) {
	good := map[string]string{"0.1.0": "0.1.0.0", "1.2.3": "1.2.3.0", "v2.0": "2.0.0.0", "3": "3.0.0.0", "1.2.3.0": "1.2.3.0", " 1.0.65535 ": "1.0.65535.0"}
	for in, want := range good {
		if got, err := packageVersion(in); err != nil || got != want {
			t.Errorf("%q → %q, %v ; attendu %q", in, got, err, want)
		}
	}
	// Le quatrième nombre appartient au Store ; pas de zéro en tête, pas de suffixe.
	for _, in := range []string{"", "1.2.3.4", "1.2.3.4.5", "1.02.3", "1.2.65536", "1.2.3-beta", "a.b.c", "-1.0.0"} {
		if got, err := packageVersion(in); err == nil {
			t.Errorf("%q accepté (%q)", in, got)
		}
	}
}

func TestCheckIdentity(t *testing.T) {
	ok := identity{Name: "12345Editeur.Lanterne", Publisher: "CN=1A2B3C4D-0000-4000-8000-ABCDEF012345", PublisherName: "Une personne", DisplayName: "Lanterne"}
	if err := checkIdentity(ok); err != nil {
		t.Fatal(err)
	}
	if err := checkIdentity(identity{Name: testName, Publisher: testPublisher, PublisherName: testPublisherName, DisplayName: "Lanterne"}); err != nil {
		t.Fatalf("l'identité d'essai est refusée : %v", err)
	}
	bad := []identity{
		{Name: "ab", Publisher: ok.Publisher, PublisherName: "x", DisplayName: "x"},
		{Name: "Nom avec espace", Publisher: ok.Publisher, PublisherName: "x", DisplayName: "x"},
		{Name: ok.Name, Publisher: "Une personne", PublisherName: "x", DisplayName: "x"},
		{Name: ok.Name, Publisher: ok.Publisher, PublisherName: " ", DisplayName: "x"},
		{Name: ok.Name, Publisher: ok.Publisher, PublisherName: "x"},
	}
	for _, id := range bad {
		if checkIdentity(id) == nil {
			t.Errorf("accepté : %+v", id)
		}
	}
}

func TestSpans(t *testing.T) {
	for _, c := range [][2]int{{1024, 16}, {1024, 55}, {1024, 744}, {512, 188}, {600, 600}, {100, 3}} {
		for i, parts := range spans(c[0], c[1]) {
			var sum float64
			for _, p := range parts {
				if p.index < 0 || p.index >= c[0] || p.weight <= 0 {
					t.Fatalf("%d→%d, point %d : part invalide %+v", c[0], c[1], i, p)
				}
				sum += p.weight
			}
			if math.Abs(sum-1) > 1e-9 {
				t.Fatalf("%d→%d, point %d : les parts font %v au lieu de 1", c[0], c[1], i, sum)
			}
		}
	}
}

// Un disque orange sur fond transparent : après réduction, le bord doit
// rester orange (plus ou moins opaque), sans virer au sombre.
func TestShrinkKeepsEdgeColour(t *testing.T) {
	const n = 512
	src := image.NewNRGBA(image.Rect(0, 0, n, n))
	orange := color.NRGBA{R: 244, G: 166, B: 35, A: 255}
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			dx, dy := float64(x)-n/2+0.5, float64(y)-n/2+0.5
			if dx*dx+dy*dy < 200*200 {
				src.SetNRGBA(x, y, orange)
			}
		}
	}
	for _, side := range []int{16, 24, 55, 256} {
		dst := shrink(src, side)
		var opaque, partial int
		for i := 0; i < len(dst.Pix); i += 4 {
			r, g, b, a := dst.Pix[i], dst.Pix[i+1], dst.Pix[i+2], dst.Pix[i+3]
			if a == 0 {
				continue
			}
			if a == 255 {
				opaque++
			} else {
				partial++
			}
			if absDiff(r, orange.R) > 1 || absDiff(g, orange.G) > 1 || absDiff(b, orange.B) > 1 {
				t.Fatalf("taille %d : couleur dénaturée (%d,%d,%d,%d)", side, r, g, b, a)
			}
		}
		if opaque == 0 || partial == 0 {
			t.Errorf("taille %d : %d points pleins, %d points de bord", side, opaque, partial)
		}
		// La surface du disque est conservée : π·200² sur 512².
		var alpha float64
		for i := 3; i < len(dst.Pix); i += 4 {
			alpha += float64(dst.Pix[i]) / 255
		}
		want := math.Pi * 200 * 200 / (n * n) * float64(side*side)
		if math.Abs(alpha-want) > want*0.02+1 {
			t.Errorf("taille %d : surface %.1f, attendu %.1f", side, alpha, want)
		}
	}
}

func absDiff(a, b uint8) int {
	if a > b {
		return int(a - b)
	}
	return int(b - a)
}

type manifestXML struct {
	Identity struct {
		Name      string `xml:"Name,attr"`
		Publisher string `xml:"Publisher,attr"`
		Version   string `xml:"Version,attr"`
		Arch      string `xml:"ProcessorArchitecture,attr"`
	} `xml:"Identity"`
	Properties struct {
		DisplayName          string
		PublisherDisplayName string
		Logo                 string
	}
	Applications struct {
		Application struct {
			Executable     string `xml:"Executable,attr"`
			VisualElements struct {
				DisplayName string `xml:"DisplayName,attr"`
				Square150   string `xml:"Square150x150Logo,attr"`
				Square44    string `xml:"Square44x44Logo,attr"`
				Tile        struct {
					Wide  string `xml:"Wide310x150Logo,attr"`
					Small string `xml:"Square71x71Logo,attr"`
					Large string `xml:"Square310x310Logo,attr"`
				} `xml:"DefaultTile"`
			} `xml:"VisualElements"`
			Extensions struct {
				Extension []struct {
					Category string `xml:"Category,attr"`
				} `xml:"Extension"`
			}
		}
	}
	// Extensions du paquet lui-même (et non de l'application).
	Extensions struct {
		Extension []struct {
			Category string `xml:"Category,attr"`
			Firewall struct {
				Executable string `xml:"Executable,attr"`
				Rule       []struct {
					Direction string `xml:"Direction,attr"`
					Protocol  string `xml:"IPProtocol,attr"`
					Profile   string `xml:"Profile,attr"`
				} `xml:"Rule"`
			} `xml:"FirewallRules"`
		} `xml:"Extension"`
	}
}

// Prépare un paquet complet à partir des vrais fichiers du dépôt (icône,
// licences, wails.json) et de faux exécutables.
func TestRun(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Lanterne-amd64.exe", "Lanterne-arm64.exe"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("MZ "+name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(tmp, "msix")
	want := identity{Name: "12345Editeur.Lanterne", Publisher: "CN=1A2B3C4D-0000-4000-8000-ABCDEF012345", PublisherName: "Dupont & Fils <essai>", DisplayName: "Lanterne \"réseau\""}
	id, err := run(out, bin, "x64, arm64", filepath.Join("build", "appicon.png"), want)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(id.Version, ".0") || strings.Count(id.Version, ".") != 3 {
		t.Errorf("version du paquet : %q", id.Version)
	}

	for arch, suffix := range archs {
		dir := filepath.Join(out, arch)
		data, err := os.ReadFile(filepath.Join(dir, "AppxManifest.xml"))
		if err != nil {
			t.Fatal(err)
		}
		var m manifestXML
		if err := xml.Unmarshal(data, &m); err != nil {
			t.Fatalf("%s : manifeste illisible : %v", arch, err)
		}
		if m.Identity.Name != want.Name || m.Identity.Publisher != want.Publisher || m.Identity.Version != id.Version || m.Identity.Arch != arch {
			t.Errorf("%s : identité %+v", arch, m.Identity)
		}
		// L'esperluette et les chevrons du nom d'éditeur survivent à l'aller-retour.
		if m.Properties.PublisherDisplayName != want.PublisherName {
			t.Errorf("%s : éditeur affiché %q", arch, m.Properties.PublisherDisplayName)
		}
		app := m.Applications.Application
		if m.Properties.DisplayName != want.DisplayName || app.VisualElements.DisplayName != want.DisplayName {
			t.Errorf("%s : nom affiché %q et %q", arch, m.Properties.DisplayName, app.VisualElements.DisplayName)
		}
		if app.Executable != "Lanterne.exe" {
			t.Errorf("%s : exécutable %q", arch, app.Executable)
		}
		exe, _ := os.ReadFile(filepath.Join(dir, "Lanterne.exe"))
		if string(exe) != "MZ Lanterne-"+suffix+".exe" {
			t.Errorf("%s : mauvais exécutable copié (%q)", arch, exe)
		}

		// Chaque image nommée par le manifeste existe à l'échelle 100 %, à la bonne taille.
		sizes := map[string][2]int{}
		for _, l := range logos {
			sizes[`Assets\`+l.name+".png"] = [2]int{l.w, l.h}
		}
		tile := app.VisualElements.Tile
		for _, ref := range []string{m.Properties.Logo, app.VisualElements.Square150, app.VisualElements.Square44, tile.Wide, tile.Small, tile.Large} {
			size, known := sizes[ref]
			if !known {
				t.Errorf("%s : le manifeste nomme %q, que l'outil ne fabrique pas", arch, ref)
				continue
			}
			file := strings.TrimSuffix(strings.ReplaceAll(ref, `\`, "/"), ".png") + ".scale-100.png"
			w, h := pngSize(t, filepath.Join(dir, filepath.FromSlash(file)))
			if w != size[0] || h != size[1] {
				t.Errorf("%s : %s fait %d × %d, attendu %d × %d", arch, file, w, h, size[0], size[1])
			}
		}
		if w, h := pngSize(t, filepath.Join(dir, "Assets", "Square44x44Logo.targetsize-24_altform-unplated.png")); w != 24 || h != 24 {
			t.Errorf("%s : icône de 24 points : %d × %d", arch, w, h)
		}
		if w, h := pngSize(t, filepath.Join(dir, "Assets", "Wide310x150Logo.scale-400.png")); w != 1240 || h != 600 {
			t.Errorf("%s : grande vignette large : %d × %d", arch, w, h)
		}
		images, _ := filepath.Glob(filepath.Join(dir, "Assets", "*.png"))
		if n := len(logos)*len(scales) + 3*len(targetSizes); len(images) != n {
			t.Errorf("%s : %d images, attendu %d", arch, len(images), n)
		}

		// La règle de pare-feu : de l'UDP entrant, rien d'autre. Elle se
		// déclare au niveau du paquet : MakeAppx refuse le manifeste si elle
		// figure parmi les extensions de l'application.
		for _, ext := range app.Extensions.Extension {
			if ext.Category == "windows.firewallRules" {
				t.Errorf("%s : règle de pare-feu déclarée dans l'application", arch)
			}
		}
		var rules int
		for _, ext := range m.Extensions.Extension {
			if ext.Category != "windows.firewallRules" {
				continue
			}
			if ext.Firewall.Executable != app.Executable {
				t.Errorf("%s : la règle de pare-feu vise %q", arch, ext.Firewall.Executable)
			}
			for _, r := range ext.Firewall.Rule {
				rules++
				if r.Direction != "in" || r.Protocol != "UDP" {
					t.Errorf("%s : règle inattendue %+v", arch, r)
				}
			}
		}
		if rules != 1 {
			t.Errorf("%s : %d règle(s) de pare-feu", arch, rules)
		}

		// Les licences accompagnent le paquet, sans point superflu dans leur nom.
		notices, _ := os.ReadDir(filepath.Join(dir, "Licences"))
		if len(notices) < 3 {
			t.Errorf("%s : %d fichier(s) de licence", arch, len(notices))
		}
		for _, n := range notices {
			if strings.Count(n.Name(), ".") != 1 {
				t.Errorf("%s : %q serait mal lu par MakePri", arch, n.Name())
			}
		}
	}

	if _, err := run(out, bin, "x86", filepath.Join("build", "appicon.png"), want); err == nil {
		t.Error("architecture x86 acceptée")
	}
	if _, err := run(out, filepath.Join(tmp, "vide"), "x64", filepath.Join("build", "appicon.png"), want); err == nil {
		t.Error("exécutable absent accepté")
	}
}

func pngSize(t *testing.T, path string) (int, int) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cfg, err := png.DecodeConfig(f)
	if err != nil {
		t.Fatalf("%s : %v", path, err)
	}
	return cfg.Width, cfg.Height
}

const sampleConfig = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<resources targetOsVersion="10.0.0" majorVersion="1">
	<packaging>
		<autoResourcePackage qualifier="Language"/>
		<autoResourcePackage qualifier="Scale"/>
	</packaging>
	<index root="\" startIndexAt="\">
		<default>
			<qualifier name="Language" value="fr-FR"/>
		</default>
	</index>
</resources>
`

func TestPack(t *testing.T) {
	out := t.TempDir()
	for _, arch := range []string{"x64", "arm64"} {
		if err := os.MkdirAll(filepath.Join(out, arch), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sdk := filepath.Join("C:", "sdk")
	var calls []string
	fake := func(name string, args ...string) error {
		calls = append(calls, filepath.Base(name)+" "+args[0])
		if filepath.Dir(name) != sdk {
			t.Errorf("outil pris hors du SDK : %s", name)
		}
		arg := func(flag string) string {
			for i, a := range args {
				if a == flag && i+1 < len(args) {
					return args[i+1]
				}
			}
			t.Fatalf("%s %s : %s manque", filepath.Base(name), args[0], flag)
			return ""
		}
		switch filepath.Base(name) + " " + args[0] {
		case "makepri.exe createconfig":
			return os.WriteFile(arg("/cf"), []byte(sampleConfig), 0o644)
		case "makepri.exe new":
			cfg, err := os.ReadFile(arg("/cf"))
			if err != nil {
				return err
			}
			if strings.Contains(string(cfg), "packaging") || !strings.Contains(string(cfg), `<index root="\"`) {
				t.Errorf("configuration passée à makepri :\n%s", cfg)
			}
			if filepath.Dir(arg("/of")) != arg("/pr") || filepath.Dir(arg("/mn")) != arg("/pr") {
				t.Errorf("makepri new : index ou manifeste hors du dossier du paquet : %v", args)
			}
			return os.WriteFile(arg("/of"), []byte("pri"), 0o644)
		case "makeappx.exe pack":
			if _, err := os.Stat(filepath.Join(arg("/d"), "resources.pri")); err != nil {
				t.Errorf("makeappx pack lancé avant makepri : %v", err)
			}
			return os.WriteFile(arg("/p"), []byte("msix"), 0o644)
		case "makeappx.exe bundle":
			entries, _ := os.ReadDir(arg("/d"))
			if len(entries) != 2 {
				t.Errorf("le dossier à réunir contient %d fichier(s)", len(entries))
			}
			for _, e := range entries {
				if filepath.Ext(e.Name()) != ".msix" {
					t.Errorf("fichier étranger dans le dossier à réunir : %s", e.Name())
				}
			}
			if arg("/bv") != "1.2.3.0" {
				t.Errorf("version du lot : %s", arg("/bv"))
			}
			return os.WriteFile(arg("/p"), []byte("bundle"), 0o644)
		}
		t.Errorf("appel inattendu : %s %v", name, args)
		return nil
	}
	bundle, err := pack(out, []string{"x64", "arm64"}, "1.2.3.0", sdk, fake)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(bundle) != "Lanterne_1.2.3.0.msixbundle" {
		t.Errorf("lot : %s", bundle)
	}
	if _, err := os.Stat(bundle); err != nil {
		t.Error(err)
	}
	want := "makepri.exe createconfig, makepri.exe new, makeappx.exe pack, makepri.exe createconfig, makepri.exe new, makeappx.exe pack, makeappx.exe bundle"
	if got := strings.Join(calls, ", "); got != want {
		t.Errorf("suite d'appels :\n%s\nattendu :\n%s", got, want)
	}
}

func TestFindSDK(t *testing.T) {
	root := t.TempDir()
	touch := func(parts ...string) {
		path := filepath.Join(append([]string{root}, parts...)...)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := findSDK([]string{root, filepath.Join(root, "absent")}); err == nil {
		t.Error("SDK trouvé dans un dossier vide")
	}
	for _, tool := range []string{"makeappx.exe", "makepri.exe"} {
		touch("10.0.9999.0", "x64", tool)  // plus ancien, malgré l'ordre alphabétique
		touch("10.0.22621.0", "x64", tool) // le bon
		touch("10.0.22621.0", "arm64", tool)
		touch("x64", tool) // pas un dossier de version
	}
	touch("10.0.26100.0", "x64", "makeappx.exe") // incomplet : makepri manque
	got, err := findSDK([]string{root})
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(root, "10.0.22621.0", "x64"); got != want {
		t.Errorf("SDK retenu : %s, attendu %s", got, want)
	}
}
