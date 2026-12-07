// Commande msix prépare le contenu du paquet Microsoft Store de Lanterne :
// pour chaque architecture, un dossier avec l'exécutable, le manifeste et les
// images de l'application à toutes les tailles que Windows demande.
//
// Cette préparation tourne partout. L'empaquetage lui-même (-pack) appelle
// MakePri et MakeAppx, qui viennent avec le SDK Windows : il ne se fait que
// sous Windows.
//
//	go run ./tools/msix -pack -name 12345Editeur.Lanterne -publisher "CN=…" -publisher-name "Mon nom"
//	go run ./tools/msix -register        (essai sur son propre poste, sans signature)
package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"image"
	"image/draw"
	"image/png"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/template"
)

//go:embed AppxManifest.xml
var manifestTemplate string

// Identité d'essai : elle permet d'installer le paquet sur son propre poste,
// pas de le publier.
const (
	testName          = "Lanterne.Essai"
	testPublisher     = "CN=Lanterne (essai)"
	testPublisherName = "Lanterne (essai)"
)

// Architectures : nom dans le manifeste → suffixe de l'exécutable construit.
var archs = map[string]string{"x64": "amd64", "arm64": "arm64"}

type identity struct {
	Name, Publisher, PublisherName, DisplayName, Version, Arch string
}

func main() {
	var (
		out           = flag.String("out", "build/msix", "dossier de sortie")
		bin           = flag.String("bin", "build/bin", "dossier des exécutables Lanterne-amd64.exe et Lanterne-arm64.exe")
		archList      = flag.String("arch", "x64,arm64", "architectures à préparer")
		icon          = flag.String("icon", "build/appicon.png", "icône source, carrée, d'au moins 512 points")
		name          = flag.String("name", env("LANTERNE_MSIX_NAME", testName), "Package/Identity/Name du Partner Center")
		publisher     = flag.String("publisher", env("LANTERNE_MSIX_PUBLISHER", testPublisher), "Package/Identity/Publisher du Partner Center (CN=…)")
		publisherName = flag.String("publisher-name", env("LANTERNE_MSIX_PUBLISHER_NAME", testPublisherName), "Package/Properties/PublisherDisplayName du Partner Center")
		displayName   = flag.String("display-name", env("LANTERNE_MSIX_DISPLAY_NAME", "Lanterne"), "nom réservé pour le produit dans le Partner Center")
		version       = flag.String("version", "", "version du paquet (par défaut : celle de wails.json)")
		doPack        = flag.Bool("pack", false, "fabrique les .msix et le .msixbundle (Windows, SDK requis)")
		doRegister    = flag.Bool("register", false, "installe le paquet sur ce poste sans le signer (Windows en mode développeur, SDK requis)")
		sdk           = flag.String("sdk", "", "dossier de makeappx.exe et makepri.exe (par défaut : le SDK Windows le plus récent)")
	)
	flag.Parse()
	id, err := run(*out, *bin, *archList, *icon, identity{Name: *name, Publisher: *publisher, PublisherName: *publisherName, DisplayName: *displayName, Version: *version})
	if err == nil && (*doPack || *doRegister) {
		err = packAndRegister(*out, splitArchs(*archList), id.Version, *sdk, *doPack, *doRegister)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "msix :", err)
		os.Exit(1)
	}
}

func splitArchs(list string) []string {
	var out []string
	for _, a := range strings.Split(list, ",") {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// run prépare un dossier par architecture et rend l'identité retenue, version
// complétée.
func run(out, bin, archList, iconPath string, id identity) (identity, error) {
	if id.Version == "" {
		v, err := wailsVersion("wails.json")
		if err != nil {
			return id, fmt.Errorf("version introuvable (lancer depuis la racine du dépôt, ou passer -version) : %w", err)
		}
		id.Version = v
	}
	quad, err := packageVersion(id.Version)
	if err != nil {
		return id, err
	}
	id.Version = quad
	if err := checkIdentity(id); err != nil {
		return id, err
	}
	// Tout ce qui peut manquer est vérifié avant de fabriquer les images.
	exes := map[string]string{}
	for _, arch := range splitArchs(archList) {
		suffix, ok := archs[arch]
		if !ok {
			return id, fmt.Errorf("architecture inconnue : %q (x64 ou arm64)", arch)
		}
		exe := filepath.Join(bin, "Lanterne-"+suffix+".exe")
		if _, err := os.Stat(exe); err != nil {
			return id, fmt.Errorf("%s est absent : construire d'abord avec « wails build -platform windows/amd64,windows/arm64 -skipbindings -s »", exe)
		}
		exes[arch] = exe
	}
	if len(exes) == 0 {
		return id, errors.New("aucune architecture demandée")
	}
	src, err := loadIcon(iconPath)
	if err != nil {
		return id, err
	}
	tmpl, err := template.New("manifest").Parse(manifestTemplate)
	if err != nil {
		return id, err
	}
	images, err := encode(assets(src))
	if err != nil {
		return id, err
	}

	for _, arch := range splitArchs(archList) {
		exe := exes[arch]
		dir := filepath.Join(out, arch)
		if err := os.RemoveAll(dir); err != nil {
			return id, err
		}
		if err := os.MkdirAll(filepath.Join(dir, "Assets"), 0o755); err != nil {
			return id, err
		}
		if err := copyFile(exe, filepath.Join(dir, "Lanterne.exe")); err != nil {
			return id, err
		}
		for file, data := range images {
			if err := os.WriteFile(filepath.Join(dir, "Assets", file), data, 0o644); err != nil {
				return id, err
			}
		}
		if err := copyNotices(dir); err != nil {
			return id, err
		}
		layout := id
		layout.Arch = arch
		if err := writeManifest(tmpl, filepath.Join(dir, "AppxManifest.xml"), layout); err != nil {
			return id, err
		}
		fmt.Printf("%s : Lanterne.exe, AppxManifest.xml, %d images\n", dir, len(images))
	}

	fmt.Printf("Paquet %s, version %s, éditeur %s\n", id.Name, id.Version, id.Publisher)
	if id.Name == testName || id.Publisher == testPublisher {
		fmt.Println("Identité d'essai : bonne pour une installation locale, refusée par le Store (voir docs/microsoft-store.md).")
	}
	if strings.HasPrefix(id.Version, "0.") {
		fmt.Println("Attention : le Store refuse une version dont le premier nombre est 0. Publier à partir de 1.0.0.")
	}
	return id, nil
}

// ---------------------------------------------------------------------------
// Identité et version

var (
	nameRe = regexp.MustCompile(`^[A-Za-z0-9][-.A-Za-z0-9]{2,49}$`)
	// Nom distinctif X.500, tel que le Partner Center le donne : « CN=… ».
	publisherRe = regexp.MustCompile(`^(CN|L|O|OU|E|C|S|STREET|T|G|I|SN|DC|SERIALNUMBER|Description|PostalCode|POBox|Phone|X21Address|dnQualifier|(OID\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))+))=.+`)
)

func checkIdentity(id identity) error {
	if !nameRe.MatchString(id.Name) {
		return fmt.Errorf("nom de paquet invalide : %q (3 à 50 lettres, chiffres, points ou tirets)", id.Name)
	}
	if !publisherRe.MatchString(id.Publisher) || len(id.Publisher) > 8192 {
		return fmt.Errorf("éditeur invalide : %q (attendu : « CN=… », recopié du Partner Center)", id.Publisher)
	}
	if strings.TrimSpace(id.PublisherName) == "" || len(id.PublisherName) > 256 {
		return errors.New("nom d'éditeur affiché vide ou trop long")
	}
	if strings.TrimSpace(id.DisplayName) == "" || len(id.DisplayName) > 256 {
		return errors.New("nom affiché vide ou trop long")
	}
	return nil
}

// packageVersion transforme « 1.2.3 » en « 1.2.3.0 ». Le quatrième nombre
// appartient au Store : il doit rester à zéro.
func packageVersion(v string) (string, error) {
	parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(v), "v"), ".")
	if len(parts) == 4 && parts[3] == "0" {
		parts = parts[:3]
	}
	if len(parts) < 1 || len(parts) > 3 {
		return "", fmt.Errorf("version invalide : %q (attendu : 1.2.3)", v)
	}
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 65535 || strconv.Itoa(n) != p {
			return "", fmt.Errorf("version invalide : %q (trois nombres de 0 à 65535)", v)
		}
	}
	return strings.Join(parts, ".") + ".0", nil
}

func wailsVersion(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var cfg struct {
		Info struct {
			ProductVersion string `json:"productVersion"`
		} `json:"info"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return "", err
	}
	if cfg.Info.ProductVersion == "" {
		return "", errors.New("info.productVersion est vide dans wails.json")
	}
	return cfg.Info.ProductVersion, nil
}

func writeManifest(tmpl *template.Template, path string, id identity) error {
	// Les valeurs vont dans des attributs et du texte XML.
	esc := identity{
		Name:          html.EscapeString(id.Name),
		Publisher:     html.EscapeString(id.Publisher),
		PublisherName: html.EscapeString(id.PublisherName),
		DisplayName:   html.EscapeString(id.DisplayName),
		Version:       html.EscapeString(id.Version),
		Arch:          html.EscapeString(id.Arch),
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := tmpl.Execute(f, esc); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ---------------------------------------------------------------------------
// Fichiers joints

// copyNotices joint la licence et les mentions des composants tiers : leurs
// licences demandent qu'elles accompagnent toute distribution.
func copyNotices(dir string) error {
	dst := filepath.Join(dir, "Licences")
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	files := []string{"LICENSE", "THIRD_PARTY_NOTICES.md"}
	more, _ := filepath.Glob(filepath.Join("docs", "licences", "*"))
	for _, src := range append(files, more...) {
		if st, err := os.Stat(src); err != nil || st.IsDir() {
			if err != nil {
				return fmt.Errorf("%s est absent (lancer depuis la racine du dépôt)", src)
			}
			continue
		}
		// MakePri lit les points d'un nom de fichier comme des qualificatifs
		// de ressource (« .scale-200 ») : on n'en garde qu'un, celui de
		// l'extension.
		base := filepath.Base(src)
		ext := filepath.Ext(base)
		stem := strings.ReplaceAll(strings.TrimSuffix(base, ext), ".", "-")
		if ext == "" {
			ext = ".txt"
		}
		if err := copyFile(src, filepath.Join(dst, stem+ext)); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// ---------------------------------------------------------------------------
// Images

// Une image du manifeste : sa taille à l'échelle 100 % et la part du cadre
// qu'occupe l'icône (1 : tout le cadre ; moins : centrée, marge transparente).
type logo struct {
	name string
	w, h int
	fill float64
}

var logos = []logo{
	{"StoreLogo", 50, 50, 1},
	{"Square44x44Logo", 44, 44, 1},
	{"SmallTile", 71, 71, 0.8},
	{"Square150x150Logo", 150, 150, 0.6},
	{"Wide310x150Logo", 310, 150, 0.6},
	{"LargeTile", 310, 310, 0.6},
}

// Échelles d'affichage de Windows, en pourcentage.
var scales = []int{100, 125, 150, 200, 400}

// Tailles auxquelles Windows affiche l'icône dans la barre des tâches, le
// menu Démarrer, Alt+Tab et l'Explorateur.
var targetSizes = []int{16, 20, 24, 30, 32, 36, 40, 48, 60, 64, 72, 80, 96, 256}

// assets fabrique toutes les images du paquet à partir de l'icône. Les noms
// portent les qualificatifs que MakePri sait lire.
func assets(src *image.NRGBA) map[string]*image.NRGBA {
	out := map[string]*image.NRGBA{}
	for _, l := range logos {
		for _, s := range scales {
			w := int(math.Round(float64(l.w*s) / 100))
			h := int(math.Round(float64(l.h*s) / 100))
			out[fmt.Sprintf("%s.scale-%d.png", l.name, s)] = framed(src, w, h, l.fill)
		}
	}
	// L'icône porte son propre fond : la même image sert avec ou sans
	// plaque, sur thème clair comme sombre.
	for _, n := range targetSizes {
		img := framed(src, n, n, 1)
		for _, variant := range []string{"", "_altform-unplated", "_altform-lightunplated"} {
			out[fmt.Sprintf("Square44x44Logo.targetsize-%d%s.png", n, variant)] = img
		}
	}
	return out
}

func loadIcon(path string) (*image.NRGBA, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	img, err := png.Decode(f)
	if err != nil {
		return nil, fmt.Errorf("%s : %w", path, err)
	}
	b := img.Bounds()
	if b.Dx() != b.Dy() || b.Dx() < 512 {
		return nil, fmt.Errorf("%s : icône carrée d'au moins 512 points attendue, reçu %d × %d", path, b.Dx(), b.Dy())
	}
	src := image.NewNRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(src, src.Bounds(), img, b.Min, draw.Src)
	return src, nil
}

// framed rend un cadre transparent de w × h points avec l'icône au centre,
// occupant la part fill du plus petit côté.
func framed(src *image.NRGBA, w, h int, fill float64) *image.NRGBA {
	side := int(math.Round(float64(min(w, h)) * fill))
	side = max(1, min(side, min(w, h)))
	icon := shrink(src, side)
	if side == w && side == h {
		return icon
	}
	dst := image.NewNRGBA(image.Rect(0, 0, w, h))
	at := image.Pt((w-side)/2, (h-side)/2)
	draw.Draw(dst, image.Rectangle{Min: at, Max: at.Add(image.Pt(side, side))}, icon, image.Point{}, draw.Src)
	return dst
}

// span : part d'un point source qui tombe dans un point de destination.
type span struct {
	index  int
	weight float64
}

// spans découpe n points source en m points de destination : chaque point de
// destination est la moyenne, pondérée par la surface couverte, des points
// source qu'il recouvre.
func spans(n, m int) [][]span {
	ratio := float64(n) / float64(m)
	out := make([][]span, m)
	for i := range out {
		from, to := float64(i)*ratio, float64(i+1)*ratio
		for j := int(from); j < n && float64(j) < to; j++ {
			w := math.Min(to, float64(j+1)) - math.Max(from, float64(j))
			if w > 1e-9 {
				out[i] = append(out[i], span{j, w / ratio})
			}
		}
	}
	return out
}

// shrink réduit une image carrée à side points de côté par moyenne de
// surface. Les couleurs sont pondérées par leur opacité, sans quoi les bords
// transparents de l'icône baveraient en sombre.
func shrink(src *image.NRGBA, side int) *image.NRGBA {
	n := src.Bounds().Dx()
	dst := image.NewNRGBA(image.Rect(0, 0, side, side))
	if side == n {
		copy(dst.Pix, src.Pix)
		return dst
	}
	cols := spans(n, side)
	// Passe horizontale : n lignes de side points, couleurs prémultipliées.
	tmp := make([]float64, n*side*4)
	for y := 0; y < n; y++ {
		row := src.Pix[y*src.Stride:]
		for x, parts := range cols {
			var r, g, b, a float64
			for _, p := range parts {
				px := row[p.index*4 : p.index*4+4]
				alpha := float64(px[3]) * p.weight
				r += float64(px[0]) * alpha
				g += float64(px[1]) * alpha
				b += float64(px[2]) * alpha
				a += alpha
			}
			o := (y*side + x) * 4
			tmp[o], tmp[o+1], tmp[o+2], tmp[o+3] = r, g, b, a
		}
	}
	// Passe verticale.
	for y, parts := range cols {
		for x := 0; x < side; x++ {
			var r, g, b, a float64
			for _, p := range parts {
				o := (p.index*side + x) * 4
				r += tmp[o] * p.weight
				g += tmp[o+1] * p.weight
				b += tmp[o+2] * p.weight
				a += tmp[o+3] * p.weight
			}
			o := y*dst.Stride + x*4
			if a > 0 {
				dst.Pix[o] = clamp(r / a)
				dst.Pix[o+1] = clamp(g / a)
				dst.Pix[o+2] = clamp(b / a)
			}
			dst.Pix[o+3] = clamp(a)
		}
	}
	return dst
}

func clamp(v float64) uint8 {
	return uint8(math.Max(0, math.Min(255, math.Round(v))))
}

// encode rend chaque image en PNG, une fois pour toutes les architectures.
func encode(images map[string]*image.NRGBA) (map[string][]byte, error) {
	out := make(map[string][]byte, len(images))
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	for name, img := range images {
		var buf bytes.Buffer
		if err := enc.Encode(&buf, img); err != nil {
			return nil, fmt.Errorf("%s : %w", name, err)
		}
		out[name] = buf.Bytes()
	}
	return out, nil
}
