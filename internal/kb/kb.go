// Package kb est la base de connaissances de Lanterne : ce qui permet de
// passer d'un indice (constructeur de la carte réseau, nom d'hôte, service
// annoncé, bannière) à une conclusion (type d'appareil, marque, modèle).
//
// Elle réunit quatre couches :
//
//   - data/vendors.tsv : constructeurs du registre IEEE et type d'appareil
//     que porte le plus souvent une de leurs adresses ;
//   - data/rules.json et data/homeassistant.json.gz : règles croisant
//     plusieurs signaux (nom d'hôte et préfixe MAC, service Bonjour, UPnP) ;
//   - data/recog.json.gz : empreintes de bannières tirées de Rapid7 Recog ;
//   - les règles apprises des corrections de l'utilisateur (fichier local,
//     voir local.go).
//
// Les fichiers de data/ sont de simples données : en ajouter ou en corriger
// une ligne ne demande pas de toucher au code. Voir docs/connaissances.md.
package kb

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"io"
	"strings"
	"sync"

	"github.com/altzone/lanterne/internal/model"
)

//go:embed data/vendors.tsv
var vendorsData []byte

//go:embed data/rules.json
var rulesData []byte

//go:embed data/homeassistant.json.gz
var haData []byte

//go:embed data/recog.json.gz
var recogData []byte

// Familles d'indices produites par la base (voir classify).
const (
	FamilyVendor  = "vendor"  // constructeur de la carte réseau
	FamilyRule    = "kb"      // règle croisant plusieurs signaux
	FamilyRecog   = "recog"   // empreinte de bannière
	FamilyLearned = "learned" // règle apprise d'une correction de l'utilisateur
)

// Hint est une conclusion tirée de la base pour un appareil.
type Hint struct {
	Type   string // code model.Type*, ou "" si l'indice ne dit rien du type
	Score  int    // 0-100
	Family string // code Family*
	Detail string // texte affiché parmi les raisons
	Vendor string // marque, si l'indice la donne
	Model  string
	OS     string
}

// Source décrit l'origine d'une partie de la base.
type Source struct {
	Name     string `json:"name"`
	Licence  string `json:"licence"`
	Revision string `json:"revision,omitempty"`
	Count    int    `json:"count"`
}

// Stats résume le contenu de la base (affiché dans les réglages).
type Stats struct {
	Vendors int      `json:"vendors"` // constructeurs classés
	Rules   int      `json:"rules"`   // règles multi-signaux
	Recog   int      `json:"recog"`   // empreintes de bannières
	Learned int      `json:"learned"` // règles apprises localement
	Sources []Source `json:"sources"`
}

type database struct {
	vendors *vendorTable
	rules   []*Rule
	recog   map[string]*recogSet
	sources []Source
	nRecog  int
}

var (
	loadOnce sync.Once
	db       *database
)

// base charge la base embarquée (une seule fois). Une partie illisible est
// ignorée : la base reste utilisable avec les autres.
func base() *database {
	loadOnce.Do(func() {
		d := &database{recog: map[string]*recogSet{}}
		d.vendors = parseVendors(vendorsData)
		d.sources = append(d.sources, Source{Name: "Lanterne — constructeurs", Licence: "MIT", Count: d.vendors.count()})

		var own rulesFile
		if err := json.Unmarshal(rulesData, &own); err == nil {
			n := d.addRules(own.Rules)
			d.sources = append(d.sources, Source{Name: "Lanterne — règles", Licence: "MIT", Count: n})
		}
		var ha rulesFile
		if err := gunzipJSON(haData, &ha); err == nil {
			n := d.addRules(ha.Rules)
			d.sources = append(d.sources, Source{Name: "Home Assistant", Licence: "Apache 2.0", Revision: ha.Revision, Count: n})
		}
		var rf recogFile
		if err := gunzipJSON(recogData, &rf); err == nil {
			for name, fps := range rf.Sets {
				d.recog[name] = &recogSet{fps: fps}
				d.nRecog += len(fps)
			}
			d.sources = append(d.sources, Source{Name: "Rapid7 Recog", Licence: "BSD 2-Clause", Revision: rf.Revision, Count: d.nRecog})
		}
		db = d
	})
	return db
}

func gunzipJSON(data []byte, v any) error {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// GetStats retourne le contenu de la base.
func GetStats() Stats {
	d := base()
	s := Stats{Vendors: d.vendors.count(), Rules: len(d.rules), Recog: d.nRecog, Learned: len(LocalRules())}
	s.Sources = append(s.Sources, d.sources...)
	return s
}

// Lookup retourne tout ce que la base déduit des signaux d'un appareil, hors
// constructeur (voir Vendor). model est le modèle connu de l'appareil, s'il
// y en a un.
func Lookup(d *model.Device, deviceModel string) []Hint {
	b := base()
	var out []Hint
	out = b.matchRules(d, out)
	out = b.matchRecog(d, out)
	out = matchLocal(d, deviceModel, out)
	return out
}

// Vendor retourne ce que la base sait d'un constructeur : registrant est la
// raison sociale du registre IEEE (« Chengdu Meross Technology Co., Ltd. »)
// ou, à défaut, un nom de marque.
func Vendor(registrant string) (VendorInfo, bool) {
	return base().vendors.lookup(registrant)
}

// normalize réduit un nom à ses mots, en minuscules : la ponctuation et les
// différences d'écriture (« Co.,Ltd », « Co., Ltd. ») disparaissent.
func normalize(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return false
		case r < 0x80:
			return true
		}
		return false // lettres accentuées et autres écritures : gardées
	})
}
