package kb

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/safefile"
)

// Portée d'une règle apprise.
const (
	ScopeVendor = "vendor" // tous les appareils de ce constructeur
	ScopeModel  = "model"  // tous les appareils de ce modèle
)

// Score d'une règle apprise : elle pèse plus que les indices indirects, sans
// valoir la correction faite à la main sur une fiche précise.
const learnedScore = 90

// LocalRule est une règle apprise d'une correction de l'utilisateur :
// « tous les appareils Meross sont des objets connectés ».
type LocalRule struct {
	ID      string    `json:"id"`
	Scope   string    `json:"scope"`           // code Scope*
	Value   string    `json:"value"`           // raison sociale IEEE, ou modèle
	Label   string    `json:"label,omitempty"` // texte affiché (« Meross »)
	Type    string    `json:"type"`
	Created time.Time `json:"created"`
}

type localFile struct {
	Version int         `json:"version"`
	Rules   []LocalRule `json:"rules"`
}

var (
	localMu    sync.RWMutex
	localPath  string
	localRules []LocalRule
)

// OpenLocal charge les règles apprises depuis path (fichier absent : aucune
// règle). À appeler une fois au lancement. Un fichier illisible est mis de
// côté et la version précédente reprise : le résultat dit ce qu'il en est.
func OpenLocal(path string) safefile.Outcome {
	localMu.Lock()
	defer localMu.Unlock()
	localPath, localRules = path, nil
	if path == "" {
		return safefile.Missing
	}
	return safefile.Read(path, func(data []byte) error {
		var f localFile
		if err := json.Unmarshal(data, &f); err != nil {
			return err
		}
		var rules []LocalRule
		for _, r := range f.Rules {
			if validLocal(r) {
				rules = append(rules, r)
			}
		}
		localRules = rules
		return nil
	})
}

func validLocal(r LocalRule) bool {
	return (r.Scope == ScopeVendor || r.Scope == ScopeModel) && strings.TrimSpace(r.Value) != "" && validType(r.Type) && r.ID != ""
}

// LocalRules retourne les règles apprises, de la plus récente à la plus
// ancienne.
func LocalRules() []LocalRule {
	localMu.RLock()
	defer localMu.RUnlock()
	out := append([]LocalRule(nil), localRules...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

func localKey(scope, value string) string {
	return scope + ":" + strings.Join(normalize(value), " ")
}

// Learn enregistre une règle ; une règle de même portée et de même valeur
// est remplacée.
func Learn(scope, value, label, typ string) (LocalRule, error) {
	value = strings.TrimSpace(value)
	sum := sha1.Sum([]byte(localKey(scope, value)))
	r := LocalRule{
		ID:      hex.EncodeToString(sum[:6]),
		Scope:   scope,
		Value:   value,
		Label:   strings.TrimSpace(label),
		Type:    typ,
		Created: time.Now().UTC().Truncate(time.Second),
	}
	if !validLocal(r) || len(normalize(value)) == 0 {
		return LocalRule{}, errors.New("règle incomplète")
	}
	localMu.Lock()
	defer localMu.Unlock()
	kept := localRules[:0:0]
	for _, old := range localRules {
		if old.ID != r.ID {
			kept = append(kept, old)
		}
	}
	localRules = append(kept, r)
	return r, saveLocal()
}

// Forget supprime une règle apprise.
func Forget(id string) error {
	localMu.Lock()
	defer localMu.Unlock()
	kept := localRules[:0:0]
	for _, old := range localRules {
		if old.ID != id {
			kept = append(kept, old)
		}
	}
	if len(kept) == len(localRules) {
		return nil
	}
	localRules = kept
	return saveLocal()
}

// ResetLocal oublie toutes les règles apprises et efface leur fichier, copie
// de secours comprise.
func ResetLocal() error {
	localMu.Lock()
	defer localMu.Unlock()
	localRules = nil
	if localPath == "" {
		return nil
	}
	return safefile.Remove(localPath)
}

// saveLocal écrit le fichier (verrou tenu). Sans chemin, les règles ne
// vivent que le temps du programme.
func saveLocal() error {
	if localPath == "" {
		return nil
	}
	data, err := json.MarshalIndent(localFile{Version: 1, Rules: localRules}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(localPath), 0o755); err != nil {
		return err
	}
	return safefile.Write(localPath, data, 0o644)
}

func matchLocal(d *model.Device, deviceModel string, out []Hint) []Hint {
	localMu.RLock()
	defer localMu.RUnlock()
	if len(localRules) == 0 {
		return out
	}
	vendor, mdl := "", ""
	if d.MACInfo != nil && d.MACInfo.Vendor != "" {
		vendor = localKey(ScopeVendor, d.MACInfo.Vendor)
	}
	if deviceModel != "" {
		mdl = localKey(ScopeModel, deviceModel)
	}
	for _, r := range localRules {
		key := localKey(r.Scope, r.Value)
		if (r.Scope == ScopeVendor && key == vendor) || (r.Scope == ScopeModel && key == mdl) {
			label := r.Label
			if label == "" {
				label = r.Value
			}
			out = append(out, Hint{Type: r.Type, Score: learnedScore, Family: FamilyLearned, Detail: label})
		}
	}
	return out
}
