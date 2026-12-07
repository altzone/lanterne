package app

import (
	"errors"
	"path/filepath"

	"github.com/altzone/lanterne/internal/classify"
	"github.com/altzone/lanterne/internal/kb"
	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/safefile"
)

// Knowledge décrit la base de connaissances : son contenu et les règles
// apprises des corrections de l'utilisateur.
type Knowledge struct {
	Stats   kb.Stats       `json:"stats"`
	Learned []kb.LocalRule `json:"learned"`
}

// openKnowledge charge les règles apprises, rangées avec les autres données
// de l'application, et signale un fichier illisible.
func openKnowledge(dataDir string) []model.DataProblem {
	const name = "connaissances.json"
	switch kb.OpenLocal(filepath.Join(dataDir, name)) {
	case safefile.Restored:
		return []model.DataProblem{{File: name, Restored: true}}
	case safefile.Lost:
		return []model.DataProblem{{File: name}}
	}
	return nil
}

func knowledge() Knowledge {
	k := Knowledge{Stats: kb.GetStats(), Learned: kb.LocalRules()}
	if k.Learned == nil {
		k.Learned = []kb.LocalRule{}
	}
	return k
}

// GetKnowledge retourne l'état de la base de connaissances.
func (a *App) GetKnowledge() Knowledge { return knowledge() }

func (a *App) deviceByKey(key string) (model.Device, error) {
	for _, d := range a.engine.Devices() {
		if d.Key == key {
			return d, nil
		}
	}
	return model.Device{}, errors.New("appareil introuvable")
}

// LearnDeviceType généralise une correction : tous les appareils du même
// constructeur (scope "vendor") ou du même modèle (scope "model") que
// l'appareil désigné seront désormais du type donné.
func (a *App) LearnDeviceType(key, scope, typ string) (Knowledge, error) {
	d, err := a.deviceByKey(key)
	if err != nil {
		return knowledge(), err
	}
	var value, label string
	switch scope {
	case kb.ScopeVendor:
		if d.MACInfo == nil || d.MACInfo.Kind != model.MACUniversal || d.MACInfo.Vendor == "" {
			return knowledge(), errors.New("le constructeur de cet appareil n'est pas connu")
		}
		value, label = d.MACInfo.Vendor, d.Vendor
	case kb.ScopeModel:
		if d.Model == "" {
			return knowledge(), errors.New("le modèle de cet appareil n'est pas connu")
		}
		value, label = d.Model, d.Model
	default:
		return knowledge(), errors.New("portée inconnue")
	}
	if _, err := kb.Learn(scope, value, label, typ); err != nil {
		return knowledge(), err
	}
	a.engine.RefreshAll()
	return knowledge(), nil
}

// ForgetKnowledge supprime une règle apprise.
func (a *App) ForgetKnowledge(id string) (Knowledge, error) {
	if err := kb.Forget(id); err != nil {
		return knowledge(), err
	}
	a.engine.RefreshAll()
	return knowledge(), nil
}

// DeviceFingerprint retourne la fiche anonymisée d'un appareil, à joindre à
// une proposition d'ajout à la base de connaissances.
func (a *App) DeviceFingerprint(key string) (string, error) {
	d, err := a.deviceByKey(key)
	if err != nil {
		return "", err
	}
	// L'empreinte rapporte ce que Lanterne devine seul, à côté du type choisi.
	proposed := ""
	if d.Meta != nil && d.Meta.TypeOverride != "" {
		proposed = d.Meta.TypeOverride
		meta := *d.Meta
		meta.TypeOverride = ""
		d.Meta = &meta
		classify.Apply(&d)
	}
	return kb.FingerprintText(&d, Version, proposed), nil
}
