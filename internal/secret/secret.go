// Package secret protège les mots de passe enregistrés sur le disque. Sous
// Windows ils sont chiffrés par DPAPI ; sous macOS, par une clé gardée dans
// le trousseau de l'utilisateur. Dans les deux cas, seul le compte qui les a
// saisis peut les relire, et seulement sur ce poste.
package secret

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// prefixes : formes chiffrées connues, une par système (prefix, propre à
// chaque fichier de système, est celle de ce poste).
var prefixes = []string{"dpapi:", "keychain:"}

// ErrUnreadable : la forme enregistrée est chiffrée, mais ce compte ne peut
// pas la relire (autre compte, autre poste, ou clé du profil indisponible).
var ErrUnreadable = errors.New("secret illisible")

// Seal retourne la forme à enregistrer d'un secret.
//
// Sous Windows et macOS, un échec du chiffrement rend une erreur : l'appelant ne doit
// alors rien écrire, surtout pas le secret en clair. Sur les autres systèmes
// (développement), il n'y a pas de chiffrement et le secret est rendu tel
// quel ; Supported le dit.
func Seal(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if !available {
		return plain, nil
	}
	out, err := protect([]byte(plain))
	if err != nil {
		return "", fmt.Errorf("chiffrement par le système impossible : %w", err)
	}
	return prefix + base64.StdEncoding.EncodeToString(out), nil
}

// Open retourne le secret en clair à partir de sa forme enregistrée. Une
// forme chiffrée que ce compte ne peut pas relire rend ErrUnreadable :
// l'appelant doit la conserver telle quelle, pas la remplacer par du vide.
func Open(stored string) (string, error) {
	if !Sealed(stored) {
		return stored, nil
	}
	if !strings.HasPrefix(stored, prefix) {
		return "", fmt.Errorf("%w : chiffré sur un autre système", ErrUnreadable)
	}
	raw, err := base64.StdEncoding.DecodeString(stored[len(prefix):])
	if err != nil {
		return "", fmt.Errorf("%w : %v", ErrUnreadable, err)
	}
	out, err := unprotect(raw)
	if err != nil {
		return "", fmt.Errorf("%w : %v", ErrUnreadable, err)
	}
	return string(out), nil
}

// Sealed dit si une forme enregistrée est chiffrée.
func Sealed(stored string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(stored, p) {
			return true
		}
	}
	return false
}

// Supported indique si ce système sait chiffrer les secrets.
func Supported() bool { return available }

var (
	probeOnce sync.Once
	probeErr  error
)

// Check éprouve le chiffrement par un aller-retour réel et rend la cause
// d'un échec. Le résultat est gardé : la clé du profil ne change pas en
// cours de session.
func Check() error {
	probeOnce.Do(func() {
		if !available {
			probeErr = errors.New("pas de chiffrement sur ce système")
			return
		}
		const sample = "lanterne é"
		sealed, err := Seal(sample)
		if err != nil {
			probeErr = err
			return
		}
		if !Sealed(sealed) {
			probeErr = errors.New("la valeur n'a pas été chiffrée")
			return
		}
		back, err := Open(sealed)
		if err != nil {
			probeErr = err
		} else if back != sample {
			probeErr = errors.New("la valeur relue diffère de la valeur chiffrée")
		}
	})
	return probeErr
}

// Available indique si les secrets sont réellement chiffrés à
// l'enregistrement : le système le permet, et un essai vient de réussir.
func Available() bool { return Check() == nil }
