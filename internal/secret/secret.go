// Package secret protège les mots de passe enregistrés sur le disque. Sous
// Windows ils sont chiffrés par DPAPI : seul le compte Windows qui les a
// saisis peut les relire, et seulement sur ce poste.
package secret

import "encoding/base64"

const prefix = "dpapi:"

// Seal retourne la forme à enregistrer d'un secret. Là où le chiffrement
// n'existe pas ou échoue, le secret est retourné tel quel.
func Seal(plain string) string {
	if plain == "" {
		return ""
	}
	out, err := protect([]byte(plain))
	if err != nil {
		return plain
	}
	return prefix + base64.StdEncoding.EncodeToString(out)
}

// Open retourne le secret en clair à partir de sa forme enregistrée. Un
// secret chiffré par un autre compte ou sur un autre poste donne "".
func Open(stored string) string {
	if len(stored) < len(prefix) || stored[:len(prefix)] != prefix {
		return stored
	}
	raw, err := base64.StdEncoding.DecodeString(stored[len(prefix):])
	if err != nil {
		return ""
	}
	out, err := unprotect(raw)
	if err != nil {
		return ""
	}
	return string(out)
}

// Available indique si les secrets sont chiffrés sur ce système.
func Available() bool { return available }
