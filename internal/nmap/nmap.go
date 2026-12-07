// Package nmap pilote un Nmap déjà installé sur le poste (facultatif).
package nmap

import (
	"context"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// Options règle l'analyse.
type Options struct {
	OSDetect      bool
	ServiceDetect bool
	Ports         []int // vide = ports par défaut de Nmap
	Timeout       time.Duration
}

// Find cherche nmap (chemin fourni, PATH, emplacements d'installation usuels).
func Find(customPath string) (path, version string, ok bool) { return "", "", false }

// Run lance Nmap sur un hôte et analyse sa sortie XML.
func Run(ctx context.Context, path, ip string, opts Options) (*model.NmapResult, error) {
	return nil, nil
}
