// Package portscan réalise un scan de ports TCP par connexion.
package portscan

import (
	"context"
	"time"
)

// Options règle le scan d'un hôte.
type Options struct {
	Timeout     time.Duration // délai de connexion par port
	Concurrency int           // connexions simultanées vers l'hôte
}

// Ports retourne la liste de ports d'un profil : "quick", "standard", "deep"
// ou "custom" (custom est alors analysé, ex. "22,80,443,8000-8100").
func Ports(profile, custom string) ([]int, error) { return nil, nil }

// ParsePorts analyse une liste "22,80,8000-8100".
func ParsePorts(spec string) ([]int, error) { return nil, nil }

// Scan teste les ports et retourne ceux qui sont ouverts, triés. onOpen, si
// non nil, est appelé dès qu'un port est trouvé ouvert.
func Scan(ctx context.Context, ip string, ports []int, opts Options, onOpen func(port int)) []int {
	return nil
}
