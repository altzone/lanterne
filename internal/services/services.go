// Package services identifie le service derrière un port ouvert (bannière,
// HTTP, SSH, SMB, RDP...).
package services

import (
	"context"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// Options règle l'identification.
type Options struct {
	Timeout  time.Duration
	Hostname string // nom connu de l'hôte (en-tête Host, SNI), facultatif
}

// Identify interroge un port TCP ouvert et décrit le service.
func Identify(ctx context.Context, ip string, port int, opts Options) model.Port {
	return model.Port{Number: port, Proto: "tcp"}
}

// ServiceName retourne le nom usuel du service pour un port ("" si inconnu).
func ServiceName(port int) string { return "" }
