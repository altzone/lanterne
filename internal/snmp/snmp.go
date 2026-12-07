// Package snmp interroge les agents SNMP (v1, v2c, v3) : identité,
// interfaces, imprimante, onduleur, et tables de topologie.
package snmp

import (
	"context"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// Config porte les identifiants et les réglages réseau.
type Config struct {
	Port        int // 161 par défaut
	Communities []string
	V3          []model.SNMPv3Cred
	Timeout     time.Duration
	Retries     int
}

// Depth règle la quantité d'information collectée par Probe.
type Depth int

const (
	DepthIdentity Depth = iota // groupe system + modèle/série
	DepthFull                  // + interfaces, imprimante, onduleur, ressources
)

// Probe essaie chaque identifiant jusqu'à obtenir une réponse. Retourne
// (nil, nil) si aucun agent ne répond.
func Probe(ctx context.Context, ip string, cfg Config, depth Depth) (*model.SNMPInfo, error) {
	return nil, nil
}

// Topology lit les tables ARP, de commutation et de voisinage avec
// l'identifiant qui a fonctionné pour info.
func Topology(ctx context.Context, ip string, cfg Config, info *model.SNMPInfo) (*model.SNMPTopology, error) {
	return nil, nil
}

// EnterpriseName retourne le nom du constructeur pour un numéro d'entreprise
// IANA, ou "" s'il est inconnu.
func EnterpriseName(id int) string { return "" }
