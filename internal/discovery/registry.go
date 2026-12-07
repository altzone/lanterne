package discovery

import (
	"context"
	"net"
	"sort"
)

// protocol est l'entrée de registre d'un protocole de découverte.
type protocol struct {
	info ProtocolInfo
	// order fixe l'ordre d'affichage (les plus courants d'abord).
	order int
	// hidden : exécuteur interne, absent de Protocols(). Il tourne dès que
	// l'un des identifiants de runsFor est activé.
	hidden  bool
	runsFor []string
	// discover émet les requêtes puis écoute jusqu'à la fin de ctx. Nil pour
	// un protocole purement unicast.
	discover func(ctx context.Context, s *session) error
	// probe interroge un hôte précis en unicast et émet via s.emit. Nil si le
	// protocole n'a pas de sonde par hôte.
	probe func(ctx context.Context, s *session, ip net.IP)
}

// registry contient les protocoles enregistrés par les init() de chaque
// fichier, triés par ordre d'affichage.
var registry []*protocol

// register ajoute un protocole au registre. Appelé depuis les init().
func register(p *protocol) {
	registry = append(registry, p)
	sort.SliceStable(registry, func(i, j int) bool { return registry[i].order < registry[j].order })
}
