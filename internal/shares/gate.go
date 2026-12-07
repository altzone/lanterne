package shares

import (
	"context"
	"strings"
	"sync"
	"time"
)

// smbErrAccountSkipped : le compte des réglages n'a pas été présenté à cet
// hôte, pour ne pas le verrouiller (voir AccountGate).
const smbErrAccountSkipped = "smb: account_skipped"

const (
	// accountRefusals : nombre d'hôtes qui peuvent refuser le compte, sans
	// qu'aucun l'ait accepté, avant qu'il cesse d'être présenté. C'est ce que
	// produit une personne qui se trompe de mot de passe ; les seuils de
	// verrouillage courants sont de cinq à dix échecs.
	accountRefusals = 3
	// gateWait borne l'attente d'un hôte derrière ceux qui essaient le compte.
	gateWait = 20 * time.Second
)

// AccountGate protège le compte saisi dans les réglages pendant un scan.
//
// Dans un domaine, tous les postes font valider le mot de passe par le même
// contrôleur : un mot de passe périmé présenté à trente postes, c'est trente
// échecs comptés contre le même compte, et son verrouillage. La garde
// présente donc le compte à un hôte à la fois tant qu'aucun ne l'a accepté,
// et cesse de le présenter après accountRefusals refus. Dès qu'un hôte
// l'accepte, le mot de passe est bon : les refus suivants ne tiennent qu'à
// l'hôte, et plus rien n'est limité.
type AccountGate struct {
	slot     chan struct{} // jeton : un seul essai à la fois avant la première acceptation
	wait     time.Duration
	mu       sync.Mutex
	accepted bool
	refused  int
	closed   bool
}

// NewAccountGate crée la garde d'un scan. Elle est nil — aucune limite —
// quand il n'y a pas de compte, ou que ses échecs ne peuvent pas s'additionner
// d'un hôte à l'autre : compte sans domaine, saisi sur un poste hors domaine.
// Chaque hôte le compare alors à ses propres comptes.
func NewAccountGate(o Options) *AccountGate {
	if strings.TrimSpace(o.User) == "" || !lockoutRisk(o, domainJoined()) {
		return nil
	}
	return newAccountGate()
}

func newAccountGate() *AccountGate {
	return &AccountGate{slot: make(chan struct{}, 1), wait: gateWait}
}

// lockoutRisk : les échecs du compte se comptent-ils ailleurs que sur l'hôte
// interrogé ? Oui dès qu'il désigne un domaine ou un compte en ligne
// (« DOMAINE\nom », « nom@domaine »), ou que ce poste est membre d'un domaine.
func lockoutRisk(o Options, joined bool) bool {
	return joined || strings.TrimSpace(o.Domain) != "" || strings.ContainsAny(o.User, `\/@`)
}

// Verdict d'une ouverture de session avec le compte.
type logonVerdict int

const (
	logonUnknown  logonVerdict = iota // panne, délai, ou session rabattue en « invité » : rien n'est appris
	logonAccepted                     // le serveur a reconnu le compte
	logonRefused                      // le serveur a refusé les identifiants
)

// gatePass est le droit de présenter le compte à un hôte. Son verdict doit
// être rendu dès que la session est ouverte ou refusée : tant qu'aucun hôte
// n'a accepté le compte, les autres attendent ce verdict.
type gatePass struct {
	g    *AccountGate
	held bool
	once sync.Once
}

// enter demande à présenter le compte. ok est faux s'il ne doit pas l'être :
// la garde est fermée, l'attente a trop duré ou le scan s'arrête. Une garde
// nil laisse toujours passer.
func (g *AccountGate) enter(ctx context.Context) (pass *gatePass, ok bool) {
	if g == nil {
		return nil, true
	}
	accepted, closed := g.state()
	if closed {
		return nil, false
	}
	if accepted {
		return &gatePass{g: g}, true
	}
	timer := time.NewTimer(g.wait)
	defer timer.Stop()
	select {
	case g.slot <- struct{}{}:
	case <-timer.C:
		return nil, false
	case <-ctx.Done():
		return nil, false
	}
	// L'état a pu changer pendant l'attente.
	accepted, closed = g.state()
	if closed {
		<-g.slot
		return nil, false
	}
	if accepted {
		<-g.slot
		return &gatePass{g: g}, true
	}
	return &gatePass{g: g, held: true}, true
}

func (g *AccountGate) state() (accepted, closed bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.accepted, g.closed
}

// verdict rend le résultat de l'essai ; seul le premier appel compte.
func (p *gatePass) verdict(v logonVerdict) {
	if p == nil {
		return
	}
	p.once.Do(func() {
		g := p.g
		g.mu.Lock()
		switch {
		case v == logonAccepted:
			g.accepted = true
		case v == logonRefused && !g.accepted:
			g.refused++
			if g.refused >= accountRefusals {
				g.closed = true
			}
		}
		g.mu.Unlock()
		if p.held {
			<-g.slot
		}
	})
}

// Closed indique que le compte a cessé d'être présenté pendant ce scan.
func (g *AccountGate) Closed() bool {
	if g == nil {
		return false
	}
	_, closed := g.state()
	return closed
}
