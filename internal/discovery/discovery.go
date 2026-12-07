// Package discovery regroupe les protocoles de découverte réseau :
// multicast/broadcast (mDNS, SSDP/UPnP, WS-Discovery, MNDP, Ubiquiti...),
// sondes unicast (NetBIOS, LLMNR) et, si un pilote de capture est présent,
// écoute de niveau 2 (LLDP, CDP, ARP).
//
// Chaque protocole vit dans son propre fichier et s'enregistre auprès du
// registre interne (voir registry.go) : ajouter un protocole revient à
// ajouter un fichier.
package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime/debug"
	"sync"
	"time"

	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/model"
)

// Finding est un fait observé par un protocole de découverte à propos d'un
// hôte. IP et/ou MAC identifient l'hôte ; Apply fusionne l'information dans
// sa fiche.
type Finding struct {
	Protocol string // "mdns","ssdp","wsd","netbios","mndp","ubnt","lldp","cdp"...
	IP       string // peut être vide pour une observation purement L2
	MAC      string // AA:BB:CC:DD:EE:FF, peut être vide
	Time     time.Time
	Summary  string // une ligne lisible pour le flux en direct
	Detail   map[string]string

	// Neighbor, quand il est renseigné, décrit l'émetteur en tant que voisin
	// de niveau 2 de la machine locale (trame LLDP/CDP captée, annonce MNDP
	// ou Ubiquiti entendue). Apply ne le range PAS dans la fiche de
	// l'émetteur : c'est une information sur le lien local, à ajouter à la
	// fiche de la machine qui scanne via ApplyLocal.
	Neighbor *model.Neighbor

	apply func(d *model.Device)
}

// Apply fusionne l'observation dans la fiche de l'appareil (idempotent).
// Type et TypeConfidence ne sont jamais modifiés.
func (f Finding) Apply(d *model.Device) {
	if d == nil {
		return
	}
	if f.apply != nil {
		f.apply(d)
	}
}

// ApplyLocal ajoute Neighbor (s'il existe) aux voisins de la fiche de la
// machine locale, sans doublon. Sans effet pour les autres observations.
func (f Finding) ApplyLocal(self *model.Device) {
	if self == nil || f.Neighbor == nil {
		return
	}
	upsertNeighbor(&self.Neighbors, *f.Neighbor)
}

// Feed convertit l'observation en ligne du flux de découverte.
func (f Finding) Feed() model.FeedItem {
	return model.FeedItem{Time: f.Time, Protocol: f.Protocol, IP: f.IP, MAC: f.MAC, Summary: f.Summary, Detail: f.Detail}
}

// Options paramètre une session de découverte.
type Options struct {
	Interface *net.Interface // interface à utiliser (nil = choix du système)
	LocalIP   net.IP         // IPv4 locale sur cette interface
	Subnet    *net.IPNet     // sous-réseau local (pour l'adresse de broadcast)
	Duration  time.Duration  // fenêtre d'écoute pour Run (4 s si nulle)
	Protocols []string       // identifiants à activer ; vide = tous
	Logf      func(format string, args ...any)
}

// ProtocolInfo décrit un protocole pris en charge.
type ProtocolInfo struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Transport    string `json:"transport"`    // "multicast","broadcast","unicast","l2"
	NeedsCapture bool   `json:"needsCapture"` // nécessite Npcap
}

// Protocols liste les protocoles pris en charge, dans un ordre stable.
func Protocols() []ProtocolInfo {
	out := make([]ProtocolInfo, 0, len(registry))
	for _, p := range registry {
		if !p.hidden {
			out = append(out, p.info)
		}
	}
	return out
}

// Run lance la découverte active (requêtes + écoute) pendant opts.Duration ou
// jusqu'à l'annulation de ctx. emit peut être appelé depuis plusieurs
// goroutines. Les erreurs propres à un protocole (port occupé, etc.) sont
// journalisées via opts.Logf et ne font pas échouer l'ensemble ; une erreur
// n'est retournée que si ctx est annulé par l'appelant ou si aucun protocole
// n'a pu démarrer.
func Run(ctx context.Context, opts Options, emit func(Finding)) error {
	d := opts.Duration
	if d <= 0 {
		d = 4 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	err := runAll(runCtx, newSession(opts, emit, false))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// Listen écoute passivement les annonces jusqu'à l'annulation de ctx (mode
// surveillance / flux en direct), avec une relance périodique des requêtes.
// Retourne nil quand ctx est annulé.
func Listen(ctx context.Context, opts Options, emit func(Finding)) error {
	return runAll(ctx, newSession(opts, emit, true))
}

// ProbeHost lance les sondes unicast sur un hôte (NetBIOS NBSTAT, mDNS en
// unicast, LLMNR inverse). Bloque au plus ~1,5 s, moins si ctx expire avant.
func ProbeHost(ctx context.Context, ip string, opts Options) []Finding {
	target := net.ParseIP(ip).To4()
	if target == nil {
		return nil
	}
	var (
		mu  sync.Mutex
		out []Finding
		wg  sync.WaitGroup
	)
	s := newSession(opts, func(f Finding) {
		mu.Lock()
		out = append(out, f)
		mu.Unlock()
	}, false)
	ctx, cancel := context.WithTimeout(ctx, probeHostBudget)
	defer cancel()
	for _, p := range registry {
		if p.probe == nil || !s.enabled(p.info.ID) {
			continue
		}
		wg.Add(1)
		go func(p *protocol) {
			defer wg.Done()
			defer s.recoverPanic(p.info.ID)
			p.probe(ctx, s, target)
		}(p)
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	return out
}

// probeHostBudget borne la durée totale de ProbeHost.
var probeHostBudget = 1500 * time.Millisecond

// runAll démarre tous les protocoles activés et attend leur fin.
func runAll(ctx context.Context, s *session) error {
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		errs    []error
		started int
	)
	for _, p := range registry {
		if p.discover == nil || !s.runs(p) {
			continue
		}
		started++
		wg.Add(1)
		go func(p *protocol) {
			defer wg.Done()
			defer s.recoverPanic(p.info.ID)
			if err := p.discover(ctx, s); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				s.logf("%s : %v", p.info.ID, err)
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", p.info.ID, err))
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	if started > 0 && len(errs) == started {
		return errors.Join(errs...)
	}
	return nil
}

// session porte le contexte commun à tous les protocoles d'une exécution.
type session struct {
	opts    Options
	passive bool // mode Listen : longue durée, relances espacées
	enable  map[string]bool
	emitFn  func(Finding)
}

func newSession(opts Options, emit func(Finding), passive bool) *session {
	s := &session{opts: opts, passive: passive, emitFn: emit}
	if opts.LocalIP != nil {
		s.opts.LocalIP = opts.LocalIP.To4()
	}
	if s.opts.Interface == nil && s.opts.LocalIP != nil {
		s.opts.Interface = interfaceByIP(s.opts.LocalIP)
	}
	if len(opts.Protocols) > 0 {
		s.enable = make(map[string]bool, len(opts.Protocols))
		for _, id := range opts.Protocols {
			s.enable[id] = true
		}
	}
	return s
}

func (s *session) enabled(id string) bool {
	if s.enable == nil {
		return true
	}
	return s.enable[id]
}

// runs indique si un protocole du registre doit tourner dans cette session.
func (s *session) runs(p *protocol) bool {
	if !p.hidden {
		return s.enabled(p.info.ID)
	}
	for _, id := range p.runsFor {
		if s.enabled(id) {
			return true
		}
	}
	return false
}

func (s *session) logf(format string, args ...any) {
	if s.opts.Logf != nil {
		s.opts.Logf(format, args...)
	}
}

// emit horodate l'observation et la transmet à l'appelant.
func (s *session) emit(f Finding) {
	if s.emitFn == nil {
		return
	}
	if f.Time.IsZero() {
		f.Time = time.Now()
	}
	s.emitFn(f)
}

// recoverPanic empêche qu'un paquet inattendu fasse tomber l'application.
func (s *session) recoverPanic(proto string) {
	if r := recover(); r != nil {
		s.logf("%s : erreur interne récupérée : %v", proto, r)
		crashlog.Report("découverte "+proto, fmt.Sprintf("panique : %v", r), string(debug.Stack()))
	}
}

// repeat appelle send immédiatement puis le relance : en découverte active,
// deux rappels rapprochés (les réponses UDP se perdent facilement) ; en mode
// écoute, une relance toutes les passiveRequery. Retourne quand ctx se termine.
func (s *session) repeat(ctx context.Context, send func()) {
	send()
	if s.passive {
		t := time.NewTicker(passiveRequery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				send()
			}
		}
	}
	for _, wait := range activeResend {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
			send()
		}
	}
	<-ctx.Done()
}

var (
	// activeResend : délais entre les émissions successives en mode actif.
	activeResend = []time.Duration{600 * time.Millisecond, 1400 * time.Millisecond}
	// passiveRequery : période de relance des requêtes en mode écoute.
	passiveRequery = 90 * time.Second
)
