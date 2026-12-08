// Package engine orchestre un scan : recherche des hôtes, protocoles de
// découverte, analyse de chaque hôte, topologie, puis rapprochement avec
// l'historique. Les fiches sont publiées à l'interface au fil de l'eau.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/altzone/lanterne/internal/classify"
	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/discovery"
	"github.com/altzone/lanterne/internal/hostdisc"
	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/netinfo"
	"github.com/altzone/lanterne/internal/nmap"
	"github.com/altzone/lanterne/internal/oui"
	"github.com/altzone/lanterne/internal/portscan"
	"github.com/altzone/lanterne/internal/shares"
	"github.com/altzone/lanterne/internal/store"
)

// Noms des événements publiés à l'interface.
const (
	EventState   = "scan:state"   // model.ScanState
	EventReset   = "scan:reset"   // début d'un scan : la liste repart de zéro
	EventDevices = "scan:devices" // []model.Device à insérer ou mettre à jour
	EventRemoved = "scan:removed" // []string : clés des fiches retirées de la liste
	EventFeed    = "feed:items"   // []model.FeedItem
)

// Emitter publie un événement vers l'interface.
type Emitter interface {
	Emit(event string, data any)
}

// Engine détient l'état du scan courant.
type Engine struct {
	emit  Emitter
	store *store.Store

	mu      sync.Mutex
	devices map[string]*model.Device // clé : Device.Key
	dirty   map[string]struct{}
	state   model.ScanState
	feed    []model.FeedItem
	feedNew []model.FeedItem
	feedKey map[string]struct{}
	// linkMAC : carte réseau qui a répondu en ARP à chaque adresse, gardée d'un
	// passage à l'autre pour reconnaître une adresse reprise par un autre
	// appareil.
	linkMAC map[string]string
	// loaded : la liste affichée vient de l'historique ou de la démonstration,
	// pas d'un scan de cette session.
	loaded bool

	cancel context.CancelFunc
	done   chan struct{}

	listenCancel context.CancelFunc
	// rescans : analyses d'un seul appareil en cours (Rescan).
	rescans map[*rescanRun]struct{}
	// lateMAC cherche après coup l'adresse MAC d'un hôte présent
	// (hostdisc.LateMAC) ; remplacé dans les essais.
	lateMAC func(ip netip.Addr, links []hostdisc.Link, ask bool) (mac, method string)

	// OnFinish, si non nil, est appelé à la fin de chaque scan terminé
	// normalement (utilisé par la surveillance).
	OnFinish func(state model.ScanState, devices []model.Device)
}

// New crée un moteur.
func New(emit Emitter, st *store.Store) *Engine {
	return &Engine{
		emit:    emit,
		store:   st,
		devices: map[string]*model.Device{},
		linkMAC: map[string]string{},
		dirty:   map[string]struct{}{},
		feedKey: map[string]struct{}{},
		rescans: map[*rescanRun]struct{}{},
		lateMAC: hostdisc.LateMAC,
		state:   model.ScanState{Phase: model.PhaseIdle},
	}
}

// rescanRun suit une analyse d'un seul appareil, pour pouvoir l'interrompre.
type rescanRun struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// StopRescans interrompt les analyses d'un seul appareil en cours et attend
// qu'elles aient rendu la main.
func (e *Engine) StopRescans() {
	e.mu.Lock()
	runs := make([]*rescanRun, 0, len(e.rescans))
	for r := range e.rescans {
		runs = append(runs, r)
	}
	e.mu.Unlock()
	for _, r := range runs {
		r.cancel()
	}
	for _, r := range runs {
		<-r.done
	}
}

// StartOptions précise le mode d'un scan.
type StartOptions struct {
	Monitor bool // lancé par la surveillance
	Refresh bool // conserve la liste affichée et la met à jour sur place
}

// State retourne l'état courant.
func (e *Engine) State() model.ScanState {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state
}

// Refreshable indique si la liste affichée vient d'un scan de ces cibles fait
// pendant cette session : elle peut alors être mise à jour sur place et sert
// de référence de présence.
func (e *Engine) Refreshable(targets string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return !e.loaded && len(e.devices) > 0 && e.state.Targets == targets
}

// Live retourne la fiche de l'appareil qu'un scan de cette session a vu à
// cette adresse. ok est faux pour une liste rouverte depuis l'historique ou
// la démonstration, et pour un appareil absent : rien ne dit alors qui
// répond aujourd'hui à cette adresse.
func (e *Engine) Live(ip string) (model.Device, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	d := e.devices[ip]
	if e.loaded || d == nil || !d.Online || d.Status == model.StatusGone {
		return model.Device{}, false
	}
	return cloneDevice(d), true
}

// Shown retourne la fiche affichée pour cette adresse, quelle que soit son
// origine : scan de cette session, historique rouvert ou démonstration. Elle
// dit ce que la liste montre, pas ce qui répond aujourd'hui : à n'employer
// que pour des indications (nom, ports à essayer).
func (e *Engine) Shown(ip string) (model.Device, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	d := e.devices[ip]
	if d == nil || d.Status == model.StatusGone {
		return model.Device{}, false
	}
	return cloneDevice(d), true
}

// Devices retourne une copie de toutes les fiches, triées par adresse.
func (e *Engine) Devices() []model.Device {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]model.Device, 0, len(e.devices))
	for _, d := range e.devices {
		out = append(out, cloneDevice(d))
	}
	sortDevices(out)
	return out
}

// Feed retourne le flux de découverte accumulé.
func (e *Engine) Feed() []model.FeedItem {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]model.FeedItem(nil), e.feed...)
}

// Running indique si un scan est en cours.
func (e *Engine) Running() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.Running
}

// Stop annule le scan en cours et attend son arrêt.
func (e *Engine) Stop() {
	e.mu.Lock()
	cancel, done := e.cancel, e.done
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// Wait attend la fin du scan en cours.
func (e *Engine) Wait() {
	e.mu.Lock()
	done := e.done
	e.mu.Unlock()
	if done != nil {
		<-done
	}
}

// scan regroupe le contexte d'un scan en cours.
type scan struct {
	ctx      context.Context
	req      model.ScanRequest
	opts     StartOptions
	settings model.Settings
	profile  string

	targets   []netip.Addr
	targetSet map[netip.Addr]struct{}
	nets      []model.Network
	network   *model.Network  // interface de rattachement (peut être nil)
	links     []hostdisc.Link // sous-réseaux où l'ARP fait preuve, interface du scan en tête
	localIPs  map[string]*model.Network
	ports     []int
	nmapPath  string

	queue   chan string
	mu      sync.Mutex
	queued  map[string]bool
	seen    map[string]bool                // hôtes détectés pendant ce passage
	heard   map[string][]discovery.Finding // annonces reçues pendant ce passage, par adresse
	closed  bool
	probed  atomic.Int64
	done    atomic.Int64
	nmapSem chan struct{}
	// accountGate évite de verrouiller le compte des partages (nil : sans objet).
	accountGate *shares.AccountGate
}

// Start lance un scan. Retourne une erreur si un scan est déjà en cours ou
// si les cibles sont invalides.
func (e *Engine) Start(req model.ScanRequest, opts StartOptions) (model.ScanState, error) {
	settings := e.store.Settings()
	profile := req.Profile
	switch profile {
	case model.ProfileQuick, model.ProfileStandard, model.ProfileDeep:
	default:
		profile = settings.Profile
	}
	nets, _ := netinfo.Networks()
	if strings.TrimSpace(req.Targets) == "" {
		if def := netinfo.Default(nets); def != nil {
			req.Targets = def.ScanCIDR
		}
	}
	targets, err := netinfo.ParseTargets(req.Targets)
	if err != nil {
		return e.State(), err
	}

	sc := &scan{
		req: req, opts: opts, settings: settings, profile: profile,
		targets: targets, targetSet: make(map[netip.Addr]struct{}, len(targets)),
		nets: nets, localIPs: map[string]*model.Network{},
		// Une adresse reprise par un autre appareil est analysée une seconde fois.
		queue: make(chan string, 2*len(targets)+16), queued: map[string]bool{}, seen: map[string]bool{},
		heard: map[string][]discovery.Finding{}, nmapSem: make(chan struct{}, 2),
	}
	for _, t := range targets {
		sc.targetSet[t] = struct{}{}
	}
	for i := range nets {
		sc.localIPs[nets[i].IP] = &nets[i]
	}
	// Interface de rattachement : celle demandée, sinon celle dont le
	// sous-réseau contient la première cible, sinon l'interface par défaut.
	for i := range nets {
		if req.Interface != "" && nets[i].Name == req.Interface {
			sc.network = &nets[i]
		}
	}
	if sc.network == nil {
		sc.network = netinfo.FindNetwork(nets, targets[0])
	}
	if sc.network == nil {
		sc.network = netinfo.Default(nets)
	}
	sc.links = arpLinks(nets, sc.network)
	sc.accountGate = shares.NewAccountGate(shares.Options{Domain: settings.Shares.Domain, User: settings.Shares.User})
	sc.ports, err = portscan.Ports(profile, "")
	if err != nil {
		return e.State(), err
	}
	if extra := strings.TrimSpace(settings.CustomPorts); extra != "" {
		if more, err := portscan.ParsePorts(extra); err == nil {
			sc.ports = mergePorts(sc.ports, more)
		}
	}
	if profile == model.ProfileDeep && settings.Nmap.Enabled {
		if path, _, ok := nmap.Find(settings.Nmap.Path); ok {
			sc.nmapPath = path
		}
	}

	e.mu.Lock()
	if e.state.Running {
		busy := e.state
		e.mu.Unlock()
		return busy, errors.New("un scan est déjà en cours")
	}
	ctx, cancel := context.WithCancel(context.Background())
	sc.ctx = ctx
	e.cancel = cancel
	e.done = make(chan struct{})
	started := time.Now()
	networkKey := req.Targets
	if sc.network != nil && allInside(targets, sc.network.CIDR) {
		networkKey = sc.network.CIDR
	}
	e.begin(sc, model.ScanState{
		ID: started.Format("20060102-150405"), Running: true, Phase: model.PhaseDiscovery,
		Profile: profile, Targets: req.Targets, Network: networkKey,
		Total: len(targets), StartedAt: started, Monitor: opts.Monitor,
	})
	state := e.state
	done := e.done
	e.mu.Unlock()

	if !sc.opts.Refresh {
		e.emit.Emit(EventReset, state)
	}
	e.emit.Emit(EventState, state)
	go func() {
		defer crashlog.Recover("engine.Start")
		defer close(done)
		defer e.abandon(state.ID)
		e.run(sc)
	}()
	return state, nil
}

// begin ouvre un scan (verrou tenu) : la liste repart de zéro, ou, en mode
// rafraîchissement, est gardée pour être mise à jour sur place.
func (e *Engine) begin(sc *scan, state model.ScanState) {
	if e.loaded {
		// Une liste relue (historique, démonstration) ne se met pas à jour sur
		// place : ses fiches ne décrivent pas le réseau présent.
		sc.opts.Refresh = false
		e.loaded = false
	}
	e.state = state
	if !sc.opts.Refresh {
		e.devices = map[string]*model.Device{}
		e.linkMAC = map[string]string{}
		e.dirty = map[string]struct{}{}
		e.feed, e.feedNew = nil, nil
		e.feedKey = map[string]struct{}{}
		return
	}
	// Les fiches « disparu » ajoutées au scan précédent seront recalculées.
	for k, d := range e.devices {
		if d.Status == model.StatusGone && strings.HasPrefix(k, "gone:") {
			delete(e.devices, k)
		}
	}
}

// abandon remet le moteur au repos quand un scan s'arrête sans être passé
// par finish (erreur interne) : sinon il resterait « en cours » et plus aucun
// scan ne pourrait démarrer.
func (e *Engine) abandon(id string) {
	e.mu.Lock()
	if !e.state.Running || e.state.ID != id {
		e.mu.Unlock()
		return
	}
	if e.cancel != nil {
		e.cancel()
		e.cancel = nil
	}
	e.state.Running = false
	e.state.Phase = model.PhaseError
	e.state.FinishedAt = time.Now()
	final := e.state
	e.mu.Unlock()
	e.emit.Emit(EventState, final)
}

func allInside(targets []netip.Addr, cidr string) bool {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || len(targets) == 0 {
		return false
	}
	return p.Contains(targets[0]) && p.Contains(targets[len(targets)-1])
}

func mergePorts(a, b []int) []int {
	seen := make(map[int]bool, len(a)+len(b))
	out := make([]int, 0, len(a)+len(b))
	for _, p := range append(append([]int{}, a...), b...) {
		if !seen[p] && p > 0 && p < 65536 {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

// run déroule le scan jusqu'à son terme.
func (e *Engine) run(sc *scan) {
	stopFlush := make(chan struct{})
	flushed := make(chan struct{})
	go func() {
		defer crashlog.Recover("engine.run")
		defer close(flushed)
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				e.flush(sc)
			case <-stopFlush:
				return
			}
		}
	}()

	// Analyse des hôtes au fur et à mesure de leur détection.
	var workers sync.WaitGroup
	for i := 0; i < sc.settings.HostConcurrency; i++ {
		workers.Add(1)
		go func() {
			defer crashlog.Recover("engine.run")
			defer workers.Done()
			for ip := range sc.queue {
				if sc.ctx.Err() == nil {
					e.safeEnrich(sc, ip)
				}
				sc.done.Add(1)
			}
		}()
	}

	// La machine locale fait partie du résultat si elle est dans la plage.
	for ip, n := range sc.localIPs {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		if _, ok := sc.targetSet[a]; ok {
			n := n
			e.update(sc, ip, func(d *model.Device) {
				d.IsSelf = true
				d.Online = true
				if n.MAC != "" {
					d.MAC = n.MAC
				}
				if h, err := os.Hostname(); err == nil {
					d.AddName("dns", h)
				}
				d.OS = selfOS()
				d.AddSource("local")
			})
			e.enqueue(sc, ip)
		}
	}

	var disc sync.WaitGroup
	// Balayage ARP / ICMP / TCP.
	disc.Add(1)
	go func() {
		defer crashlog.Recover("engine.run")
		defer disc.Done()
		opts := hostdisc.Options{
			Timeout: time.Duration(sc.settings.PingTimeoutMs) * time.Millisecond,
			Links:   sc.links,
		}
		hostdisc.Sweep(sc.ctx, sc.targets, opts, func(h hostdisc.Host) { e.onHost(sc, h) }, func(done int) {
			sc.probed.Store(int64(done))
		})
		sc.probed.Store(int64(len(sc.targets)))
	}()

	// Protocoles de découverte multicast / broadcast.
	if sc.settings.Discovery.Enabled {
		disc.Add(1)
		go func() {
			defer crashlog.Recover("engine.run")
			defer disc.Done()
			dur := time.Duration(sc.settings.Discovery.DurationSec) * time.Second
			if sc.profile == model.ProfileQuick && dur > 4*time.Second {
				dur = 4 * time.Second
			}
			opts := e.discoveryOptions(sc.network, sc.settings)
			opts.Duration = dur
			_ = discovery.Run(sc.ctx, opts, func(f discovery.Finding) { e.onFinding(sc, f) })
		}()
	}
	disc.Wait()

	sc.mu.Lock()
	sc.closed = true
	close(sc.queue)
	sc.mu.Unlock()
	e.setPhase(sc, model.PhaseEnrich)
	workers.Wait()

	if sc.ctx.Err() == nil && sc.profile != model.ProfileQuick {
		e.extras(sc)
	}

	if sc.ctx.Err() == nil && sc.settings.SNMP.Enabled && sc.settings.SNMP.Topology && sc.profile != model.ProfileQuick {
		e.setPhase(sc, model.PhaseTopology)
		e.topology(sc)
	}

	close(stopFlush)
	<-flushed
	e.finish(sc)
}

// safeEnrich analyse un hôte ; une erreur interne sur cet hôte est consignée
// et n'arrête ni le scan ni le programme.
func (e *Engine) safeEnrich(sc *scan, ip string) {
	defer crashlog.Recover("analyse d'un hôte")
	e.enrich(sc, ip)
}

func selfOS() string {
	switch runtime.GOOS {
	case "windows":
		return "Windows"
	case "darwin":
		return "macOS"
	case "linux":
		return "Linux"
	}
	return runtime.GOOS
}

func (e *Engine) discoveryOptions(n *model.Network, settings model.Settings) discovery.Options {
	opts := discovery.Options{}
	if n != nil {
		if ifc, err := net.InterfaceByIndex(n.Index); err == nil {
			opts.Interface = ifc
		}
		opts.LocalIP = net.ParseIP(n.IP).To4()
		if _, ipn, err := net.ParseCIDR(n.CIDR); err == nil {
			opts.Subnet = ipn
		}
	}
	if len(settings.Discovery.Disabled) > 0 || !settings.Discovery.UseCapture {
		off := map[string]bool{}
		for _, p := range settings.Discovery.Disabled {
			off[p] = true
		}
		for _, p := range discovery.Protocols() {
			if off[p.ID] || (p.NeedsCapture && !settings.Discovery.UseCapture) {
				continue
			}
			opts.Protocols = append(opts.Protocols, p.ID)
		}
	}
	return opts
}

// onHost intègre un hôte trouvé par le balayage.
func (e *Engine) onHost(sc *scan, h hostdisc.Host) {
	ip := h.IP.String()
	e.relink(sc, ip, h.MAC)
	e.update(sc, ip, func(d *model.Device) {
		d.Online = true
		if h.MAC != "" && d.MAC == "" {
			d.MAC = h.MAC
		}
		if h.RTT > 0 {
			d.RTTMs = float64(h.RTT.Microseconds()) / 1000
		}
		if h.TTL > 0 {
			d.TTL = h.TTL
		}
		d.AddSource(h.Method)
	})
	e.enqueue(sc, ip)
}

// relink retient la carte réseau qui répond en ARP à une adresse. Si ce n'est
// plus celle du passage précédent, un autre appareil a repris l'adresse : sa
// fiche repart de zéro, sans rien hériter du précédent (nom, ports, type), et
// l'adresse est analysée à nouveau. Les annonces déjà reçues pendant ce
// passage viennent du nouvel appareil : elles sont rejouées sur sa fiche.
//
// Seules deux réponses ARP sont comparées : la MAC d'une fiche peut venir
// d'une annonce (châssis d'un commutateur, autre carte du même appareil) et
// différer de celle qui répond sur le lien sans que l'appareil ait changé.
func (e *Engine) relink(sc *scan, ip, mac string) {
	mac = oui.Normalize(mac)
	if mac == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	prev := e.linkMAC[ip]
	e.linkMAC[ip] = mac
	old := e.devices[ip]
	if prev == "" || prev == mac || old == nil || old.IsSelf {
		return
	}
	now := time.Now()
	d := &model.Device{Key: ip, IP: ip, MAC: mac, Type: model.TypeUnknown, FirstSeen: now, LastSeen: now}
	sc.mu.Lock()
	replay := sc.heard[ip]
	sc.queued[ip] = false
	sc.mu.Unlock()
	for _, f := range replay {
		f.Apply(d)
		d.AddSource(f.Protocol)
	}
	e.devices[ip] = d
	e.dirty[ip] = struct{}{}
}

// resolveMAC complète la fiche d'un hôte présent mais sans adresse MAC : le
// balayage ne l'a pas vu répondre à l'ARP, il n'est connu que par ses
// annonces ou par ses réponses. ask : l'interroger en ARP, seul cette fois ;
// sinon seule la table de voisinage du système est lue. Sans effet pour un
// hôte hors des réseaux du poste, dont la MAC ne lui parvient pas.
func (e *Engine) resolveMAC(sc *scan, key, ip string, ask bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || hostdisc.LinkOf(sc.links, addr) == nil {
		return
	}
	e.mu.Lock()
	d := e.devices[key]
	need := d != nil && d.MAC == "" && !d.IsSelf
	e.mu.Unlock()
	if !need {
		return
	}
	mac, method := e.lateMAC(addr, sc.links, ask)
	e.learnMAC(key, ip, mac, method)
}

// learnMAC inscrit sur une fiche l'adresse MAC apprise après coup. Si une
// autre carte répondait en ARP à cette adresse au passage précédent, rien
// n'est inscrit : dire qu'un appareil en a remplacé un autre revient au
// balayage (relink), pas à une ligne de la table de voisinage.
func (e *Engine) learnMAC(key, ip, mac, method string) bool {
	mac = oui.Normalize(mac)
	if mac == "" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	d := e.devices[key]
	if d == nil || d.MAC != "" {
		return false
	}
	if prev := e.linkMAC[ip]; prev != "" && prev != mac {
		return false
	}
	e.linkMAC[ip] = mac
	d.MAC = mac
	d.MACWhy = ""
	d.AddSource(method)
	e.dirty[key] = struct{}{}
	return true
}

// settleMACs, en fin de scan, relit une dernière fois la table de voisinage
// pour les hôtes vus pendant ce passage et restés sans adresse MAC — depuis
// leur analyse, Windows a pu l'apprendre — puis note sur ceux qui restent la
// raison de ce manque, pour que l'interface puisse la dire.
func (e *Engine) settleMACs(sc *scan) {
	type host struct{ key, ip string }
	missing := func() []host {
		e.mu.Lock()
		defer e.mu.Unlock()
		sc.mu.Lock()
		defer sc.mu.Unlock()
		var list []host
		for key, d := range e.devices {
			if d.MAC == "" && !d.IsSelf && d.Status != model.StatusGone && sc.seen[key] {
				list = append(list, host{key, d.IP})
			}
		}
		return list
	}
	for _, h := range missing() {
		e.resolveMAC(sc, h.key, h.ip, false)
	}
	for _, h := range missing() {
		why := model.MACWhySilent
		if addr, err := netip.ParseAddr(h.ip); err != nil || hostdisc.LinkOf(sc.links, addr) == nil {
			why = model.MACWhyOffLink
		}
		e.mu.Lock()
		if d := e.devices[h.key]; d != nil && d.MAC == "" && d.MACWhy != why {
			d.MACWhy = why
			e.dirty[h.key] = struct{}{}
		}
		e.mu.Unlock()
	}
}

// maxHeard borne les annonces gardées par adresse pendant un passage.
const maxHeard = 64

// enqueue programme l'analyse d'un hôte (une seule fois par scan).
func (e *Engine) enqueue(sc *scan, ip string) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	sc.seen[ip] = true
	if sc.queued[ip] || sc.closed {
		return
	}
	sc.queued[ip] = true
	select {
	case sc.queue <- ip:
	default: // file pleine : ne peut pas arriver, la file couvre toutes les cibles
	}
}

// update applique fn à la fiche d'une adresse (créée au besoin) et la marque
// à republier.
func (e *Engine) update(sc *scan, ip string, fn func(d *model.Device)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	d := e.devices[ip]
	if d == nil {
		now := time.Now()
		d = &model.Device{Key: ip, IP: ip, Type: model.TypeUnknown, FirstSeen: now, LastSeen: now}
		e.devices[ip] = d
	}
	fn(d)
	if d.MAC != "" {
		if n := oui.Normalize(d.MAC); n != "" {
			d.MAC = n
		}
		d.MACWhy = ""
	}
	if sc != nil && sc.network != nil && sc.network.Gateway == ip {
		d.IsGateway = true
	}
	e.dirty[ip] = struct{}{}
}

// onFinding intègre une observation d'un protocole de découverte.
func (e *Engine) onFinding(sc *scan, f discovery.Finding) {
	e.addFeed(f.Feed())
	ip := f.IP
	if ip == "" && f.MAC != "" {
		ip = e.keyByMAC(f.MAC)
	}
	if ip == "" {
		return
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	if sc != nil {
		if _, ok := sc.targetSet[a]; !ok {
			return // hors de la plage demandée : visible dans le flux uniquement
		}
	} else {
		e.mu.Lock()
		_, known := e.devices[ip]
		e.mu.Unlock()
		if !known {
			return
		}
	}
	if sc != nil {
		sc.mu.Lock()
		if sc.heard != nil && len(sc.heard[ip]) < maxHeard {
			sc.heard[ip] = append(sc.heard[ip], f)
		}
		sc.mu.Unlock()
	}
	e.update(sc, ip, func(d *model.Device) {
		d.Online = true
		if f.MAC != "" && d.MAC == "" {
			d.MAC = f.MAC
		}
		f.Apply(d)
		d.AddSource(f.Protocol)
	})
	// Une annonce captée sur le lien (LLDP, CDP, MNDP...) fait de son émetteur
	// un voisin direct de ce poste.
	if f.Neighbor != nil {
		e.mu.Lock()
		for key, d := range e.devices {
			if d.IsSelf {
				f.ApplyLocal(d)
				e.dirty[key] = struct{}{}
			}
		}
		e.mu.Unlock()
	}
	if sc != nil {
		e.enqueue(sc, ip)
	}
}

func (e *Engine) keyByMAC(mac string) string {
	mac = oui.Normalize(mac)
	if mac == "" {
		return ""
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, d := range e.devices {
		if d.MAC == mac && d.Status != model.StatusGone {
			return k
		}
	}
	return ""
}

const maxFeed = 2000

func (e *Engine) addFeed(it model.FeedItem) {
	if it.Time.IsZero() {
		it.Time = time.Now()
	}
	key := it.Protocol + "|" + it.IP + "|" + it.MAC + "|" + it.Summary
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, dup := e.feedKey[key]; dup {
		return
	}
	e.feedKey[key] = struct{}{}
	e.feed = append(e.feed, it)
	if len(e.feed) > maxFeed {
		e.feed = e.feed[len(e.feed)-maxFeed:]
	}
	e.feedNew = append(e.feedNew, it)
}

// deviceID calcule l'identifiant stable d'une fiche.
// identify fixe l'identifiant des fiches données (verrou tenu). Un appareil
// est reconnu à sa carte réseau, à défaut à son adresse. Quand une même carte
// porte plusieurs adresses parmi les fiches vivantes (alias, machine virtuelle
// en pont, appareils derrière un répéteur Wi-Fi qui présente sa propre MAC),
// chaque adresse garde sa fiche et son identifiant : c'est le registre qui
// dit laquelle était connue sous quel nom.
func (e *Engine) identify(list []*model.Device, alive func(key string, d *model.Device) bool) {
	shared := map[string][]string{}
	for _, d := range list {
		if d.MAC != "" {
			shared[d.MAC] = nil
		}
	}
	for key, d := range e.devices {
		if _, ok := shared[d.MAC]; ok && alive(key, d) {
			shared[d.MAC] = append(shared[d.MAC], d.IP)
		}
	}
	ids := make(map[string]map[string]string, len(shared))
	for mac, ips := range shared {
		ids[mac] = e.store.Identify(mac, ips)
	}
	for _, d := range list {
		switch {
		case d.MAC == "":
			d.ID = "ip:" + d.IP
		case ids[d.MAC][d.IP] != "":
			d.ID = ids[d.MAC][d.IP]
		default:
			d.ID = "mac:" + d.MAC
		}
	}
}

// notGone : les fiches vivantes hors scan (verrou tenu).
func notGone(_ string, d *model.Device) bool { return d.Status != model.StatusGone }

// flush recalcule les champs déduits des fiches modifiées et les publie.
func (e *Engine) flush(sc *scan) {
	e.mu.Lock()
	var out []model.Device
	var changed []*model.Device
	for key := range e.dirty {
		if d := e.devices[key]; d != nil && d.Status != model.StatusGone {
			changed = append(changed, d)
		}
	}
	e.identify(changed, notGone)
	for key := range e.dirty {
		d := e.devices[key]
		if d == nil {
			continue
		}
		e.prepare(d)
		out = append(out, cloneDevice(d))
	}
	e.dirty = map[string]struct{}{}
	feed := e.feedNew
	e.feedNew = nil
	var state model.ScanState
	if sc != nil {
		found := 0
		for _, d := range e.devices {
			if d.Status != model.StatusGone {
				found++
			}
		}
		e.state.Probed = int(sc.probed.Load())
		e.state.Found = found
		e.state.Analyzed = int(sc.done.Load())
		e.state.Progress = progress(e.state)
		e.state.DurationMs = time.Since(e.state.StartedAt).Milliseconds()
	}
	state = e.state
	e.mu.Unlock()

	if len(out) > 0 {
		sortDevices(out)
		e.emit.Emit(EventDevices, out)
	}
	if len(feed) > 0 {
		e.emit.Emit(EventFeed, feed)
	}
	if sc != nil {
		e.emit.Emit(EventState, state)
	}
}

// prepare met à jour les champs déduits d'une fiche dont l'identifiant vient
// d'être fixé par identify (verrou tenu).
func (e *Engine) prepare(d *model.Device) {
	if d.Status == model.StatusGone {
		return
	}
	d.Meta = e.store.MetaOf(d.ID, d.IP, e.state.Network)
	classify.Apply(d)
	sort.Slice(d.Ports, func(i, j int) bool { return d.Ports[i].Number < d.Ports[j].Number })
	sort.Slice(d.TLS, func(i, j int) bool { return d.TLS[i].Port < d.TLS[j].Port })
}

func progress(s model.ScanState) float64 {
	if s.Total == 0 {
		return 0
	}
	p := 0.35 * float64(s.Probed) / float64(s.Total)
	if s.Found > 0 {
		ratio := float64(s.Analyzed) / float64(s.Found)
		if ratio > 1 {
			ratio = 1
		}
		// Tant que la recherche continue, le nombre d'hôtes n'est pas définitif.
		if s.Phase == model.PhaseDiscovery {
			ratio *= float64(s.Probed) / float64(s.Total)
		}
		p += 0.55 * ratio
	} else if s.Phase != model.PhaseDiscovery {
		p += 0.55
	}
	switch s.Phase {
	case model.PhaseTopology:
		p = 0.92
	case model.PhaseDone:
		p = 1
	}
	if p > 1 {
		p = 1
	}
	return p
}

func (e *Engine) setPhase(sc *scan, phase string) {
	e.mu.Lock()
	e.state.Phase = phase
	e.mu.Unlock()
	e.flush(sc)
}

// finish clôt le scan : rapprochement avec l'historique, enregistrement,
// publication de l'état final.
func (e *Engine) finish(sc *scan) {
	// L'identité d'une fiche dépend de sa MAC : dernière lecture avant de
	// comparer le passage au registre.
	e.settleMACs(sc)
	cancelled := sc.ctx.Err() != nil
	e.mu.Lock()
	var live []*model.Device
	isLive := map[string]bool{}
	for key, d := range e.devices {
		if d.Status == model.StatusGone && strings.HasPrefix(key, "gone:") {
			continue
		}
		if sc.opts.Refresh {
			// Mise à jour sur place : ce qui n'a pas été revu passe hors ligne,
			// sauf si le passage a été interrompu avant d'avoir tout revu.
			sc.mu.Lock()
			seen := sc.seen[key]
			sc.mu.Unlock()
			if !seen {
				if !cancelled {
					d.Online = false
				}
				continue
			}
			if d.Status == model.StatusGone {
				d.Status = "" // de retour : sa fiche est recalculée
			}
		}
		live = append(live, d)
		isLive[key] = true
	}
	alive := func(key string, _ *model.Device) bool { return isLive[key] }
	if cancelled {
		alive = notGone // les fiches non revues restent ce qu'elles étaient
	}
	e.identify(live, alive)
	var removed []string
	if sc.opts.Refresh && !cancelled {
		// Un appareil qui a changé d'adresse n'a qu'une fiche : celle de son
		// ancienne adresse, que plus rien n'occupe, s'efface.
		ids := make(map[string]bool, len(live))
		for _, d := range live {
			ids[d.ID] = true
		}
		for key, d := range e.devices {
			if !isLive[key] && !strings.HasPrefix(key, "gone:") && ids[d.ID] {
				delete(e.devices, key)
				delete(e.linkMAC, key)
				delete(e.dirty, key)
				removed = append(removed, key)
			}
		}
	}
	for _, d := range live {
		e.prepare(d)
	}
	state := e.state
	e.mu.Unlock()
	if len(removed) > 0 {
		sort.Strings(removed)
		e.emit.Emit(EventRemoved, removed)
	}

	var gone []model.Device
	if !cancelled {
		gone = e.store.Reconcile(state.Network, state.StartedAt, live)
	}

	e.mu.Lock()
	if !cancelled {
		liveIDs := map[string]bool{}
		for _, d := range live {
			liveIDs[d.ID] = true
		}
		// En mode rafraîchissement, les fiches non revues restent affichées
		// hors ligne ; les autres « disparus » viennent du registre.
		for key, d := range e.devices {
			if !liveIDs[d.ID] {
				if sc.opts.Refresh && !strings.HasPrefix(key, "gone:") {
					d.Status = model.StatusGone
					liveIDs[d.ID] = true
				}
			}
		}
		for i := range gone {
			g := gone[i]
			if liveIDs[g.ID] {
				continue
			}
			e.devices[g.Key] = &g
		}
	}
	all := make([]model.Device, 0, len(e.devices))
	summary := model.ScanSummary{
		ID: state.ID, StartedAt: state.StartedAt, Targets: state.Targets, Network: state.Network,
		Profile: state.Profile, Monitor: state.Monitor, ByType: map[string]int{},
	}
	for _, d := range e.devices {
		all = append(all, cloneDevice(d))
		switch d.Status {
		case model.StatusGone:
			summary.Gone++
			continue
		case model.StatusNew:
			summary.New++
		case model.StatusChanged:
			summary.Changed++
		}
		summary.Devices++
		summary.ByType[d.Type]++
	}
	sortDevices(all)
	e.dirty = map[string]struct{}{}
	e.state.Running = false
	e.state.FinishedAt = time.Now()
	e.state.DurationMs = e.state.FinishedAt.Sub(e.state.StartedAt).Milliseconds()
	e.state.Found = summary.Devices
	e.state.Analyzed = summary.Devices
	e.state.Probed = e.state.Total
	if cancelled {
		e.state.Phase = model.PhaseCancelled
	} else {
		e.state.Phase = model.PhaseDone
		e.state.Progress = 1
	}
	summary.DurationMs = e.state.DurationMs
	final := e.state
	e.cancel = nil
	onFinish := e.OnFinish
	e.mu.Unlock()

	if !cancelled && summary.Devices > 0 {
		_ = e.store.SaveSnapshot(model.Snapshot{Summary: summary, Devices: all})
	}
	e.emit.Emit(EventDevices, all)
	e.emit.Emit(EventState, final)
	if !cancelled && onFinish != nil {
		onFinish(final, all)
	}
}

// Rescan relance l'analyse complète d'un seul hôte, hors scan.
func (e *Engine) Rescan(key string, deep bool) error {
	e.mu.Lock()
	d := e.devices[key]
	running := e.state.Running
	e.mu.Unlock()
	if d == nil {
		return fmt.Errorf("appareil inconnu : %s", key)
	}
	if running {
		return errors.New("un scan est en cours")
	}
	ip := d.IP
	settings := e.store.Settings()
	profile := model.ProfileStandard
	if deep {
		profile = model.ProfileDeep
	}
	ports, err := portscan.Ports(profile, "")
	if err != nil {
		return err
	}
	nets, _ := netinfo.Networks()
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return err
	}
	sc := &scan{
		ctx: context.Background(), settings: settings, profile: profile,
		targets: []netip.Addr{a}, targetSet: map[netip.Addr]struct{}{a: {}},
		nets: nets, network: netinfo.FindNetwork(nets, a), ports: ports,
		queued: map[string]bool{}, seen: map[string]bool{}, nmapSem: make(chan struct{}, 1),
		localIPs: map[string]*model.Network{},
	}
	sc.links = arpLinks(nets, sc.network)
	if deep && settings.Nmap.Enabled {
		if path, _, ok := nmap.Find(settings.Nmap.Path); ok {
			sc.nmapPath = path
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	sc.ctx = ctx
	run := &rescanRun{cancel: cancel, done: make(chan struct{})}
	e.mu.Lock()
	e.rescans[run] = struct{}{}
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.rescans, run)
		e.mu.Unlock()
		close(run.done)
	}()
	// La fiche est republiée pendant l'analyse.
	stop := make(chan struct{})
	go func() {
		defer crashlog.Recover("engine.Rescan")
		t := time.NewTicker(300 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				e.flush(nil)
			case <-stop:
				return
			}
		}
	}()
	if rtt, ttl, ok := hostdisc.Ping(ctx, a, time.Duration(settings.PingTimeoutMs)*time.Millisecond); ok {
		e.update(sc, key, func(d *model.Device) {
			d.Online = true
			d.RTTMs = float64(rtt.Microseconds()) / 1000
			if ttl > 0 {
				d.TTL = ttl
			}
		})
	}
	e.enrichKey(sc, key, ip)
	close(stop)
	e.flush(nil)
	return nil
}

// Refresh recalcule et republie une fiche (après une modification de ses
// métadonnées par l'utilisateur).
func (e *Engine) Refresh(id string) {
	e.mu.Lock()
	for key, d := range e.devices {
		if d.ID == id {
			if d.Status == model.StatusGone {
				d.Meta = e.store.Meta(id)
				if d.Meta != nil && d.Meta.CustomName != "" {
					d.Name = d.Meta.CustomName
				}
			}
			e.dirty[key] = struct{}{}
		}
	}
	e.mu.Unlock()
	e.flush(nil)
}

// RefreshAll recalcule et republie toutes les fiches (la base de
// connaissances a changé).
func (e *Engine) RefreshAll() {
	e.mu.Lock()
	for key, d := range e.devices {
		if d.Status != model.StatusGone {
			e.dirty[key] = struct{}{}
		}
	}
	e.mu.Unlock()
	e.flush(nil)
}

// SetTLS enregistre un rapport SSL/TLS refait à la demande sur une fiche.
func (e *Engine) SetTLS(ip string, rep *model.TLSReport) {
	if rep == nil {
		return
	}
	e.mu.Lock()
	d := e.devices[ip]
	if d != nil {
		upsertTLS(d, *rep)
		e.dirty[ip] = struct{}{}
	}
	e.mu.Unlock()
	if d != nil {
		e.flush(nil)
	}
}

// SetUDP enregistre sur une fiche les services UDP relevés à la demande.
// probed liste les ports interrogés : ceux qui n'ont pas répondu cette fois
// quittent la fiche, les autres ports UDP n'y sont pas touchés.
func (e *Engine) SetUDP(ip string, probed []int, found []model.Port) {
	asked := make(map[int]bool, len(probed))
	for _, p := range probed {
		asked[p] = true
	}
	e.mu.Lock()
	d := e.devices[ip]
	if d != nil {
		ports := d.Ports[:0]
		for _, p := range d.Ports {
			if p.Proto != "udp" || !asked[p.Number] {
				ports = append(ports, p)
			}
		}
		for _, p := range found {
			p.Proto = "udp"
			ports = append(ports, p)
		}
		d.Ports = ports
		sort.SliceStable(d.Ports, func(i, j int) bool { return d.Ports[i].Number < d.Ports[j].Number })
		d.AddSource("udp")
		e.dirty[ip] = struct{}{}
	}
	e.mu.Unlock()
	if d != nil {
		e.flush(nil)
	}
}

// SetFeed remplace le flux de découverte affiché (réseau de démonstration).
func (e *Engine) SetFeed(items []model.FeedItem) {
	e.mu.Lock()
	e.feed = append([]model.FeedItem(nil), items...)
	e.feedNew = nil
	e.mu.Unlock()
	e.emit.Emit(EventFeed, items)
}

// Remove retire une fiche de la liste affichée.
func (e *Engine) Remove(key string) {
	e.mu.Lock()
	delete(e.devices, key)
	delete(e.linkMAC, key)
	e.mu.Unlock()
}

// Clear vide la liste affichée, le flux et l'avancement : l'état d'un
// premier lancement. Refusé pendant un scan.
func (e *Engine) Clear() error {
	e.mu.Lock()
	if e.state.Running {
		e.mu.Unlock()
		return errors.New("un scan est en cours")
	}
	e.devices = map[string]*model.Device{}
	e.linkMAC = map[string]string{}
	e.loaded = false
	e.dirty = map[string]struct{}{}
	e.feed, e.feedNew = nil, nil
	e.feedKey = map[string]struct{}{}
	e.state = model.ScanState{Phase: model.PhaseIdle}
	state := e.state
	e.mu.Unlock()
	e.emit.Emit(EventReset, state)
	e.emit.Emit(EventFeed, []model.FeedItem{})
	e.emit.Emit(EventState, state)
	return nil
}

// LoadSnapshot remplace la liste affichée par un scan de l'historique.
func (e *Engine) LoadSnapshot(snap model.Snapshot) error {
	e.mu.Lock()
	if e.state.Running {
		e.mu.Unlock()
		return errors.New("un scan est en cours")
	}
	e.devices = map[string]*model.Device{}
	e.linkMAC = map[string]string{}
	e.loaded = true
	e.dirty = map[string]struct{}{}
	e.feed, e.feedNew = nil, nil
	e.feedKey = map[string]struct{}{}
	for i := range snap.Devices {
		d := snap.Devices[i]
		if d.Key == "" {
			d.Key = d.IP
		}
		e.devices[d.Key] = &d
	}
	e.state = model.ScanState{
		ID: snap.Summary.ID, Phase: model.PhaseDone, Profile: snap.Summary.Profile,
		Targets: snap.Summary.Targets, Network: snap.Summary.Network,
		Total: snap.Summary.Devices, Probed: snap.Summary.Devices, Found: snap.Summary.Devices,
		Analyzed: snap.Summary.Devices, Progress: 1, StartedAt: snap.Summary.StartedAt,
		FinishedAt: snap.Summary.StartedAt.Add(time.Duration(snap.Summary.DurationMs) * time.Millisecond),
		DurationMs: snap.Summary.DurationMs,
	}
	state := e.state
	e.mu.Unlock()
	e.emit.Emit(EventReset, state)
	e.emit.Emit(EventDevices, e.Devices())
	e.emit.Emit(EventState, state)
	return nil
}

// StartListen lance l'écoute passive des annonces (flux en direct).
func (e *Engine) StartListen(iface string) error {
	e.mu.Lock()
	if e.listenCancel != nil {
		e.mu.Unlock()
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.listenCancel = cancel
	e.mu.Unlock()

	nets, _ := netinfo.Networks()
	var n *model.Network
	for i := range nets {
		if nets[i].Name == iface {
			n = &nets[i]
		}
	}
	if n == nil {
		n = netinfo.Default(nets)
	}
	opts := e.discoveryOptions(n, e.store.Settings())
	go func() {
		defer crashlog.Recover("engine.StartListen")
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		go func() {
			defer crashlog.Recover("engine.StartListen")
			_ = discovery.Listen(ctx, opts, func(f discovery.Finding) { e.onFinding(nil, f) })
		}()
		for {
			select {
			case <-t.C:
				if !e.Running() {
					e.flush(nil)
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return nil
}

// StopListen arrête l'écoute passive.
func (e *Engine) StopListen() {
	e.mu.Lock()
	cancel := e.listenCancel
	e.listenCancel = nil
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Listening indique si l'écoute passive est active.
func (e *Engine) Listening() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.listenCancel != nil
}

func cloneDevice(d *model.Device) model.Device {
	var out model.Device
	b, err := json.Marshal(d)
	if err != nil {
		return *d
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return *d
	}
	return out
}

func sortDevices(list []model.Device) {
	sort.Slice(list, func(i, j int) bool {
		a, errA := netip.ParseAddr(list[i].IP)
		b, errB := netip.ParseAddr(list[j].IP)
		if errA != nil || errB != nil {
			return list[i].IP < list[j].IP
		}
		if a != b {
			return a.Less(b)
		}
		return list[i].Key < list[j].Key
	})
}

// arpLinks rend les sous-réseaux où une réponse ARP fait preuve, celui de
// l'interface du scan en tête : chaque cible est interrogée depuis la carte
// de son propre sous-réseau.
//
// Deux sortes d'interfaces en sont écartées. Celles qui n'ont pas d'adresse
// matérielle (WireGuard, tunnels IP) n'ont pas d'ARP du tout. Les cartes VPN
// qui en ont une (TAP) répondent elles-mêmes à la place de toutes les
// adresses : chaque adresse du tunnel paraîtrait occupée. Pour leurs
// cibles, l'ICMP et le TCP décident.
func arpLinks(nets []model.Network, first *model.Network) []hostdisc.Link {
	var links []hostdisc.Link
	add := func(n *model.Network) {
		if n.MAC == "" || n.Kind == "vpn" {
			return
		}
		prefix, err := netip.ParsePrefix(n.CIDR)
		if err != nil {
			return
		}
		src, err := netip.ParseAddr(n.IP)
		if err != nil {
			return
		}
		links = append(links, hostdisc.Link{Prefix: prefix, Source: src, Index: n.Index})
	}
	if first != nil {
		add(first)
	}
	for i := range nets {
		if first != nil && nets[i].Name == first.Name && nets[i].IP == first.IP {
			continue
		}
		add(&nets[i])
	}
	return links
}
