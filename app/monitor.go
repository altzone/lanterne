package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/engine"
	"github.com/altzone/lanterne/internal/hostdisc"
	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/netinfo"
	"github.com/altzone/lanterne/internal/oui"
	"github.com/altzone/lanterne/internal/store"
)

// monitor relance périodiquement un scan rapide et signale les changements.
type monitor struct {
	app *App

	mu     sync.Mutex
	state  model.MonitorState
	cfg    model.MonitorSettings
	cancel context.CancelFunc
	done   chan struct{}   // fermé quand la boucle en cours s'est arrêtée
	online map[string]bool // présence de chaque appareil au passage précédent
	first  bool            // le premier passage sert de référence

	// Accès au système, remplacés dans les tests.
	networks func() ([]model.Network, error)
	arp      func(ip, src netip.Addr) (string, error)
}

func newMonitor(a *App) *monitor {
	return &monitor{app: a, online: map[string]bool{}, networks: netinfo.Networks, arp: hostdisc.ARPLookup}
}

// Raisons pour lesquelles un passage n'a rien signalé (MonitorState.LastError) ;
// l'interface les traduit.
const (
	monitorAway   = "away"     // ce poste n'est plus sur le réseau surveillé
	monitorOther  = "othernet" // même plage d'adresses, mais un autre réseau
	monitorSilent = "silent"   // plus rien ne répond : la liaison du poste est en cause
)

const maxMonitorEvents = 300

func (m *monitor) snapshot() model.MonitorState {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.state
	s.Events = append([]model.MonitorEvent(nil), m.state.Events...)
	if s.Events == nil {
		s.Events = []model.MonitorEvent{}
	}
	return s
}

// localNetwork rend le réseau de ce poste qui contient les cibles (nil si
// elles ne sont pas sur un réseau directement connecté). Un tunnel VPN ne
// compte pas : il peut annoncer la plage d'un réseau qu'on a quitté.
func (m *monitor) localNetwork(targets string) *model.Network {
	list, err := netinfo.ParseTargets(targets)
	if err != nil || len(list) == 0 {
		return nil
	}
	nets, _ := m.networks()
	for i := range nets {
		p, err := netip.ParsePrefix(nets[i].CIDR)
		if err == nil && nets[i].Kind != "vpn" && p.Contains(list[0]) {
			return &nets[i]
		}
	}
	return nil
}

// gatewayMAC interroge en ARP le routeur d'un réseau ("" sans réponse).
func (m *monitor) gatewayMAC(n *model.Network, gateway string) string {
	gw, err := netip.ParseAddr(gateway)
	if err != nil {
		return ""
	}
	src, _ := netip.ParseAddr(n.IP)
	mac, err := m.arp(gw, src)
	if err != nil {
		return ""
	}
	return oui.Normalize(mac)
}

// learn relève le réseau où la surveillance est lancée.
func (m *monitor) learn(cfg *model.MonitorSettings) {
	cfg.OnLink, cfg.GatewayIP, cfg.GatewayMAC = false, "", ""
	n := m.localNetwork(cfg.Targets)
	if n == nil {
		return
	}
	cfg.OnLink = true
	if mac := m.gatewayMAC(n, n.Gateway); mac != "" {
		cfg.GatewayIP, cfg.GatewayMAC = n.Gateway, mac
	}
}

// away dit pourquoi un passage n'aurait pas de sens ("" : rien ne s'y
// oppose). Un portable emporté ailleurs ne doit pas annoncer la disparition
// de tout le réseau, ni prendre pour nouveaux les appareils d'un autre réseau
// qui utilise la même plage d'adresses.
func (m *monitor) away(cfg model.MonitorSettings) string {
	if !cfg.OnLink {
		return "" // cibles atteintes par un routeur : rien à vérifier ici
	}
	n := m.localNetwork(cfg.Targets)
	if n == nil {
		return monitorAway
	}
	if cfg.GatewayMAC == "" {
		return ""
	}
	// Seule une autre carte qui répond à l'adresse du routeur prouve un autre
	// réseau ; un routeur muet (redémarrage) n'interrompt pas la surveillance.
	if mac := m.gatewayMAC(n, cfg.GatewayIP); mac != "" && mac != cfg.GatewayMAC {
		return monitorOther
	}
	return ""
}

// start lance la surveillance. explicit : à la demande de l'utilisateur, qui
// est alors sur le réseau à surveiller ; sinon c'est une reprise au lancement
// et le réseau relevé à ce moment-là reste la référence.
func (m *monitor) start(cfg model.MonitorSettings, explicit bool) (model.MonitorState, error) {
	if cfg.IntervalMin < 1 {
		cfg.IntervalMin = 10
	}
	if strings.TrimSpace(cfg.Targets) == "" {
		// Par défaut : le réseau du scan affiché, sinon celui de l'interface
		// principale.
		if st := m.app.engine.State(); st.Targets != "" {
			cfg.Targets = st.Targets
		} else {
			nets, _ := netinfo.Networks()
			if def := netinfo.Default(nets); def != nil {
				cfg.Targets = def.ScanCIDR
			}
		}
	}
	if _, err := netinfo.ParseTargets(cfg.Targets); err != nil {
		return m.snapshot(), err
	}
	m.stop()
	cfg.Enabled = true
	if explicit {
		m.learn(&cfg)
	}
	settings := m.app.store.Settings()
	settings.Monitor = cfg
	// Un mot de passe que Windows n'a pas pu chiffrer n'empêche pas de surveiller.
	if _, err := m.app.store.SaveSettings(settings); err != nil && !errors.Is(err, store.ErrSecretsNotSaved) {
		return m.snapshot(), err
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	m.mu.Lock()
	m.cfg = cfg
	m.cancel = cancel
	m.done = done
	m.first = true
	m.online = map[string]bool{}
	m.state.Running = true
	m.state.Targets = cfg.Targets
	m.state.LastError = ""
	m.state.NextRun = time.Now()
	m.mu.Unlock()

	// Les appareils déjà affichés servent de référence de présence, s'ils
	// viennent d'un scan de ce réseau et non de l'historique.
	if m.app.engine.Refreshable(cfg.Targets) {
		m.mu.Lock()
		for _, d := range m.app.engine.Devices() {
			if d.Status != model.StatusGone && !d.IsSelf && d.ID != "" {
				m.online[d.ID] = m.online[d.ID] || d.Online
			}
		}
		m.first = len(m.online) == 0
		m.mu.Unlock()
	}

	go func() {
		defer close(done)
		m.loop(ctx, cfg)
	}()
	m.publish()
	return m.snapshot(), nil
}

// stop arrête la surveillance et attend la fin de sa boucle : un passage en
// cours est interrompu, et deux boucles ne se chevauchent jamais.
func (m *monitor) stop() {
	m.mu.Lock()
	cancel, done := m.cancel, m.done
	m.cancel, m.done = nil, nil
	m.state.Running = false
	m.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
		m.publish()
	}
}

// reset arrête la surveillance et oublie ce qu'elle a observé.
func (m *monitor) reset() {
	m.stop()
	m.mu.Lock()
	m.state = model.MonitorState{}
	m.cfg = model.MonitorSettings{}
	m.online = map[string]bool{}
	m.first = false
	m.mu.Unlock()
	m.publish()
}

func (m *monitor) publish() {
	m.app.platform.Emit("monitor:state", m.snapshot())
}

func (m *monitor) loop(ctx context.Context, cfg model.MonitorSettings) {
	defer crashlog.Recover("app.monitor")
	interval := time.Duration(cfg.IntervalMin) * time.Minute
	for {
		m.pass(ctx, cfg)
		next := time.Now().Add(interval)
		m.mu.Lock()
		m.state.NextRun = next
		m.mu.Unlock()
		m.publish()
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// pass lance un scan rapide en mode rafraîchissement et attend sa fin.
func (m *monitor) pass(ctx context.Context, cfg model.MonitorSettings) {
	// Un scan manuel en cours a la priorité.
	for m.app.engine.Running() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
	if why := m.away(cfg); why != "" {
		m.mu.Lock()
		m.state.LastError = why
		m.mu.Unlock()
		return
	}
	// Une liste relue de l'historique ou la démonstration est remplacée.
	refresh := m.app.engine.Refreshable(cfg.Targets)
	m.app.demo.Store(false)
	_, err := m.app.engine.Start(model.ScanRequest{
		Targets: cfg.Targets, Interface: cfg.Interface, Profile: model.ProfileQuick,
	}, engine.StartOptions{Monitor: true, Refresh: refresh})
	if err != nil {
		m.mu.Lock()
		m.state.LastError = err.Error()
		m.mu.Unlock()
		return
	}
	done := make(chan struct{})
	go func() {
		defer crashlog.Recover("app.pass")
		m.app.engine.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		m.app.engine.Stop()
	}
}

// onScanFinished compare le résultat d'un passage au précédent.
func (m *monitor) onScanFinished(state model.ScanState, devices []model.Device) {
	if !state.Monitor {
		return
	}
	// Présence par appareil, ce poste excepté : s'il a plusieurs fiches, il
	// est présent dès que l'une l'est, et c'est elle qui le décrit.
	type presence struct {
		online bool
		device model.Device
	}
	seen := map[string]*presence{}
	var order []string
	for _, d := range devices {
		if d.IsSelf || d.ID == "" {
			continue
		}
		online := d.Online && d.Status != model.StatusGone
		p := seen[d.ID]
		switch {
		case p == nil:
			seen[d.ID] = &presence{online, d}
			order = append(order, d.ID)
		case online && !p.online:
			p.online, p.device = true, d
		}
	}
	current := make(map[string]bool, len(seen))
	nowOnline := 0
	for id, p := range seen {
		current[id] = p.online
		if p.online {
			nowOnline++
		}
	}

	m.mu.Lock()
	cfg := m.cfg
	now := time.Now()
	wasOnline := 0
	for _, on := range m.online {
		if on {
			wasOnline++
		}
	}
	// Tout a cessé de répondre d'un coup : c'est la liaison de ce poste qui
	// est en cause (Wi-Fi coupé, câble débranché), pas chaque appareil. Rien
	// n'est signalé et la référence de présence est gardée pour la suite.
	if !m.first && wasOnline >= 2 && nowOnline == 0 {
		m.state.LastRun = now
		m.state.Runs++
		m.state.LastError = monitorSilent
		m.mu.Unlock()
		m.publish()
		return
	}
	var events []model.MonitorEvent
	for _, id := range order {
		p := seen[id]
		d := p.device
		was, known := m.online[id]
		switch {
		case d.Status == model.StatusNew:
			events = append(events, model.MonitorEvent{Time: now, Kind: "new", Device: d})
		case !m.first && known && was && !p.online:
			events = append(events, model.MonitorEvent{Time: now, Kind: "gone", Device: d})
		case !m.first && known && !was && p.online:
			events = append(events, model.MonitorEvent{Time: now, Kind: "back", Device: d})
		case d.Status == model.StatusChanged && len(d.Changes) > 0:
			events = append(events, model.MonitorEvent{Time: now, Kind: "changed", Device: d, Detail: d.Changes})
		}
	}
	m.online = current
	m.first = false
	m.state.LastRun = now
	m.state.Runs++
	m.state.LastError = ""
	m.state.Events = append(events, m.state.Events...)
	if len(m.state.Events) > maxMonitorEvents {
		m.state.Events = m.state.Events[:maxMonitorEvents]
	}
	m.mu.Unlock()

	if len(events) > 0 {
		m.app.platform.Emit("monitor:events", events)
		m.notify(cfg, events)
	}
	m.publish()
}

// notify regroupe les événements en une notification par nature.
func (m *monitor) notify(cfg model.MonitorSettings, events []model.MonitorEvent) {
	lang := m.app.store.Settings().Language
	groups := map[string][]string{}
	for _, ev := range events {
		label := ev.Device.Name
		if label == "" {
			label = ev.Device.Vendor
		}
		if label == "" {
			label = ev.Device.IP
		} else {
			label += " (" + ev.Device.IP + ")"
		}
		groups[ev.Kind] = append(groups[ev.Kind], label)
	}
	send := func(kind string, enabled bool, one, many string) {
		list := groups[kind]
		if !enabled || len(list) == 0 {
			return
		}
		title := one
		if len(list) > 1 {
			title = fmt.Sprintf(many, len(list))
		}
		body := strings.Join(list, ", ")
		if len(list) > 4 {
			body = strings.Join(list[:4], ", ") + "…"
		}
		m.app.platform.Notify(title, body)
	}
	if lang == "en" {
		send("new", cfg.NotifyNew, "New device on the network", "%d new devices on the network")
		send("gone", cfg.NotifyGone, "Device went offline", "%d devices went offline")
		send("back", cfg.NotifyGone, "Device back online", "%d devices back online")
		send("changed", cfg.NotifyChanged, "Device changed", "%d devices changed")
		return
	}
	send("new", cfg.NotifyNew, "Nouvel appareil sur le réseau", "%d nouveaux appareils sur le réseau")
	send("gone", cfg.NotifyGone, "Appareil hors ligne", "%d appareils hors ligne")
	send("back", cfg.NotifyGone, "Appareil de retour", "%d appareils de retour")
	send("changed", cfg.NotifyChanged, "Appareil modifié", "%d appareils modifiés")
}
