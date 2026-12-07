package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/engine"
	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/netinfo"
	"github.com/altzone/lanterne/internal/store"
)

// monitor relance périodiquement un scan rapide et signale les changements.
type monitor struct {
	app *App

	mu     sync.Mutex
	state  model.MonitorState
	cfg    model.MonitorSettings
	cancel context.CancelFunc
	online map[string]bool // présence de chaque appareil au passage précédent
	first  bool            // le premier passage sert de référence
}

func newMonitor(a *App) *monitor {
	return &monitor{app: a, online: map[string]bool{}}
}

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

func (m *monitor) start(cfg model.MonitorSettings) (model.MonitorState, error) {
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
	settings := m.app.store.Settings()
	settings.Monitor = cfg
	// Un mot de passe que Windows n'a pas pu chiffrer n'empêche pas de surveiller.
	if _, err := m.app.store.SaveSettings(settings); err != nil && !errors.Is(err, store.ErrSecretsNotSaved) {
		return m.snapshot(), err
	}

	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.cfg = cfg
	m.cancel = cancel
	m.first = true
	m.online = map[string]bool{}
	m.state.Running = true
	m.state.Targets = cfg.Targets
	m.state.LastError = ""
	m.state.NextRun = time.Now()
	m.mu.Unlock()

	// Les appareils déjà affichés servent de référence de présence.
	if st := m.app.engine.State(); st.Targets == cfg.Targets {
		m.mu.Lock()
		for _, d := range m.app.engine.Devices() {
			if d.Status != model.StatusGone {
				m.online[d.ID] = d.Online
			}
		}
		m.first = len(m.online) == 0
		m.mu.Unlock()
	}

	go m.loop(ctx, cfg)
	m.publish()
	return m.snapshot(), nil
}

func (m *monitor) stop() {
	m.mu.Lock()
	cancel := m.cancel
	m.cancel = nil
	m.state.Running = false
	m.mu.Unlock()
	if cancel != nil {
		cancel()
		m.publish()
	}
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
	refresh := m.app.engine.State().Targets == cfg.Targets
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
	m.mu.Lock()
	cfg := m.cfg
	now := time.Now()
	var events []model.MonitorEvent
	current := map[string]bool{}
	for _, d := range devices {
		online := d.Online && d.Status != model.StatusGone
		current[d.ID] = online
		was, known := m.online[d.ID]
		switch {
		case d.Status == model.StatusNew:
			events = append(events, model.MonitorEvent{Time: now, Kind: "new", Device: d})
		case !m.first && known && was && !online:
			events = append(events, model.MonitorEvent{Time: now, Kind: "gone", Device: d})
		case !m.first && known && !was && online:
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
