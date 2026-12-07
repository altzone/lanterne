package app

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/altzone/lanterne/internal/model"
)

const (
	homeLAN   = "192.168.1.0/24"
	homeGW    = "192.168.1.1"
	homeGWMAC = "AA:AA:AA:00:00:01"
)

func homeNet() model.Network {
	return model.Network{Name: "Wi-Fi", Kind: "wifi", IP: "192.168.1.50", CIDR: homeLAN, Gateway: homeGW}
}

// fakeLink remplace l'accès au système de la surveillance.
func fakeLink(m *monitor, nets []model.Network, gwMAC string) {
	m.networks = func() ([]model.Network, error) { return nets, nil }
	m.arp = func(ip, _ netip.Addr) (string, error) {
		if gwMAC == "" {
			return "", errors.New("pas de réponse")
		}
		return gwMAC, nil
	}
}

func TestMonitorLearn(t *testing.T) {
	a, _ := newApp(t)
	m := a.monitor

	fakeLink(m, []model.Network{homeNet()}, "aa-aa-aa-00-00-01")
	cfg := model.MonitorSettings{Targets: homeLAN, GatewayMAC: "ancienne"}
	m.learn(&cfg)
	if !cfg.OnLink || cfg.GatewayIP != homeGW || cfg.GatewayMAC != homeGWMAC {
		t.Errorf("réseau relevé : %+v", cfg)
	}

	// Routeur muet : le réseau est connu, sans preuve de son identité.
	fakeLink(m, []model.Network{homeNet()}, "")
	m.learn(&cfg)
	if !cfg.OnLink || cfg.GatewayMAC != "" {
		t.Errorf("routeur muet : %+v", cfg)
	}

	// Cibles atteintes par un routeur : rien à relever.
	cfg = model.MonitorSettings{Targets: "10.20.30.0/24"}
	m.learn(&cfg)
	if cfg.OnLink || cfg.GatewayMAC != "" {
		t.Errorf("cibles routées : %+v", cfg)
	}
}

func TestMonitorAway(t *testing.T) {
	a, _ := newApp(t)
	m := a.monitor
	cfg := model.MonitorSettings{Targets: homeLAN, OnLink: true, GatewayIP: homeGW, GatewayMAC: homeGWMAC}
	vpn := model.Network{Name: "VPN", Kind: "vpn", IP: "192.168.1.200", CIDR: "192.168.0.0/16"}
	cafe := model.Network{Name: "Wi-Fi", Kind: "wifi", IP: "10.0.0.7", CIDR: "10.0.0.0/24", Gateway: "10.0.0.1"}

	cases := []struct {
		name  string
		nets  []model.Network
		gwMAC string
		cfg   model.MonitorSettings
		want  string
	}{
		{"à la maison", []model.Network{homeNet()}, homeGWMAC, cfg, ""},
		{"routeur muet", []model.Network{homeNet()}, "", cfg, ""},
		{"autre réseau, mêmes adresses", []model.Network{homeNet()}, "BB:BB:BB:00:00:02", cfg, monitorOther},
		{"ailleurs", []model.Network{cafe}, "BB:BB:BB:00:00:02", cfg, monitorAway},
		{"sans réseau", nil, "", cfg, monitorAway},
		{"ailleurs, VPN vers la maison", []model.Network{cafe, vpn}, homeGWMAC, cfg, monitorAway},
		{"cibles routées", []model.Network{cafe}, "", model.MonitorSettings{Targets: homeLAN}, ""},
		{"routeur jamais identifié", []model.Network{homeNet()}, "BB:BB:BB:00:00:02", model.MonitorSettings{Targets: homeLAN, OnLink: true}, ""},
	}
	for _, c := range cases {
		fakeLink(m, c.nets, c.gwMAC)
		if got := m.away(c.cfg); got != c.want {
			t.Errorf("%s : %q, attendu %q", c.name, got, c.want)
		}
	}
}

// Un passage sauté ne lance aucun scan et dit pourquoi.
func TestMonitorSkipsPassWhenAway(t *testing.T) {
	a, _ := newApp(t)
	m := a.monitor
	fakeLink(m, nil, "")
	m.pass(context.Background(), model.MonitorSettings{Targets: homeLAN, OnLink: true})
	if a.engine.Running() || a.engine.State().ID != "" {
		t.Errorf("un scan a été lancé : %+v", a.engine.State())
	}
	if got := m.snapshot().LastError; got != monitorAway {
		t.Errorf("raison %q, attendu %q", got, monitorAway)
	}
}

// Une reprise au lancement garde le réseau relevé quand l'utilisateur a
// lancé la surveillance ; un lancement explicite le relève à nouveau.
func TestMonitorKeepsLearntNetworkOnResume(t *testing.T) {
	a, _ := newApp(t)
	m := a.monitor
	saved := model.MonitorSettings{Targets: homeLAN, IntervalMin: 10, OnLink: true, GatewayIP: homeGW, GatewayMAC: homeGWMAC}

	// Reprise loin de la maison : rien n'est relevé, aucun scan ne part.
	fakeLink(m, nil, "")
	if _, err := m.start(saved, false); err != nil {
		t.Fatal(err)
	}
	m.stop()
	got := a.store.Settings().Monitor
	if !got.OnLink || got.GatewayMAC != homeGWMAC {
		t.Errorf("la reprise a effacé le réseau relevé : %+v", got)
	}

	// Lancement explicite : le réseau du moment devient la référence. Le
	// réseau n'est présenté qu'une fois, pour que le passage qui suit soit sauté.
	var calls atomic.Int32
	m.networks = func() ([]model.Network, error) {
		if calls.Add(1) == 1 {
			return []model.Network{homeNet()}, nil
		}
		return nil, nil
	}
	m.arp = func(_, _ netip.Addr) (string, error) { return "CC:CC:CC:00:00:03", nil }
	if _, err := m.start(saved, true); err != nil {
		t.Fatal(err)
	}
	m.stop()
	got = a.store.Settings().Monitor
	if got.GatewayMAC != "CC:CC:CC:00:00:03" {
		t.Errorf("le lancement explicite n'a pas relevé le réseau : %+v", got)
	}
}

func seen(id, ip string, online bool) model.Device {
	d := model.Device{ID: id, Key: ip, IP: ip, Online: online, Status: model.StatusKnown}
	if !online {
		d.Status = model.StatusGone
	}
	return d
}

func kinds(events []model.MonitorEvent) string {
	var out []string
	for _, ev := range events {
		out = append(out, ev.Kind+":"+ev.Device.ID)
	}
	return strings.Join(out, " ")
}

func TestMonitorEvents(t *testing.T) {
	a, _ := newApp(t)
	m := a.monitor
	m.first = true
	pass := model.ScanState{Monitor: true}
	self := model.Device{ID: "mac:SELF", Key: "192.168.1.50", IP: "192.168.1.50", IsSelf: true, Online: true, Status: model.StatusKnown}
	step := func(devices ...model.Device) string {
		t.Helper()
		before := len(m.snapshot().Events)
		m.onScanFinished(pass, append(devices, self))
		ev := m.snapshot().Events
		return kinds(ev[:len(ev)-before])
	}

	// Premier passage : la référence. Un appareil déjà absent n'est pas annoncé.
	if got := step(seen("a", "192.168.1.10", true), seen("b", "192.168.1.11", true), seen("c", "192.168.1.12", false)); got != "" {
		t.Errorf("premier passage : %q", got)
	}
	// Un scan manuel ne compte pas.
	m.onScanFinished(model.ScanState{}, []model.Device{seen("a", "192.168.1.10", false)})
	if n := m.snapshot().Runs; n != 1 {
		t.Errorf("%d passages comptés, attendu 1", n)
	}

	if got := step(seen("a", "192.168.1.10", true), seen("b", "192.168.1.11", false), seen("c", "192.168.1.12", true)); got != "gone:b back:c" {
		t.Errorf("départ et retour : %q", got)
	}
	if got := step(seen("a", "192.168.1.10", true), seen("b", "192.168.1.11", false), seen("c", "192.168.1.12", true)); got != "" {
		t.Errorf("rien n'a changé : %q", got)
	}

	// Un appareil qui a deux fiches est présent dès que l'une l'est, quel que
	// soit leur ordre, et d'un passage à l'autre.
	for i := 0; i < 2; i++ {
		if got := step(seen("a", "192.168.1.10", false), seen("a", "192.168.1.20", true), seen("c", "192.168.1.12", true)); got != "" {
			t.Errorf("deux fiches, hors ligne en tête : %q", got)
		}
		if got := step(seen("a", "192.168.1.20", true), seen("a", "192.168.1.10", false), seen("c", "192.168.1.12", true)); got != "" {
			t.Errorf("deux fiches, hors ligne en queue : %q", got)
		}
	}

	// Nouvel appareil et appareil modifié.
	fresh := seen("d", "192.168.1.13", true)
	fresh.Status = model.StatusNew
	moved := seen("c", "192.168.1.99", true)
	moved.Status, moved.Changes = model.StatusChanged, []string{"ip:192.168.1.12→192.168.1.99"}
	if got := step(seen("a", "192.168.1.10", true), moved, fresh); got != "changed:c new:d" {
		t.Errorf("nouveau et modifié : %q", got)
	}

	// Plus rien ne répond : la liaison de ce poste est en cause, rien n'est
	// signalé ; au retour, rien non plus.
	if got := step(seen("a", "192.168.1.10", false), seen("c", "192.168.1.99", false), seen("d", "192.168.1.13", false)); got != "" {
		t.Errorf("tout se tait : %q", got)
	}
	if got := m.snapshot().LastError; got != monitorSilent {
		t.Errorf("raison %q, attendu %q", got, monitorSilent)
	}
	if got := step(seen("a", "192.168.1.10", true), seen("c", "192.168.1.99", true), seen("d", "192.168.1.13", true)); got != "" {
		t.Errorf("retour de la liaison : %q", got)
	}
	if got := m.snapshot().LastError; got != "" {
		t.Errorf("raison restée affichée : %q", got)
	}
	// Une vraie disparition reste signalée ensuite.
	if got := step(seen("a", "192.168.1.10", true), seen("c", "192.168.1.99", true), seen("d", "192.168.1.13", false)); got != "gone:d" {
		t.Errorf("disparition après le retour : %q", got)
	}
}

// La surveillance lancée sur la démonstration ne la prend pas pour référence.
func TestMonitorIgnoresDemoList(t *testing.T) {
	a, _ := newApp(t)
	if err := a.LoadDemo(); err != nil {
		t.Fatal(err)
	}
	targets := a.engine.State().Targets
	if targets == "" {
		t.Fatal("la démonstration n'annonce pas de cibles")
	}
	if a.engine.Refreshable(targets) {
		t.Error("la démonstration est annoncée comme pouvant être mise à jour sur place")
	}
	m := a.monitor
	fakeLink(m, nil, "")
	if _, err := m.start(model.MonitorSettings{Targets: targets, IntervalMin: 10, OnLink: true}, false); err != nil {
		t.Fatal(err)
	}
	m.stop()
	m.mu.Lock()
	n, first := len(m.online), m.first
	m.mu.Unlock()
	if n != 0 || !first {
		t.Errorf("%d appareil(s) fictif(s) pris pour référence (premier passage : %v)", n, first)
	}
}
