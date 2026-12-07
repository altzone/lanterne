package engine

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/discovery"
	"github.com/altzone/lanterne/internal/hostdisc"
	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/store"
)

// Ces tests rejouent des passages de scan sans rien émettre sur le réseau :
// les hôtes « trouvés » sont donnés à la main, puis le scan est clos comme un
// vrai.

const lan = "192.168.1.0/24"

const (
	macA = "AA:AA:AA:00:00:01"
	macB = "BB:BB:BB:00:00:02"
)

type recEmitter struct {
	mu      sync.Mutex
	removed []string
}

func (r *recEmitter) Emit(event string, data any) {
	if event == EventRemoved {
		r.mu.Lock()
		r.removed = append(r.removed, data.([]string)...)
		r.mu.Unlock()
	}
}

type bench struct {
	t     *testing.T
	e     *Engine
	st    *store.Store
	emit  *recEmitter
	count int
}

func newBench(t *testing.T) *bench {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	emit := &recEmitter{}
	return &bench{t: t, e: New(emit, st), st: st, emit: emit}
}

// open ouvre un passage ; refresh : mise à jour sur place, comme la surveillance.
func (b *bench) open(refresh bool) *scan {
	b.count++
	sc := &scan{
		ctx: context.Background(), opts: StartOptions{Refresh: refresh, Monitor: refresh},
		queue: make(chan string, 64), queued: map[string]bool{}, seen: map[string]bool{},
		heard: map[string][]discovery.Finding{}, targetSet: map[netip.Addr]struct{}{},
	}
	p := netip.MustParsePrefix(lan)
	for a := p.Addr(); p.Contains(a); a = a.Next() {
		sc.targetSet[a] = struct{}{}
	}
	b.e.mu.Lock()
	b.e.begin(sc, model.ScanState{
		ID: fmt.Sprintf("essai-%d", b.count), Running: true, Targets: lan, Network: lan, StartedAt: time.Now(),
	})
	b.e.mu.Unlock()
	return sc
}

// pass déroule un passage complet où ces hôtes répondent.
func (b *bench) pass(refresh bool, hosts ...hostdisc.Host) {
	sc := b.open(refresh)
	for _, h := range hosts {
		b.e.onHost(sc, h)
	}
	b.e.finish(sc)
}

func arp(ip, mac string) hostdisc.Host {
	return hostdisc.Host{IP: netip.MustParseAddr(ip), MAC: mac, Method: "arp"}
}

// device rend la fiche d'une clé (nil si absente).
func (b *bench) device(key string) *model.Device {
	for _, d := range b.e.Devices() {
		if d.Key == key {
			return &d
		}
	}
	return nil
}

func (b *bench) keys() string {
	var out []string
	for _, d := range b.e.Devices() {
		out = append(out, d.Key+"="+d.ID+"/"+d.Status)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// Une adresse reprise par un autre appareil : la surveillance met la liste à
// jour sur place, et la fiche de l'adresse ne doit rien garder du précédent.
func TestAddressTakenOverByAnotherDevice(t *testing.T) {
	b := newBench(t)
	b.pass(false, arp("192.168.1.20", macA), arp("192.168.1.1", "CC:CC:CC:00:00:03"))
	// Ce que le premier appareil avait révélé.
	b.e.update(nil, "192.168.1.20", func(d *model.Device) {
		d.AddName("mdns", "imprimante-bureau")
		d.Ports = []model.Port{{Number: 9100, Proto: "tcp", Service: "jetdirect"}}
	})
	if err := b.st.SetMeta("mac:"+macA, model.DeviceMeta{CustomName: "Imprimante"}); err != nil {
		t.Fatal(err)
	}

	b.pass(true, arp("192.168.1.20", macB), arp("192.168.1.1", "CC:CC:CC:00:00:03"))

	d := b.device("192.168.1.20")
	if d == nil {
		t.Fatalf("fiche de 192.168.1.20 absente : %s", b.keys())
	}
	if d.MAC != macB || d.ID != "mac:"+macB {
		t.Errorf("la fiche garde l'identité du précédent : MAC %s, identifiant %s", d.MAC, d.ID)
	}
	if d.Status != model.StatusNew {
		t.Errorf("statut %q, attendu « nouveau »", d.Status)
	}
	if d.Name != "" || len(d.Ports) != 0 || d.Meta != nil {
		t.Errorf("la fiche hérite du précédent : nom %q, %d port(s), annotations %+v", d.Name, len(d.Ports), d.Meta)
	}
	old := b.device("gone:mac:" + macA)
	if old == nil || old.Status != model.StatusGone {
		t.Errorf("l'ancien appareil n'est pas listé comme disparu : %s", b.keys())
	}
}

// Les annonces reçues avant la réponse ARP du même passage viennent déjà du
// nouvel appareil : elles ne sont pas perdues avec la fiche du précédent, et
// l'adresse est analysée à nouveau.
func TestTakeoverKeepsWhatWasHeardThisPass(t *testing.T) {
	b := newBench(t)
	b.pass(false, arp("192.168.1.20", macA))

	sc := b.open(true)
	b.e.onFinding(sc, discovery.Finding{Protocol: "mdns", IP: "192.168.1.20", Summary: "nouvel appareil"})
	if got := len(sc.queue); got != 1 {
		t.Fatalf("%d analyse(s) programmée(s) après l'annonce, attendu 1", got)
	}
	b.e.onHost(sc, arp("192.168.1.20", macB))
	if got := len(sc.queue); got != 2 {
		t.Errorf("%d analyse(s) programmée(s) : l'adresse reprise n'est pas analysée à nouveau", got)
	}
	b.e.finish(sc)

	d := b.device("192.168.1.20")
	if d == nil || d.MAC != macB {
		t.Fatalf("fiche inattendue : %+v", d)
	}
	if !contains(d.Sources, "mdns") || !contains(d.Sources, "arp") {
		t.Errorf("sources %v : l'annonce du passage est perdue", d.Sources)
	}
}

// Une MAC apprise par une annonce (châssis d'un commutateur, autre carte) peut
// différer de celle qui répond en ARP sans que l'appareil ait changé : seules
// deux réponses ARP se comparent.
func TestAnnouncedMACIsNotATakeover(t *testing.T) {
	b := newBench(t)
	sc := b.open(false)
	b.e.onFinding(sc, discovery.Finding{Protocol: "lldp", IP: "192.168.1.2", MAC: macB})
	b.e.onHost(sc, hostdisc.Host{IP: netip.MustParseAddr("192.168.1.2"), Method: "icmp"})
	b.e.finish(sc)
	b.e.update(nil, "192.168.1.2", func(d *model.Device) { d.AddName("snmp", "commutateur") })

	b.pass(true, arp("192.168.1.2", macA))

	d := b.device("192.168.1.2")
	if d == nil || d.Name != "commutateur" || d.Status != model.StatusKnown {
		t.Errorf("la fiche a été remplacée à tort : %+v", d)
	}
}

// Un appareil qui change d'adresse (bail DHCP) n'a qu'une fiche, signalée
// « modifiée » : pas une fiche fantôme à l'ancienne adresse.
func TestDeviceThatMovedHasOneRecord(t *testing.T) {
	b := newBench(t)
	b.pass(false, arp("192.168.1.20", macA), arp("192.168.1.30", macB))

	b.pass(true, arp("192.168.1.21", macA), arp("192.168.1.30", macB))

	if d := b.device("192.168.1.20"); d != nil {
		t.Errorf("l'ancienne adresse garde une fiche : %s", b.keys())
	}
	if !contains(b.emit.removed, "192.168.1.20") {
		t.Errorf("l'interface n'est pas prévenue du retrait : %v", b.emit.removed)
	}
	d := b.device("192.168.1.21")
	if d == nil || d.ID != "mac:"+macA || d.Status != model.StatusChanged {
		t.Fatalf("fiche de la nouvelle adresse inattendue : %s", b.keys())
	}
	if len(d.Changes) != 1 || d.Changes[0] != "ip:192.168.1.20→192.168.1.21" {
		t.Errorf("changements %v", d.Changes)
	}
	ids := map[string]int{}
	for _, x := range b.e.Devices() {
		ids[x.ID]++
	}
	for id, n := range ids {
		if n > 1 {
			t.Errorf("%d fiches portent l'identifiant %s : %s", n, id, b.keys())
		}
	}

	// Au passage suivant, plus rien à signaler.
	b.pass(true, arp("192.168.1.21", macA), arp("192.168.1.30", macB))
	if d := b.device("192.168.1.21"); d == nil || d.Status != model.StatusKnown {
		t.Errorf("l'appareil reste signalé : %s", b.keys())
	}
}

// Une adresse quittée puis reprise par un autre : l'un a changé d'adresse,
// l'autre est nouveau.
func TestMoveAndTakeoverTogether(t *testing.T) {
	b := newBench(t)
	b.pass(false, arp("192.168.1.20", macA), arp("192.168.1.1", "CC:CC:CC:00:00:03"))

	b.pass(true, arp("192.168.1.20", macB), arp("192.168.1.21", macA), arp("192.168.1.1", "CC:CC:CC:00:00:03"))

	if d := b.device("192.168.1.20"); d == nil || d.ID != "mac:"+macB || d.Status != model.StatusNew {
		t.Errorf("192.168.1.20 : %s", b.keys())
	}
	if d := b.device("192.168.1.21"); d == nil || d.ID != "mac:"+macA || d.Status != model.StatusChanged {
		t.Errorf("192.168.1.21 : %s", b.keys())
	}
	if d := b.device("gone:mac:" + macA); d != nil {
		t.Errorf("l'appareil déplacé est aussi listé comme disparu : %s", b.keys())
	}
}

// Plusieurs adresses derrière une même MAC (répéteur Wi-Fi, machine virtuelle
// en pont, alias) : chacune a sa fiche, son identité et ses annotations, et
// rien n'est signalé d'un scan à l'autre.
func TestAddressesSharingOneMAC(t *testing.T) {
	b := newBench(t)
	hosts := []hostdisc.Host{arp("192.168.1.40", macA), arp("192.168.1.41", macA), arp("192.168.1.42", macA)}
	b.pass(false, hosts...)

	want := map[string]string{
		"192.168.1.40": "mac:" + macA,
		"192.168.1.41": "mac:" + macA + "@192.168.1.41",
		"192.168.1.42": "mac:" + macA + "@192.168.1.42",
	}
	for key, id := range want {
		if d := b.device(key); d == nil || d.ID != id {
			t.Fatalf("%s : identifiant attendu %s : %s", key, id, b.keys())
		}
	}
	if err := b.st.SetMeta(want["192.168.1.41"], model.DeviceMeta{CustomName: "Console du salon"}); err != nil {
		t.Fatal(err)
	}

	for round, refresh := range []bool{false, true, true} {
		b.pass(refresh, hosts...)
		for key, id := range want {
			d := b.device(key)
			if d == nil || d.ID != id {
				t.Fatalf("tour %d, %s : identifiant attendu %s : %s", round, key, id, b.keys())
			}
			if d.Status != model.StatusKnown || len(d.Changes) != 0 {
				t.Errorf("tour %d, %s : statut %q, changements %v", round, key, d.Status, d.Changes)
			}
			named := d.Meta != nil && d.Meta.CustomName != ""
			if named != (key == "192.168.1.41") {
				t.Errorf("tour %d, %s : annotations %+v", round, key, d.Meta)
			}
		}
	}

	// L'adresse principale s'éteint : les autres gardent leur identité.
	b.pass(true, hosts[1], hosts[2])
	for _, key := range []string{"192.168.1.41", "192.168.1.42"} {
		if d := b.device(key); d == nil || d.ID != want[key] || d.Status != model.StatusKnown {
			t.Errorf("%s après l'arrêt de l'adresse principale : %s", key, b.keys())
		}
	}
	if d := b.device("192.168.1.40"); d == nil || d.Status != model.StatusGone || d.Online {
		t.Errorf("192.168.1.40 devrait rester affichée hors ligne : %s", b.keys())
	}
	// Elle revient.
	b.pass(true, hosts...)
	if d := b.device("192.168.1.40"); d == nil || d.ID != want["192.168.1.40"] || d.Status != model.StatusKnown || !d.Online {
		t.Errorf("192.168.1.40 de retour : %s", b.keys())
	}
}

// Un passage interrompu n'a pas tout revu : il ne déclare personne absent.
func TestCancelledRefreshKeepsUnseenOnline(t *testing.T) {
	b := newBench(t)
	b.pass(false, arp("192.168.1.20", macA), arp("192.168.1.30", macB))

	sc := b.open(true)
	ctx, cancel := context.WithCancel(context.Background())
	sc.ctx = ctx
	b.e.onHost(sc, arp("192.168.1.20", macA))
	cancel()
	b.e.finish(sc)

	if d := b.device("192.168.1.30"); d == nil || !d.Online || d.Status != model.StatusKnown {
		t.Errorf("l'appareil non revu est déclaré absent : %+v", d)
	}
}

// Une liste relue de l'historique (ou la démonstration) ne décrit pas le
// réseau présent : elle n'est jamais mise à jour sur place.
func TestLoadedListIsReplaced(t *testing.T) {
	b := newBench(t)
	snap := model.Snapshot{
		Summary: model.ScanSummary{ID: "ancien", Targets: lan, Network: lan, Devices: 1, StartedAt: time.Now()},
		Devices: []model.Device{{Key: "192.168.1.20", IP: "192.168.1.20", MAC: macA, ID: "mac:" + macA, Name: "fictif", Online: true}},
	}
	if err := b.e.LoadSnapshot(snap); err != nil {
		t.Fatal(err)
	}
	if b.e.Refreshable(lan) {
		t.Error("une liste relue est annoncée comme pouvant être mise à jour sur place")
	}

	b.pass(true, arp("192.168.1.30", macB))

	if d := b.device("192.168.1.20"); d != nil {
		t.Errorf("l'appareil de la liste relue est resté : %s", b.keys())
	}
	if !b.e.Refreshable(lan) {
		t.Error("après un vrai scan, la liste devrait pouvoir être mise à jour sur place")
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Live ne connaît que les appareils vus par un scan de cette session et
// encore présents.
func TestLive(t *testing.T) {
	b := newBench(t)
	if _, ok := b.e.Live("192.168.1.10"); ok {
		t.Error("appareil trouvé sans aucun scan")
	}
	b.pass(false, arp("192.168.1.10", macA), arp("192.168.1.11", macB))
	d, ok := b.e.Live("192.168.1.10")
	if !ok || d.IP != "192.168.1.10" || d.MAC != macA {
		t.Fatalf("appareil vu : %+v, %v", d, ok)
	}
	if _, ok := b.e.Live("192.168.1.12"); ok {
		t.Error("adresse où rien n'a répondu")
	}

	// Passage suivant : le second ne répond plus.
	b.pass(true, arp("192.168.1.10", macA))
	if _, ok := b.e.Live("192.168.1.10"); !ok {
		t.Error("appareil toujours présent refusé")
	}
	if _, ok := b.e.Live("192.168.1.11"); ok {
		t.Error("appareil absent pris pour présent")
	}

	// La même liste rouverte depuis l'historique ne dit plus qui répond.
	snap, err := b.st.LoadSnapshot(b.e.State().ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.e.LoadSnapshot(snap); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.e.Live("192.168.1.10"); ok {
		t.Error("liste de l'historique prise pour un scan de cette session")
	}

	// Un nouveau scan la remplace.
	b.pass(false, arp("192.168.1.10", macA))
	if _, ok := b.e.Live("192.168.1.10"); !ok {
		t.Error("appareil refusé après un nouveau scan")
	}
}

func TestClear(t *testing.T) {
	b := newBench(t)
	b.pass(false, arp("192.168.1.10", macA), arp("192.168.1.11", macB))
	b.e.SetFeed([]model.FeedItem{{IP: "192.168.1.10"}})
	if len(b.e.Devices()) != 2 || len(b.e.Feed()) != 1 || b.e.State().ID == "" {
		t.Fatalf("préparation : %d appareils, %d annonces, état %+v", len(b.e.Devices()), len(b.e.Feed()), b.e.State())
	}

	if err := b.e.Clear(); err != nil {
		t.Fatal(err)
	}
	if n := len(b.e.Devices()); n != 0 {
		t.Errorf("%d appareil(s) après la remise à zéro", n)
	}
	if n := len(b.e.Feed()); n != 0 {
		t.Errorf("%d annonce(s) après la remise à zéro", n)
	}
	if st := b.e.State(); st != (model.ScanState{Phase: model.PhaseIdle}) {
		t.Errorf("état %+v", st)
	}
	if _, ok := b.e.Live("192.168.1.10"); ok {
		t.Error("un appareil effacé est encore tenu pour présent")
	}
	if b.e.Refreshable("192.168.1.0/24") {
		t.Error("une liste vide ne se met pas à jour sur place")
	}

	// Une liste rouverte de l'historique puis vidée ne garde pas sa marque :
	// le scan suivant est un scan de cette session.
	b.pass(false, arp("192.168.1.10", macA))
	snap, err := b.st.LoadSnapshot(b.e.State().ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.e.LoadSnapshot(snap); err != nil {
		t.Fatal(err)
	}
	if err := b.e.Clear(); err != nil {
		t.Fatal(err)
	}
	b.pass(false, arp("192.168.1.10", macA))
	if _, ok := b.e.Live("192.168.1.10"); !ok {
		t.Error("appareil refusé après un nouveau scan")
	}

	// Pendant un scan, rien n'est vidé.
	before := b.keys()
	b.e.mu.Lock()
	b.e.state.Running = true
	b.e.mu.Unlock()
	if err := b.e.Clear(); err == nil {
		t.Error("remise à zéro acceptée pendant un scan")
	}
	if got := b.keys(); got != before || got == "" {
		t.Errorf("la liste a changé pendant un scan : %q, avant %q", got, before)
	}
	b.e.mu.Lock()
	b.e.state.Running = false
	b.e.mu.Unlock()
}

// StopRescans ne rend la main qu'une fois les analyses en cours terminées :
// après lui, plus rien ne recrée une fiche.
func TestStopRescans(t *testing.T) {
	b := newBench(t)
	b.e.StopRescans() // rien en cours : retour immédiat

	// 192.0.2.0/24 est réservé à la documentation : rien n'y répond.
	b.pass(false, arp("192.0.2.10", macA))
	finished := make(chan error, 1)
	go func() { finished <- b.e.Rescan("192.0.2.10", true) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		b.e.mu.Lock()
		n := len(b.e.rescans)
		b.e.mu.Unlock()
		if n == 1 {
			break
		}
		select {
		case err := <-finished:
			// Sans réseau du tout, l'analyse peut finir avant d'être vue.
			t.Skipf("analyse terminée avant d'avoir pu être interrompue : %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("l'analyse n'a jamais commencé")
		}
		time.Sleep(time.Millisecond)
	}

	stopped := make(chan struct{})
	go func() { b.e.StopRescans(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(30 * time.Second):
		t.Fatal("StopRescans ne rend pas la main")
	}
	b.e.mu.Lock()
	n := len(b.e.rescans)
	b.e.mu.Unlock()
	if n != 0 {
		t.Errorf("StopRescans a rendu la main avant la fin de l'analyse (%d en cours)", n)
	}
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("l'analyse interrompue ne se termine pas")
	}
	if err := b.e.Clear(); err != nil {
		t.Fatal(err)
	}
	if n := len(b.e.Devices()); n != 0 {
		t.Errorf("%d appareil(s) après la remise à zéro", n)
	}
}
