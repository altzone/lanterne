package app

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/hostdisc"
	"github.com/altzone/lanterne/internal/model"
)

// probeCalls compte les sondes lancées ; le mode automatique en lance
// plusieurs à la fois.
type probeCalls struct {
	mu sync.Mutex
	n  map[string]int
}

func (c *probeCalls) add(method string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[string]int{}
	}
	c.n[method]++
}

func (c *probeCalls) get(method string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n[method]
}

func (c *probeCalls) reset() {
	c.mu.Lock()
	c.n = nil
	c.mu.Unlock()
}

// fakeProbes répond selon ce que chaque méthode est censée voir.
func fakeProbes(icmp, arp, tcp bool, calls *probeCalls) pingProbes {
	return pingProbes{
		icmp: func(context.Context, netip.Addr, time.Duration) (time.Duration, int, bool) {
			calls.add("icmp")
			return 2 * time.Millisecond, 64, icmp
		},
		arp: func(context.Context, netip.Addr, *hostdisc.Link, time.Duration) (string, time.Duration, bool, error) {
			calls.add("arp")
			return "AA:BB:CC:00:11:22", time.Millisecond, arp, nil
		},
		tcp: func(_ context.Context, _ netip.Addr, ports []int, _ time.Duration) (hostdisc.TCPResult, bool) {
			calls.add("tcp")
			return hostdisc.TCPResult{Port: ports[0], RTT: 3 * time.Millisecond}, tcp
		},
	}
}

func TestPingerAuto(t *testing.T) {
	link := &hostdisc.Link{}
	addr := netip.MustParseAddr("192.168.1.20")
	ctx := context.Background()
	// settle laisse finir les sondes lancées en parallèle par l'élection.
	settle := func() { time.Sleep(30 * time.Millisecond) }

	// L'écho ICMP répond : c'est lui qui est retenu, les autres ne servent plus.
	calls := &probeCalls{}
	p := &pinger{probes: fakeProbes(true, true, true, calls), addr: addr, mode: PingAuto, ports: []int{443}, link: link}
	if r := p.once(ctx); !r.OK || r.Method != PingICMP || r.TTL != 64 || r.RTTMs != 2 {
		t.Fatalf("ICMP : %+v", r)
	}
	settle()
	calls.reset()
	for i := 0; i < 5; i++ {
		p.once(ctx)
	}
	if calls.get("arp") != 0 || calls.get("tcp") != 0 || calls.get("icmp") != 5 {
		t.Errorf("une fois l'ICMP retenu, ARP et TCP ne sont plus sollicités : %v", calls.n)
	}

	// L'écho est ignoré (pare-feu) : l'ARP prend le relais et donne la MAC.
	calls = &probeCalls{}
	p = &pinger{probes: fakeProbes(false, true, true, calls), addr: addr, mode: PingAuto, ports: []int{443}, link: link}
	if r := p.once(ctx); !r.OK || r.Method != PingARP || r.MAC != "AA:BB:CC:00:11:22" {
		t.Fatalf("bascule ARP : %+v", r)
	}
	settle()
	calls.reset()
	if r := p.once(ctx); !r.OK || r.Method != PingARP || calls.get("icmp") != 0 {
		t.Errorf("l'ARP retenu doit rester : %+v %v", r, calls.n)
	}

	// Hors du réseau local : pas d'ARP, le TCP répond (même par un refus).
	calls = &probeCalls{}
	p = &pinger{probes: fakeProbes(false, true, true, calls), addr: addr, mode: PingAuto, ports: []int{443}}
	if r := p.once(ctx); !r.OK || r.Method != PingTCP || r.Port != 443 || r.Open || calls.get("arp") != 0 {
		t.Fatalf("bascule TCP : %+v %v", r, calls.n)
	}

	// Rien ne répond : perte, sans méthode.
	p = &pinger{probes: fakeProbes(false, false, false, &probeCalls{}), addr: addr, mode: PingAuto, ports: []int{443}, link: link}
	if r := p.once(ctx); r.OK || r.Method != "" {
		t.Errorf("silence : %+v", r)
	}
}

// Après trois pertes d'affilée, le mode automatique réessaie tout : un
// appareil qui cesse de répondre en ICMP mais répond encore en ARP est
// retrouvé.
func TestPingerRecheck(t *testing.T) {
	var icmp atomic.Bool
	icmp.Store(true)
	probes := fakeProbes(false, true, false, &probeCalls{})
	probes.icmp = func(context.Context, netip.Addr, time.Duration) (time.Duration, int, bool) {
		return time.Millisecond, 64, icmp.Load()
	}
	p := &pinger{probes: probes, addr: netip.MustParseAddr("192.168.1.20"), mode: PingAuto, ports: []int{80}, link: &hostdisc.Link{}}
	ctx := context.Background()
	if r := p.once(ctx); r.Method != PingICMP {
		t.Fatalf("départ : %+v", r)
	}
	icmp.Store(false)
	for i := 0; i < pingRecheck; i++ {
		if r := p.once(ctx); r.OK {
			t.Fatalf("perte %d attendue : %+v", i+1, r)
		}
	}
	if r := p.once(ctx); !r.OK || r.Method != PingARP {
		t.Errorf("après %d pertes, l'ARP doit prendre le relais : %+v", pingRecheck, r)
	}
}

func TestPingerExplicitModes(t *testing.T) {
	calls := &probeCalls{}
	addr := netip.MustParseAddr("192.168.1.20")
	p := &pinger{probes: fakeProbes(true, true, true, calls), addr: addr, mode: PingTCP, ports: []int{22}}
	if r := p.once(context.Background()); !r.OK || r.Method != PingTCP || r.Port != 22 || calls.get("icmp") != 0 {
		t.Errorf("mode TCP : %+v %v", r, calls.n)
	}
	p = &pinger{probes: fakeProbes(true, false, true, calls), addr: addr, mode: PingARP, link: &hostdisc.Link{}}
	if r := p.once(context.Background()); r.OK {
		t.Errorf("mode ARP sans réponse : pas de repli sur l'ICMP : %+v", r)
	}
}

func TestStartPingMode(t *testing.T) {
	a, p := newApp(t)
	defer func(f func() []hostdisc.Link) { linksFn = f }(linksFn)
	linksFn = func() []hostdisc.Link { return nil }
	for _, bad := range []struct {
		ip, mode string
		port     int
	}{{"pas-une-ip", "auto", 0}, {"::1", "auto", 0}, {"192.168.1.20", "inconnu", 0}, {"192.168.1.20", "tcp", 70000}} {
		if err := a.StartPingMode(bad.ip, bad.mode, bad.port); err == nil {
			t.Errorf("%+v : erreur attendue", bad)
		}
	}
	// Le ping ARP n'a de sens que sur un réseau directement connecté.
	if err := a.StartPingMode("192.168.1.20", PingARP, 0); err == nil {
		t.Error("ping ARP hors du réseau local : erreur attendue")
	}
	if err := a.StartPingMode("127.0.0.1", PingTCP, 9); err != nil {
		t.Fatal(err)
	}
	// Relancer dans un autre mode remplace le ping en cours.
	if err := a.StartPingMode("127.0.0.1", PingICMP, 0); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	n := len(a.pings)
	a.mu.Unlock()
	if n != 1 {
		t.Errorf("%d pings en cours, un attendu", n)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		got := p.events["ping:reply"]
		p.mu.Unlock()
		if got > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	p.mu.Lock()
	if p.events["ping:reply"] == 0 {
		t.Error("aucune réponse publiée")
	}
	p.mu.Unlock()
	a.StopPing("127.0.0.1")
}

func TestPingPorts(t *testing.T) {
	a, _ := newApp(t)
	a.live = func(ip string) (model.Device, bool) {
		return model.Device{IP: ip, Ports: []model.Port{{Number: 8443, Proto: "tcp"}, {Number: 161, Proto: "udp"}, {Number: 22}}}, true
	}
	if got := a.pingPorts("192.168.1.20", 3389); len(got) != 1 || got[0] != 3389 {
		t.Errorf("port demandé : %v", got)
	}
	got := a.pingPorts("192.168.1.20", 0)
	if len(got) < 3 || got[0] != 8443 || got[1] != 22 {
		t.Errorf("les ports connus de l'appareil passent d'abord, sans l'UDP : %v", got)
	}
	seen := map[int]bool{}
	for _, p := range got {
		if seen[p] || p == 161 {
			t.Errorf("port en double ou UDP : %v", got)
		}
		seen[p] = true
	}
}

func TestSubnetCalc(t *testing.T) {
	s, err := subnetCalc("192.168.1.37/26")
	if err != nil {
		t.Fatal(err)
	}
	if s.CIDR != "192.168.1.0/26" || s.Mask != "255.255.255.192" || s.Wildcard != "0.0.0.63" || s.Broadcast != "192.168.1.63" ||
		s.First != "192.168.1.1" || s.Last != "192.168.1.62" || s.Hosts != 62 || s.Total != 64 || s.Scope != "private" {
		t.Errorf("/26 : %+v", s)
	}
	if len(s.Halves) != 2 || s.Halves[0] != "192.168.1.0/27" || s.Halves[1] != "192.168.1.32/27" || s.Parent != "192.168.1.0/25" {
		t.Errorf("découpage : %+v", s)
	}
	// Mêmes résultats avec un masque, ou un masque inversé.
	for _, in := range []string{"192.168.1.37 255.255.255.192", "192.168.1.37/255.255.255.192", "192.168.1.37 0.0.0.63"} {
		if got, err := subnetCalc(in); err != nil || got.CIDR != s.CIDR {
			t.Errorf("%q : %+v %v", in, got, err)
		}
	}
	if got, _ := subnetCalc("10.20.30.40"); got.CIDR != "10.20.30.0/24" {
		t.Errorf("sans préfixe, /24 : %+v", got)
	}
	if got, _ := subnetCalc("10.0.0.5/31"); got.Hosts != 2 || got.Broadcast != "" || got.First != "10.0.0.4" || got.Last != "10.0.0.5" || len(got.Halves) != 0 {
		t.Errorf("/31 : %+v", got)
	}
	if got, _ := subnetCalc("10.0.0.5/32"); got.Hosts != 1 || got.First != "10.0.0.5" {
		t.Errorf("/32 : %+v", got)
	}
	if got, _ := subnetCalc("8.8.8.8/0"); got.CIDR != "0.0.0.0/0" || got.Total != 1<<32 || got.Mask != "0.0.0.0" || got.Parent != "" {
		t.Errorf("/0 : %+v", got)
	}
	for in, scope := range map[string]string{"8.8.8.8/24": "public", "100.64.1.1/24": "cgnat", "169.254.3.4/16": "linklocal", "172.31.0.1/16": "private", "172.32.0.1/16": "public"} {
		if got, _ := subnetCalc(in); got.Scope != scope {
			t.Errorf("%s : %q, attendu %q", in, got.Scope, scope)
		}
	}
	for _, bad := range []string{"", "192.168.1.1/33", "192.168.1.1/-1", "192.168.1.1 255.0.255.0", "2001:db8::1/64", "a b c", "192.168.1/24"} {
		if _, err := subnetCalc(bad); err == nil {
			t.Errorf("%q : erreur attendue", bad)
		}
	}
}

func TestLookupMAC(t *testing.T) {
	a, _ := newApp(t)
	for _, in := range []string{"B8:27:EB:12:34:56", "b8-27-eb-12-34-56", "b827.eb12.3456", " b827eb123456 "} {
		got, err := a.LookupMAC(in)
		if err != nil || got.MAC != "B8:27:EB:12:34:56" || got.Vendor != "Raspberry Pi" || got.Partial || got.Info.Kind != model.MACUniversal {
			t.Errorf("%q : %+v %v", in, got, err)
		}
	}
	got, err := a.LookupMAC("b827eb")
	if err != nil || !got.Partial || got.MAC != "B8:27:EB" || got.Vendor != "Raspberry Pi" {
		t.Errorf("préfixe : %+v %v", got, err)
	}
	got, err = a.LookupMAC("00:00:5E:00:01:0A")
	if err != nil || got.Info.Redundancy != "VRRP" || got.Info.Group == nil || *got.Info.Group != 10 {
		t.Errorf("routeur virtuel : %+v %v", got.Info, err)
	}
	for _, bad := range []string{"", "b827", "zz:zz:zz:zz:zz:zz", "b8:27:eb:12:34:56:78"} {
		if _, err := a.LookupMAC(bad); err == nil {
			t.Errorf("%q : erreur attendue", bad)
		}
	}
}

func TestAddressPlan(t *testing.T) {
	devices := []model.Device{
		{IP: "192.168.1.1", Name: "box", Online: true, IsGateway: true},
		{IP: "192.168.1.2", Online: true},
		{IP: "192.168.1.10", Name: "moi", Online: true, IsSelf: true},
		{IP: "192.168.1.10", Online: true},                      // doublon
		{IP: "192.168.1.200", Status: model.StatusGone},         // disparu : adresse libre
		{IP: "192.168.2.5", Online: true},                       // autre réseau
		{IP: "192.168.1.14", Name: "imprimante", Online: false}, // vu hors ligne : adresse prise
	}
	p, err := addressPlan("192.168.1.0/28", devices)
	if err != nil {
		t.Fatal(err)
	}
	if p.CIDR != "192.168.1.0/28" || p.Hosts != 14 || len(p.Used) != 4 || p.Free != 10 {
		t.Fatalf("plan : %+v", p)
	}
	if p.Used[0].Role != "gateway" || p.Used[2].Role != "self" || p.Used[3].Online {
		t.Errorf("adresses prises : %+v", p.Used)
	}
	// Plages libres, la plus grande d'abord : .3-.9 (7), .11-.13 (3).
	if len(p.Ranges) != 2 || p.Ranges[0] != (PlanRange{From: "192.168.1.3", To: "192.168.1.9", Count: 7}) || p.Ranges[1] != (PlanRange{From: "192.168.1.11", To: "192.168.1.13", Count: 3}) {
		t.Errorf("plages : %+v", p.Ranges)
	}
	if _, err := addressPlan("10.0.0.0/8", nil); err == nil || !strings.Contains(err.Error(), "trop grand") {
		t.Errorf("/8 : %v", err)
	}
	if _, err := addressPlan("10.0.0.0/31", nil); err == nil {
		t.Error("/31 : erreur attendue")
	}
	if p, _ := addressPlan("10.0.0.0/24", nil); p.Free != 254 || len(p.Ranges) != 1 || p.Ranges[0].Count != 254 {
		t.Errorf("réseau vide : %+v", p)
	}
}

func TestCheckPorts(t *testing.T) {
	a, p := newApp(t)
	open, closed := tcpPair(t)
	res, err := a.CheckPorts("127.0.0.1", strings.Join([]string{itoa(open), itoa(closed)}, ","))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Detailed || res.Total != 2 || res.Open != 1 || res.Closed != 1 || res.Filtered != 0 || len(res.Ports) != 2 {
		t.Fatalf("résultat : %+v", res)
	}
	for _, st := range res.Ports {
		if (st.Port == open && st.State != "open") || (st.Port == closed && st.State != "closed") {
			t.Errorf("port %d : %s", st.Port, st.State)
		}
	}
	p.mu.Lock()
	if p.events["tool:ports"] == 0 {
		t.Error("aucun avancement publié")
	}
	p.mu.Unlock()
	a.mu.Lock()
	if len(a.tools) != 0 {
		t.Errorf("tâche restée inscrite : %v", a.tools)
	}
	a.mu.Unlock()
	for _, bad := range [][2]string{{"x", "80"}, {"127.0.0.1", ""}, {"127.0.0.1", "0"}, {"127.0.0.1", "abc"}} {
		if _, err := a.CheckPorts(bad[0], bad[1]); err == nil {
			t.Errorf("%v : erreur attendue", bad)
		}
	}
}

func TestResolveTarget(t *testing.T) {
	a, _ := newApp(t)
	defer func(f func() []hostdisc.Link) { linksFn = f }(linksFn)
	linksFn = func() []hostdisc.Link { return nil }
	a.live = func(ip string) (model.Device, bool) {
		if ip != "192.168.1.20" {
			return model.Device{}, false
		}
		return model.Device{IP: ip, Name: "nas", MAC: "AA:BB:CC:00:11:22", Ports: []model.Port{{Number: 445}, {Number: 161, Proto: "udp"}}}, true
	}
	got, err := a.ResolveTarget(" 192.168.1.20 ")
	if err != nil || got.IP != "192.168.1.20" || !got.Known || got.Name != "nas" || got.MAC == "" || len(got.Ports) != 1 || got.Ports[0] != 445 {
		t.Errorf("appareil connu : %+v %v", got, err)
	}
	if got, err := a.ResolveTarget("10.9.8.7"); err != nil || got.Known || got.OnLink {
		t.Errorf("adresse inconnue : %+v %v", got, err)
	}
	if got, err := a.ResolveTarget("localhost"); err != nil || got.IP != "127.0.0.1" || got.Name != "localhost" {
		t.Errorf("nom : %+v %v", got, err)
	}
	for _, bad := range []string{"", "::1", "a b", "http://x/", "x@y"} {
		if _, err := a.ResolveTarget(bad); err == nil {
			t.Errorf("%q : erreur attendue", bad)
		}
	}
}

func TestStopTool(t *testing.T) {
	a, _ := newApp(t)
	ctx, done := a.startTool("essai", time.Minute)
	// Une relance du même nom arrête la précédente.
	ctx2, done2 := a.startTool("essai", time.Minute)
	if ctx.Err() == nil {
		t.Error("la première tâche devait être arrêtée")
	}
	done() // ne retire pas l'inscription de la seconde
	a.mu.Lock()
	n := len(a.tools)
	a.mu.Unlock()
	if n != 1 || ctx2.Err() != nil {
		t.Errorf("la seconde tâche doit rester : %d inscrite(s), %v", n, ctx2.Err())
	}
	a.StopTool("essai")
	if ctx2.Err() == nil {
		t.Error("StopTool n'a pas arrêté la tâche")
	}
	done2()
	a.StopTool("inconnue")
}

func TestWakeAndWait(t *testing.T) {
	a, p := newApp(t)
	defer func(d time.Duration) { wakeWait = d }(wakeWait)
	wakeWait = 400 * time.Millisecond
	if _, err := a.WakeAndWait("pas-une-mac", "127.0.0.1"); err == nil {
		t.Error("MAC invalide : erreur attendue")
	}
	if _, err := a.WakeAndWait("AA:BB:CC:00:11:22", "x"); err == nil {
		t.Error("adresse invalide : erreur attendue")
	}
	// La boucle locale répond tout de suite : réveil constaté.
	res, err := a.WakeAndWait("AA:BB:CC:00:11:22", "127.0.0.1")
	if err != nil {
		t.Skipf("envoi du paquet de réveil impossible ici : %v", err)
	}
	if !res.Up || res.Method == "" {
		t.Errorf("réveil : %+v", res)
	}
	p.mu.Lock()
	if p.events["tool:wake"] == 0 {
		t.Error("aucun avancement publié")
	}
	p.mu.Unlock()
}

func TestDemoTools(t *testing.T) {
	a, _ := newApp(t)
	if err := a.LoadDemo(); err != nil {
		t.Fatal(err)
	}
	var gw, phone model.Device
	for _, d := range a.engine.Devices() {
		if d.IsGateway && gw.IP == "" {
			gw = d
		}
		if d.Type == model.TypePhone && d.Online && phone.IP == "" {
			phone = d
		}
	}
	if gw.IP == "" {
		t.Fatal("pas de passerelle dans la démonstration")
	}
	// En démonstration, rien ne part sur le réseau : les réponses viennent des fiches.
	udp, err := a.ScanUDP(gw.IP)
	if err != nil || len(udp.Services) == 0 || udp.Asked == 0 {
		t.Errorf("UDP de démonstration : %+v %v", udp, err)
	}
	ports, err := a.CheckPorts(gw.IP, "1-1024")
	if err != nil || ports.Open == 0 || ports.Detailed {
		t.Errorf("ports de démonstration : %+v %v", ports, err)
	}
	probes := a.demoPing()
	if _, _, ok := probes.icmp(context.Background(), netip.MustParseAddr(gw.IP), 40*time.Millisecond); !ok {
		t.Error("la passerelle de démonstration répond au ping")
	}
	if phone.IP != "" {
		addr := netip.MustParseAddr(phone.IP)
		if _, _, ok := probes.icmp(context.Background(), addr, 40*time.Millisecond); ok {
			t.Error("un téléphone de démonstration ignore l'écho ICMP")
		}
		if mac, _, ok, _ := probes.arp(context.Background(), addr, nil, 40*time.Millisecond); !ok || mac != phone.MAC {
			t.Errorf("…mais répond en ARP : %q %v", mac, ok)
		}
	}
	if _, _, ok := probes.icmp(context.Background(), netip.MustParseAddr("192.168.1.254"), 40*time.Millisecond); ok {
		t.Error("une adresse absente de la démonstration ne répond pas")
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// tcpPair rend un port local ouvert et un port fermé.
func tcpPair(t *testing.T) (open, closed int) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	l2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed = l2.Addr().(*net.TCPAddr).Port
	l2.Close()
	return l.Addr().(*net.TCPAddr).Port, closed
}
