package hostdisc

import (
	"context"
	"net/netip"
	"sort"
	"sync"
	"testing"
	"time"
)

func addr(s string) netip.Addr     { return netip.MustParseAddr(s) }
func prefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// fakeNet est un réseau imaginaire : qui répond à l'ARP, au ping, en TCP, et
// ce que contient la table de voisinage.
type fakeNet struct {
	mu    sync.Mutex
	arp   map[netip.Addr]string // adresses qui répondent à l'ARP → MAC
	noARP bool                  // l'ARP échoue pour une raison propre au poste
	ping  map[netip.Addr]bool
	tcp   map[netip.Addr]bool
	table []Neighbor
	// tableBefore : contenu de la table avant le balayage, s'il diffère
	// (hasBefore) de celui d'après.
	tableBefore []Neighbor
	hasBefore   bool
	tableReads  int
	arpCalls    map[netip.Addr]netip.Addr // cible → source utilisée
	pingCalls   map[netip.Addr]int
	// deaf : nombre de demandes ARP qu'une adresse laisse sans réponse avant
	// de répondre ; arpAsks compte les demandes reçues.
	deaf    map[netip.Addr]int
	arpAsks map[netip.Addr]int
}

func (f *fakeNet) probes() probes {
	f.arpCalls, f.pingCalls, f.arpAsks = map[netip.Addr]netip.Addr{}, map[netip.Addr]int{}, map[netip.Addr]int{}
	return probes{
		arp: func(ip, src netip.Addr) (string, arpVerdict) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.arpCalls[ip] = src
			f.arpAsks[ip]++
			if f.noARP {
				return "", arpUnusable
			}
			if f.arpAsks[ip] <= f.deaf[ip] {
				return "", arpAbsent
			}
			if mac, ok := f.arp[ip]; ok {
				return mac, arpFound
			}
			return "", arpAbsent
		},
		ping: func(_ context.Context, ip netip.Addr, _ time.Duration) (time.Duration, int, bool) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.pingCalls[ip]++
			return time.Millisecond, 64, f.ping[ip]
		},
		tcp: func(_ context.Context, ip netip.Addr, _ []int, _ time.Duration) (time.Duration, bool) {
			return time.Millisecond, f.tcp[ip]
		},
		neighbors: func() []Neighbor {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.tableReads++
			if f.hasBefore && f.tableReads == 1 {
				return f.tableBefore
			}
			return f.table
		},
	}
}

// run balaie et rend, par adresse, la dernière méthode et la MAC annoncées.
func (f *fakeNet) run(t *testing.T, targets []string, links ...Link) map[string]Host {
	t.Helper()
	var list []netip.Addr
	for _, s := range targets {
		list = append(list, addr(s))
	}
	var mu sync.Mutex
	got := map[string]Host{}
	sweep(context.Background(), list, Options{Links: links, Concurrency: 4}, f.probes(), func(h Host) {
		mu.Lock()
		defer mu.Unlock()
		prev := got[h.IP.String()]
		if h.MAC == "" {
			h.MAC = prev.MAC
		}
		if prev.Method != "" && h.Method == "neighbor" {
			h.Method = prev.Method + "+neighbor"
		}
		got[h.IP.String()] = h
	}, nil)
	return got
}

func keys(m map[string]Host) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var (
	lan  = Link{Prefix: prefix("192.168.1.0/24"), Source: addr("192.168.1.10"), Index: 7}
	lan2 = Link{Prefix: prefix("192.168.50.0/24"), Source: addr("192.168.50.20"), Index: 9}
)

func TestLinkEdge(t *testing.T) {
	cases := []struct {
		link string
		ip   string
		want bool
	}{
		{"192.168.1.0/24", "192.168.1.0", true},
		{"192.168.1.0/24", "192.168.1.255", true},
		{"192.168.1.0/24", "192.168.1.1", false},
		{"192.168.1.0/24", "192.168.1.254", false},
		{"10.0.0.0/23", "10.0.0.255", false}, // au milieu d'un /23 : un hôte comme un autre
		{"10.0.0.0/23", "10.0.1.255", true},
		{"10.0.0.0/23", "10.0.1.0", false},
		{"172.16.5.64/26", "172.16.5.64", true},
		{"172.16.5.64/26", "172.16.5.127", true},
		{"10.0.0.0/31", "10.0.0.0", false}, // lien point à point : les deux adresses sont des hôtes
		{"10.0.0.0/31", "10.0.0.1", false},
		{"10.0.0.5/32", "10.0.0.5", false},
	}
	for _, c := range cases {
		if got := (Link{Prefix: prefix(c.link)}).edge(addr(c.ip)); got != c.want {
			t.Errorf("%s dans %s : %v, attendu %v", c.ip, c.link, got, c.want)
		}
	}
}

// Chaque cible est interrogée depuis la carte de son propre sous-réseau :
// avec une seule source pour tout le scan, les hôtes de la seconde carte
// étaient déclarés absents.
func TestSweepUsesSourceOfEachLink(t *testing.T) {
	f := &fakeNet{arp: map[netip.Addr]string{
		addr("192.168.1.1"):  "AA:AA:AA:00:00:01",
		addr("192.168.50.1"): "BB:BB:BB:00:00:01",
	}}
	got := f.run(t, []string{"192.168.1.1", "192.168.1.2", "192.168.50.1", "8.8.8.8"}, lan, lan2)
	if want := []string{"192.168.1.1", "192.168.50.1"}; !equal(keys(got), want) {
		t.Fatalf("hôtes trouvés : %v, attendu %v", keys(got), want)
	}
	if src := f.arpCalls[addr("192.168.1.1")]; src != lan.Source {
		t.Errorf("192.168.1.1 interrogé depuis %v", src)
	}
	if src := f.arpCalls[addr("192.168.50.1")]; src != lan2.Source {
		t.Errorf("192.168.50.1 interrogé depuis %v", src)
	}
	if _, called := f.arpCalls[addr("8.8.8.8")]; called {
		t.Error("ARP tenté vers une adresse hors des liens")
	}
	// Hors lien : deux échos ; absent du lien : aucun.
	if n := f.pingCalls[addr("8.8.8.8")]; n != 2 {
		t.Errorf("8.8.8.8 : %d écho(s)", n)
	}
	if n := f.pingCalls[addr("192.168.1.2")]; n != 0 {
		t.Errorf("192.168.1.2, absent à l'ARP, a quand même reçu %d écho(s)", n)
	}
}

// Deux cartes sur le même réseau (Wi-Fi et Ethernet d'un portable sur sa
// station d'accueil) : c'est la première de la liste qui sert.
func TestSweepPrefersFirstLink(t *testing.T) {
	wifi := Link{Prefix: prefix("192.168.1.0/24"), Source: addr("192.168.1.11"), Index: 12}
	f := &fakeNet{arp: map[netip.Addr]string{addr("192.168.1.1"): "AA:AA:AA:00:00:01"}}
	f.run(t, []string{"192.168.1.1"}, wifi, lan)
	if src := f.arpCalls[addr("192.168.1.1")]; src != wifi.Source {
		t.Errorf("source %v, attendu celle de la première carte", src)
	}
}

// Sans lien (cible d'un tunnel VPN, ou derrière un routeur), l'ARP n'est pas
// tenté et la table de voisinage ne compte pas : ce sont l'ICMP et le TCP
// qui décident.
func TestSweepOffLink(t *testing.T) {
	f := &fakeNet{
		arp:  map[netip.Addr]string{addr("10.8.0.1"): "00:FF:00:00:00:01", addr("10.8.0.2"): "00:FF:00:00:00:01", addr("10.8.0.3"): "00:FF:00:00:00:01"},
		ping: map[netip.Addr]bool{addr("10.8.0.1"): true},
		tcp:  map[netip.Addr]bool{addr("10.8.0.3"): true},
		// La carte TAP a rempli la table d'adresses qu'elle invente.
		table: []Neighbor{{IP: addr("10.8.0.2"), MAC: "00:FF:00:00:00:01", Index: 30}, {IP: addr("10.8.0.4"), MAC: "00:FF:00:00:00:01", Index: 30}},
	}
	got := f.run(t, []string{"10.8.0.1", "10.8.0.2", "10.8.0.3", "10.8.0.4"}, lan)
	if want := []string{"10.8.0.1", "10.8.0.3"}; !equal(keys(got), want) {
		t.Fatalf("hôtes trouvés : %v, attendu %v", keys(got), want)
	}
	if len(f.arpCalls) != 0 {
		t.Errorf("ARP tenté : %v", f.arpCalls)
	}
	if got["10.8.0.1"].Method != "icmp" || got["10.8.0.3"].Method != "tcp" || got["10.8.0.1"].MAC != "" {
		t.Errorf("méthodes : %+v", got)
	}
}

// La table de voisinage garde un moment le souvenir d'un hôte parti : elle
// ne doit pas contredire l'ARP direct, qui vient d'avoir lieu.
func TestSweepNeighborTableDoesNotResurrect(t *testing.T) {
	f := &fakeNet{
		arp: map[netip.Addr]string{addr("192.168.1.1"): "AA:AA:AA:00:00:01"},
		table: []Neighbor{
			{IP: addr("192.168.1.1"), MAC: "AA:AA:AA:00:00:01", Index: 7},
			{IP: addr("192.168.1.77"), MAC: "CC:CC:CC:00:00:77", Index: 7},  // parti
			{IP: addr("192.168.1.78"), MAC: "CC:CC:CC:00:00:78", Index: 12}, // souvenir d'une autre carte
		},
	}
	got := f.run(t, []string{"192.168.1.1", "192.168.1.77", "192.168.1.78"}, lan)
	if want := []string{"192.168.1.1"}; !equal(keys(got), want) {
		t.Fatalf("hôtes trouvés : %v, attendu %v", keys(got), want)
	}
	if got["192.168.1.1"].Method != "arp" {
		t.Errorf("192.168.1.1 : %+v", got["192.168.1.1"])
	}
}

// Quand l'ARP ne fonctionne pas depuis le poste, la table reste utile : elle
// donne la MAC d'un hôte vu au ping, et révèle un hôte muet — mais seulement
// par les lignes de la bonne carte.
func TestSweepNeighborTableFillsIn(t *testing.T) {
	f := &fakeNet{
		noARP: true,
		ping:  map[netip.Addr]bool{addr("192.168.1.1"): true},
		table: []Neighbor{
			{IP: addr("192.168.1.1"), MAC: "AA:AA:AA:00:00:01", Index: 7},
			{IP: addr("192.168.1.50"), MAC: "DD:DD:DD:00:00:50", Index: 7},
			{IP: addr("192.168.1.51"), MAC: "DD:DD:DD:00:00:51", Index: 12}, // autre carte
			{IP: addr("192.168.1.99"), MAC: "DD:DD:DD:00:00:99", Index: 7},  // hors des cibles
			{IP: addr("192.168.1.255"), MAC: "DD:DD:DD:00:00:FF", Index: 7}, // diffusion
		},
	}
	got := f.run(t, []string{"192.168.1.1", "192.168.1.50", "192.168.1.51", "192.168.1.255"}, lan)
	if want := []string{"192.168.1.1", "192.168.1.50"}; !equal(keys(got), want) {
		t.Fatalf("hôtes trouvés : %v, attendu %v", keys(got), want)
	}
	if h := got["192.168.1.1"]; h.Method != "icmp+neighbor" || h.MAC != "AA:AA:AA:00:00:01" {
		t.Errorf("192.168.1.1 : %+v", h)
	}
	if h := got["192.168.1.50"]; h.Method != "neighbor" || h.MAC != "DD:DD:DD:00:00:50" {
		t.Errorf("192.168.1.50 : %+v", h)
	}
}

// Une table sans index d'interface (système qui ne le donne pas) est
// acceptée telle quelle.
func TestSweepNeighborWithoutIndex(t *testing.T) {
	f := &fakeNet{noARP: true, table: []Neighbor{{IP: addr("192.168.1.50"), MAC: "DD:DD:DD:00:00:50"}}}
	got := f.run(t, []string{"192.168.1.50"}, lan)
	if _, ok := got["192.168.1.50"]; !ok {
		t.Error("ligne sans index ignorée")
	}
}

// L'adresse de réseau et l'adresse de diffusion d'un lien ne sont pas des
// hôtes : une plage saisie à la main peut les contenir, elles ne sont pas
// sondées.
func TestSweepSkipsEdges(t *testing.T) {
	f := &fakeNet{
		arp:  map[netip.Addr]string{addr("192.168.1.255"): "FF:FF:FF:FF:FF:FF", addr("192.168.1.1"): "AA:AA:AA:00:00:01"},
		ping: map[netip.Addr]bool{addr("192.168.1.255"): true, addr("192.168.1.0"): true},
	}
	got := f.run(t, []string{"192.168.1.0", "192.168.1.1", "192.168.1.255"}, lan)
	if want := []string{"192.168.1.1"}; !equal(keys(got), want) {
		t.Fatalf("hôtes trouvés : %v, attendu %v", keys(got), want)
	}
	for _, edge := range []string{"192.168.1.0", "192.168.1.255"} {
		if _, called := f.arpCalls[addr(edge)]; called || f.pingCalls[addr(edge)] != 0 {
			t.Errorf("%s a été sondée", edge)
		}
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Un hôte qui ne répond pas à l'ARP direct mais dont la ligne est apparue
// dans la table pendant le balayage est bien là : il a parlé à ce poste. Une
// ligne déjà présente avant, elle, reste un souvenir.
func TestSweepNeighborLearnedDuringSweep(t *testing.T) {
	f := &fakeNet{
		hasBefore: true,
		tableBefore: []Neighbor{
			{IP: addr("192.168.1.77"), MAC: "CC:CC:CC:00:00:77", Index: 7}, // souvenir d'un hôte parti
			{IP: addr("192.168.1.80"), MAC: "CC:CC:CC:00:00:80", Index: 7}, // adresse reprise depuis
		},
		table: []Neighbor{
			{IP: addr("192.168.1.77"), MAC: "CC:CC:CC:00:00:77", Index: 7},
			{IP: addr("192.168.1.78"), MAC: "DD:DD:DD:00:00:78", Index: 7},  // apparue pendant le balayage
			{IP: addr("192.168.1.79"), MAC: "DD:DD:DD:00:00:79", Index: 12}, // apparue, mais sur une autre carte
			{IP: addr("192.168.1.80"), MAC: "EE:EE:EE:00:00:80", Index: 7},  // nouvelle MAC : un autre appareil
		},
	}
	got := f.run(t, []string{"192.168.1.77", "192.168.1.78", "192.168.1.79", "192.168.1.80"}, lan)
	if want := []string{"192.168.1.78", "192.168.1.80"}; !equal(keys(got), want) {
		t.Fatalf("hôtes trouvés : %v, attendu %v", keys(got), want)
	}
	if h := got["192.168.1.78"]; h.Method != "neighbor" || h.MAC != "DD:DD:DD:00:00:78" {
		t.Errorf("192.168.1.78 : %+v", h)
	}
	if h := got["192.168.1.80"]; h.MAC != "EE:EE:EE:00:00:80" {
		t.Errorf("192.168.1.80 : %+v", h)
	}
}

func TestLateMAC(t *testing.T) {
	second := Link{Prefix: prefix("10.0.0.0/24"), Source: addr("10.0.0.5"), Index: 12}
	f := &fakeNet{
		arp: map[netip.Addr]string{addr("192.168.1.10"): "AA:AA:AA:00:00:10"},
		table: []Neighbor{
			{IP: addr("192.168.1.10"), MAC: "FF:00:00:00:00:10", Index: 7}, // la réponse directe prime
			{IP: addr("192.168.1.20"), MAC: "BB:BB:BB:00:00:20", Index: 7},
			{IP: addr("192.168.1.30"), MAC: "BB:BB:BB:00:00:30", Index: 12}, // apprise par une autre carte
			{IP: addr("192.168.1.40"), MAC: "BB:BB:BB:00:00:40"},            // sans index
			{IP: addr("192.168.1.255"), MAC: "BB:BB:BB:00:00:FF", Index: 7},
			{IP: addr("172.16.0.9"), MAC: "BB:BB:BB:00:00:09", Index: 7}, // hors de tout lien
			{IP: addr("10.0.0.9"), MAC: "BB:BB:BB:00:01:09", Index: 12},
		},
	}
	links := []Link{lan, second}
	cases := []struct {
		name        string
		ip          string
		ask         bool
		mac, method string
		asked       bool // l'hôte a-t-il été interrogé en ARP
	}{
		{"répond à l'ARP direct", "192.168.1.10", true, "AA:AA:AA:00:00:10", "arp", true},
		{"sans interroger : la table", "192.168.1.10", false, "FF:00:00:00:00:10", "neighbor", false},
		{"muet à l'ARP, connu de Windows", "192.168.1.20", true, "BB:BB:BB:00:00:20", "neighbor", true},
		{"ligne d'une autre carte", "192.168.1.30", true, "", "", true},
		{"ligne sans index", "192.168.1.40", false, "BB:BB:BB:00:00:40", "neighbor", false},
		{"inconnu de tous", "192.168.1.50", true, "", "", true},
		{"adresse de diffusion", "192.168.1.255", true, "", "", false},
		{"hors de tout lien", "172.16.0.9", true, "", "", false},
		{"second lien : sa propre carte", "10.0.0.9", true, "BB:BB:BB:00:01:09", "neighbor", true},
	}
	for _, c := range cases {
		sys := f.probes()
		mac, method := lateMAC(addr(c.ip), links, c.ask, sys)
		if mac != c.mac || method != c.method {
			t.Errorf("%s : %q par %q, attendu %q par %q", c.name, mac, method, c.mac, c.method)
		}
		src, asked := f.arpCalls[addr(c.ip)]
		if asked != c.asked {
			t.Errorf("%s : interrogé en ARP = %v, attendu %v", c.name, asked, c.asked)
		}
		if asked {
			if want := LinkOf(links, addr(c.ip)).Source; src != want {
				t.Errorf("%s : ARP émis depuis %v, attendu %v", c.name, src, want)
			}
		}
	}
	// Poste sans ARP actif : la table seule.
	sys := f.probes()
	sys.arp = nil
	if mac, method := lateMAC(addr("192.168.1.20"), links, true, sys); mac != "BB:BB:BB:00:00:20" || method != "neighbor" {
		t.Errorf("sans ARP actif : %q par %q", mac, method)
	}
	// L'ARP inutilisable depuis le poste n'empêche pas de lire la table.
	f.noARP = true
	if mac, _ := lateMAC(addr("192.168.1.20"), links, true, f.probes()); mac != "BB:BB:BB:00:00:20" {
		t.Errorf("ARP inutilisable : %q", mac)
	}
}

// Une demande ARP part en diffusion, sans accusé de réception : une adresse
// du lien restée muette est interrogée une seconde fois.
func TestSweepSecondChance(t *testing.T) {
	lan := Link{Prefix: prefix("192.168.1.0/24"), Source: addr("192.168.1.2"), Index: 7}
	f := &fakeNet{
		arp: map[netip.Addr]string{
			addr("192.168.1.10"): "AA:AA:AA:00:00:10",
			addr("192.168.1.20"): "AA:AA:AA:00:00:20", // manque la première demande
			addr("192.168.1.30"): "AA:AA:AA:00:00:30", // manque les deux
		},
		deaf: map[netip.Addr]int{addr("192.168.1.20"): 1, addr("192.168.1.30"): 2},
		ping: map[netip.Addr]bool{addr("192.168.1.20"): true},
		// Ancien souvenir de la table pour l'adresse éteinte : il ne compte pas.
		table: []Neighbor{{IP: addr("192.168.1.40"), MAC: "AA:AA:AA:00:00:40", Index: 7}},
	}
	got := f.run(t, []string{"192.168.1.0", "192.168.1.10", "192.168.1.20", "192.168.1.30", "192.168.1.40", "10.9.9.9"}, lan)
	if h, ok := got["192.168.1.20"]; !ok || h.Method != "arp" || h.MAC != "AA:AA:AA:00:00:20" || h.TTL != 64 {
		t.Errorf("répond à la seconde demande : %+v (trouvé : %v)", h, ok)
	}
	for _, ip := range []string{"192.168.1.30", "192.168.1.40", "192.168.1.0", "10.9.9.9"} {
		if h, ok := got[ip]; ok {
			t.Errorf("%s ne devait pas être vu : %+v", ip, h)
		}
	}
	want := map[string]int{
		"192.168.1.10": 1, // a répondu : pas de seconde demande
		"192.168.1.20": 2,
		"192.168.1.30": 2, // deux demandes, pas davantage
		"192.168.1.40": 2,
		"192.168.1.0":  0, // adresse du réseau : jamais interrogée
		"10.9.9.9":     0, // hors du lien : pas d'ARP
	}
	for ip, n := range want {
		if f.arpAsks[addr(ip)] != n {
			t.Errorf("%s : %d demandes ARP, attendu %d", ip, f.arpAsks[addr(ip)], n)
		}
	}
	if n := f.pingCalls[addr("10.9.9.9")]; n != 2 {
		t.Errorf("hôte hors du lien : %d échos, attendu 2 (pas de seconde passe)", n)
	}
}

// Une grande plage n'est pas balayée deux fois.
func TestSweepSecondChanceBounded(t *testing.T) {
	wide := Link{Prefix: prefix("10.0.0.0/16"), Source: addr("10.0.0.2"), Index: 7}
	list := func(n int) []netip.Addr {
		var out []netip.Addr
		a := addr("10.0.1.1")
		for i := 0; i < n; i++ {
			out = append(out, a)
			a = a.Next()
		}
		return out
	}
	for _, c := range []struct{ targets, asks int }{{secondChanceMax, 2}, {secondChanceMax + 1, 1}} {
		f := &fakeNet{}
		sweep(context.Background(), list(c.targets), Options{Links: []Link{wide}, Concurrency: 64}, f.probes(), func(Host) {}, nil)
		if n := f.arpAsks[addr("10.0.1.1")]; n != c.asks {
			t.Errorf("%d cibles : %d demandes ARP par adresse, attendu %d", c.targets, n, c.asks)
		}
	}
}

// Les sondes ne partent pas toutes au même instant.
func TestSweepPace(t *testing.T) {
	const pace = 5 * time.Millisecond
	lan := Link{Prefix: prefix("192.168.1.0/24"), Source: addr("192.168.1.2"), Index: 7}
	var list []netip.Addr
	f := &fakeNet{arp: map[netip.Addr]string{}}
	a := addr("192.168.1.10")
	for i := 0; i < 11; i++ {
		list = append(list, a)
		f.arp[a] = "AA:AA:AA:00:00:01"
		a = a.Next()
	}
	start := time.Now()
	sweep(context.Background(), list, Options{Links: []Link{lan}, Concurrency: 64, Pace: pace}, f.probes(), func(Host) {}, nil)
	if d := time.Since(start); d < 10*pace {
		t.Errorf("11 adresses lancées en %v : attendu au moins %v", d, 10*pace)
	}
	// Sans étalement, le balayage d'un réseau imaginaire est immédiat.
	start = time.Now()
	sweep(context.Background(), list, Options{Links: []Link{lan}, Concurrency: 64}, f.probes(), func(Host) {}, nil)
	if d := time.Since(start); d > 10*pace {
		t.Errorf("sans étalement : %v", d)
	}
	// Une annulation n'attend pas la fin de l'étalement.
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(2*pace, cancel)
	start = time.Now()
	sweep(ctx, list, Options{Links: []Link{lan}, Concurrency: 64, Pace: time.Second}, f.probes(), func(Host) {}, nil)
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("annulation prise en compte après %v", d)
	}
}

// Un hôte trouvé à la seconde demande n'est plus tenu pour absent : la table
// de voisinage complète sa MAC comme pour tout autre.
func TestSweepSecondChanceClearsAbsence(t *testing.T) {
	lan := Link{Prefix: prefix("192.168.1.0/24"), Source: addr("192.168.1.2"), Index: 7}
	row := Neighbor{IP: addr("192.168.1.20"), MAC: "AA:AA:AA:00:00:20", Index: 7}
	asks := 0
	sys := probes{
		// Muet à la première demande ; à la seconde, l'ARP n'est plus
		// utilisable depuis le poste et c'est l'écho qui répond.
		arp: func(netip.Addr, netip.Addr) (string, arpVerdict) {
			asks++
			if asks == 1 {
				return "", arpAbsent
			}
			return "", arpUnusable
		},
		ping: func(context.Context, netip.Addr, time.Duration) (time.Duration, int, bool) {
			return time.Millisecond, 64, true
		},
		tcp:       func(context.Context, netip.Addr, []int, time.Duration) (time.Duration, bool) { return 0, false },
		neighbors: func() []Neighbor { return []Neighbor{row} }, // la même ligne avant et après
	}
	var got []Host
	sweep(context.Background(), []netip.Addr{row.IP}, Options{Links: []Link{lan}, Concurrency: 1}, sys, func(h Host) { got = append(got, h) }, nil)
	if len(got) != 2 || got[0].Method != "icmp" || got[1].Method != "neighbor" || got[1].MAC != row.MAC {
		t.Errorf("attendu l'écho puis la MAC de la table, obtenu %+v", got)
	}
}
