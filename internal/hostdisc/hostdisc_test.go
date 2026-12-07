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
	mu        sync.Mutex
	arp       map[netip.Addr]string // adresses qui répondent à l'ARP → MAC
	noARP     bool                  // l'ARP échoue pour une raison propre au poste
	ping      map[netip.Addr]bool
	tcp       map[netip.Addr]bool
	table     []Neighbor
	arpCalls  map[netip.Addr]netip.Addr // cible → source utilisée
	pingCalls map[netip.Addr]int
}

func (f *fakeNet) probes() probes {
	f.arpCalls, f.pingCalls = map[netip.Addr]netip.Addr{}, map[netip.Addr]int{}
	return probes{
		arp: func(ip, src netip.Addr) (string, arpVerdict) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.arpCalls[ip] = src
			if f.noARP {
				return "", arpUnusable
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
		neighbors: func() []Neighbor { return f.table },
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
