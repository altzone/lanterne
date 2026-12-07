package netinfo

import (
	"strings"
	"testing"

	"github.com/altzone/lanterne/internal/model"
)

func TestParseTargets(t *testing.T) {
	cases := []struct {
		spec        string
		n           int
		first, last string
	}{
		{"192.168.1.0/24", 254, "192.168.1.1", "192.168.1.254"},
		{"192.168.1.17/24", 254, "192.168.1.1", "192.168.1.254"},
		{"10.0.0.1-10.0.0.50", 50, "10.0.0.1", "10.0.0.50"},
		{"10.0.0.1-50", 50, "10.0.0.1", "10.0.0.50"},
		{"172.16.0.5", 1, "172.16.0.5", "172.16.0.5"},
		{"10.0.0.0/31", 2, "10.0.0.0", "10.0.0.1"},
		{"10.0.0.7/32", 1, "10.0.0.7", "10.0.0.7"},
		{"192.168.1.0/30, 192.168.1.2 ; 192.168.1.9", 3, "192.168.1.1", "192.168.1.9"},
		{"10.1.0.0/16", 65534, "10.1.0.1", "10.1.255.254"},
	}
	for _, c := range cases {
		got, err := ParseTargets(c.spec)
		if err != nil {
			t.Errorf("%q: %v", c.spec, err)
			continue
		}
		if len(got) != c.n || got[0].String() != c.first || got[len(got)-1].String() != c.last {
			t.Errorf("%q: %d adresses [%s..%s], attendu %d [%s..%s]", c.spec, len(got), got[0], got[len(got)-1], c.n, c.first, c.last)
		}
	}
	for _, bad := range []string{"", "10.0.0.0/8", "10.0.0.50-10.0.0.1", "300.1.1.1/24", "fe80::1", "10.0.0.1-10.2.0.1"} {
		if _, err := ParseTargets(bad); err == nil {
			t.Errorf("%q devrait être refusé", bad)
		}
	}
}

// Un nom d'hôte Windows contient un tiret : ce n'est pas une plage.
func TestIsRange(t *testing.T) {
	for spec, want := range map[string]bool{
		"10.0.0.1-50":         true,
		"10.0.0.1-10.0.0.50":  true,
		"DESKTOP-7K2QH1P":     false,
		"nas-bureau.lan":      false,
		"192.168.1.10":        false,
		"imprimante":          false,
		"2001:db8::1-2":       false,
		"10.0.0.300-10.0.0.5": false,
	} {
		if got := isRange(spec); got != want {
			t.Errorf("isRange(%q) = %v, attendu %v", spec, got, want)
		}
	}
}

func TestPickDefault(t *testing.T) {
	type nic struct {
		kind, gw string
		metric   uint32
	}
	cases := []struct {
		name string
		nics []nic
		want int
	}{
		{"aucune passerelle", []nic{{"ethernet", "", 25}, {"wifi", "", 35}}, -1},
		{"une seule", []nic{{"virtual", "", 15}, {"wifi", "192.168.1.1", 35}}, 1},
		{"la plus petite métrique entre deux cartes physiques", []nic{{"wifi", "192.168.1.1", 35}, {"ethernet", "192.168.1.1", 25}}, 1},
		// Le client VPN de l'entreprise pose une route par défaut prioritaire :
		// le réseau à inventorier reste celui de la maison.
		{"le Wi-Fi avant un VPN de plus petite métrique", []nic{{"vpn", "10.8.0.1", 1}, {"wifi", "192.168.1.1", 35}}, 1},
		{"l'Ethernet avant une carte virtuelle", []nic{{"virtual", "172.20.0.1", 5}, {"ethernet", "192.168.1.1", 25}}, 1},
		// Commutateur externe Hyper-V : la carte physique n'a plus d'adresse.
		{"la carte virtuelle faute de mieux", []nic{{"virtual", "192.168.1.1", 25}, {"vpn", "10.8.0.1", 1}}, 0},
		{"un VPN seul", []nic{{"vpn", "10.8.0.1", 1}, {"ethernet", "", 25}}, 0},
		{"un modem cellulaire avant un VPN", []nic{{"vpn", "10.8.0.1", 1}, {"other", "100.64.0.1", 55}}, 1},
	}
	for _, c := range cases {
		var nets []model.Network
		var metrics []uint32
		for _, n := range c.nics {
			nets = append(nets, model.Network{Kind: n.kind, Gateway: n.gw})
			metrics = append(metrics, n.metric)
		}
		if got := pickDefault(nets, metrics); got != c.want {
			t.Errorf("%s : %d, attendu %d", c.name, got, c.want)
		}
	}
}

func TestFinish(t *testing.T) {
	nets := finish([]model.Network{
		{Name: "APIPA", Kind: "ethernet", IP: "169.254.12.7", PrefixLen: 16},
		{Name: "VPN", Kind: "vpn", IP: "10.8.0.6", PrefixLen: 24},
		{Name: "Grand", Kind: "ethernet", IP: "10.3.7.5", PrefixLen: 8},
		{Name: "Wi-Fi", Kind: "wifi", IP: "192.168.1.23", PrefixLen: 24, Gateway: "192.168.1.1", IsDefault: true},
		{Name: "Pair", Kind: "other", IP: "10.0.0.1", PrefixLen: 31},
	})
	by := map[string]model.Network{}
	var order []string
	for _, n := range nets {
		by[n.Name] = n
		order = append(order, n.Name)
	}
	// Route par défaut, cartes physiques, VPN, le reste, puis l'adresse automatique.
	if want := "Wi-Fi Grand VPN Pair APIPA"; strings.Join(order, " ") != want {
		t.Errorf("ordre : %v, attendu %s", order, want)
	}
	if n := by["Wi-Fi"]; n.CIDR != "192.168.1.0/24" || n.ScanCIDR != "192.168.1.0/24" || n.Hosts != 254 {
		t.Errorf("Wi-Fi : %+v", n)
	}
	// 10.0.0.0/8 : seize millions d'adresses. La cible proposée est le /24
	// du poste ; le sous-réseau réel reste connu.
	if n := by["Grand"]; n.CIDR != "10.0.0.0/8" || n.ScanCIDR != "10.3.7.0/24" || n.Hosts != 254 {
		t.Errorf("Grand : %+v", n)
	}
	if n := by["APIPA"]; n.CIDR != "169.254.0.0/16" || n.ScanCIDR != "169.254.0.0/16" || n.Hosts != 65534 {
		t.Errorf("APIPA : %+v", n)
	}
	if n := by["Pair"]; n.ScanCIDR != "10.0.0.0/31" || n.Hosts != 2 {
		t.Errorf("Pair : %+v", n)
	}
	// La cible proposée doit toujours être acceptée par l'analyse des cibles.
	for _, n := range nets {
		addrs, err := ParseTargets(n.ScanCIDR)
		if err != nil {
			t.Errorf("%s : cible proposée %q refusée : %v", n.Name, n.ScanCIDR, err)
			continue
		}
		if len(addrs) != n.Hosts {
			t.Errorf("%s : %d adresse(s) annoncée(s), %d dans %s", n.Name, n.Hosts, len(addrs), n.ScanCIDR)
		}
	}
}

func TestDefaultAvoidsLinkLocal(t *testing.T) {
	nets := []model.Network{
		{Name: "Câble direct", Kind: "ethernet", IP: "169.254.12.7"},
		{Name: "Wi-Fi sans passerelle", Kind: "wifi", IP: "192.168.4.2"},
	}
	if d := Default(nets); d == nil || d.Name != "Wi-Fi sans passerelle" {
		t.Errorf("interface par défaut : %+v", d)
	}
	// Seule interface : elle est proposée quand même.
	if d := Default(nets[:1]); d == nil || d.Name != "Câble direct" {
		t.Errorf("interface unique : %+v", d)
	}
	if Default(nil) != nil {
		t.Error("interface par défaut sans interface")
	}
}
