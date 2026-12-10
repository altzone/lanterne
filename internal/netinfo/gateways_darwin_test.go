//go:build darwin

package netinfo

import "testing"

func TestParseHardwarePorts(t *testing.T) {
	out := []byte(`
Hardware Port: Ethernet
Device: en0
Ethernet Address: 3c:22:fb:00:00:01

Hardware Port: Wi-Fi
Device: en1
Ethernet Address: 3c:22:fb:00:00:02

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: N/A

VLAN Configurations
===================
`)
	got := parseHardwarePorts(out)
	want := map[string]string{"en0": "Ethernet", "en1": "Wi-Fi", "bridge0": "Thunderbolt Bridge"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s : %q, attendu %q", k, got[k], v)
		}
	}
	if kindFrom("en1", "Wi-Fi") != "wifi" || kindFrom("en0", "Ethernet") != "ethernet" || kindFrom("utun3", "") != "vpn" {
		t.Error("type d'interface mal reconnu")
	}
}

// Sur une vraie machine (dont celles de l'intégration continue), la route
// par défaut est trouvée et rattachée à une interface listée.
func TestNetworksDarwin(t *testing.T) {
	nets, err := Networks()
	if err != nil {
		t.Fatal(err)
	}
	gws, primary := defaultGateways()
	t.Logf("passerelles %v, interface principale %q", gws, primary)
	found := false
	for _, n := range nets {
		t.Logf("%s (%s, %s) %s/%d passerelle %q défaut %v", n.Name, n.Kind, n.Description, n.IP, n.PrefixLen, n.Gateway, n.IsDefault)
		if n.IsDefault && n.Gateway != "" {
			found = true
		}
	}
	if !found {
		t.Error("aucune interface par défaut avec passerelle")
	}
}
