package netinfo

import "testing"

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
