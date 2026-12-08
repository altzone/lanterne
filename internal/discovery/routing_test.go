package discovery

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

func hsrpV1(state, priority, group byte, vip net.IP) []byte {
	pkt := []byte{0, 0, state, 3, 10, priority, group, 0}
	pkt = append(pkt, []byte("cisco\x00\x00\x00")...)
	return append(pkt, vip.To4()...)
}

func TestHSRPv1(t *testing.T) {
	fs := parseHSRP(hsrpV1(16, 110, 1, net.IPv4(192, 168, 1, 1)), net.IPv4(192, 168, 1, 2))
	if len(fs) != 2 {
		t.Fatalf("routeur actif : deux observations attendues (routeur, adresse virtuelle), obtenu %d", len(fs))
	}
	if fs[0].IP != "192.168.1.2" || !strings.Contains(fs[0].Summary, "HSRP group 1 · Active · priority 110 · VIP 192.168.1.1") {
		t.Errorf("routeur : %+v", fs[0])
	}
	if fs[1].IP != "192.168.1.1" || !strings.Contains(fs[1].Summary, "active router 192.168.1.2") {
		t.Errorf("adresse virtuelle : %+v", fs[1])
	}
	d := (&collector{fs: []Finding{fs[0], fs[0]}}).device("")
	if len(d.Announcements) != 1 || d.Announcements[0].Fields["state"] != "Active" || d.Announcements[0].Fields["virtualIP"] != "192.168.1.1" || !hasSource(d, "hsrp") {
		t.Errorf("fiche : %+v", d.Announcements)
	}
	// Routeur de secours : une seule observation, rien sur l'adresse virtuelle.
	fs = parseHSRP(hsrpV1(8, 90, 1, net.IPv4(192, 168, 1, 1)), net.IPv4(192, 168, 1, 3))
	if len(fs) != 1 || !strings.Contains(fs[0].Summary, "Standby") {
		t.Errorf("routeur de secours : %+v", fs)
	}
	for _, bad := range [][]byte{nil, {0, 0, 16}, hsrpV1(16, 1, 1, net.IPv4(1, 1, 1, 1))[:19], append([]byte{0, 3}, make([]byte, 18)...)} {
		if fs := parseHSRP(bad, net.IPv4(192, 168, 1, 2)); len(fs) != 0 {
			t.Errorf("paquet invalide accepté : % x", bad)
		}
	}
}

func TestHSRPv2(t *testing.T) {
	val := []byte{2, 0, 6, 4}
	val = binary.BigEndian.AppendUint16(val, 300)
	val = append(val, 0x00, 0x1b, 0x54, 0x01, 0x02, 0x03)
	val = binary.BigEndian.AppendUint32(val, 120)
	val = binary.BigEndian.AppendUint32(val, 3000)
	val = binary.BigEndian.AppendUint32(val, 10000)
	val = append(val, 10, 0, 0, 1)
	val = append(val, make([]byte, 12)...)
	pkt := append([]byte{1, byte(len(val))}, val...)
	pkt = append(pkt, 3, 8, 0, 0, 0, 0, 0, 0, 0, 0) // TLV d'authentification, ignoré
	fs := parseHSRP(pkt, net.IPv4(10, 0, 0, 2))
	if len(fs) != 2 || !strings.Contains(fs[0].Summary, "HSRP group 300 · Active · priority 120 · VIP 10.0.0.1") {
		t.Fatalf("HSRP v2 : %+v", fs)
	}
	if fs[0].Detail["version"] != "2" || fs[0].Detail["identifier"] != "00:1B:54:01:02:03" {
		t.Errorf("détail : %+v", fs[0].Detail)
	}
	if got := parseHSRP(pkt[:20], net.IPv4(10, 0, 0, 2)); len(got) != 0 {
		t.Errorf("TLV tronqué accepté : %+v", got)
	}
}

func TestGLBP(t *testing.T) {
	pkt := []byte{1, 0, 0, 5, 0, 0, 0x00, 0x1b, 0x54, 0x0a, 0x0b, 0x0c}
	hello := []byte{0, 32, 0, 150, 0, 0}
	hello = binary.BigEndian.AppendUint32(hello, 3000)
	hello = binary.BigEndian.AppendUint32(hello, 10000)
	hello = append(hello, 0x02, 0x58, 0x38, 0x40, 0, 0, 1, 4, 172, 16, 0, 1)
	pkt = append(pkt, 1, byte(len(hello)+2))
	pkt = append(pkt, hello...)
	fs := parseGLBP(pkt, net.IPv4(172, 16, 0, 2))
	if len(fs) != 2 || !strings.Contains(fs[0].Summary, "GLBP group 5 · Active · priority 150 · VIP 172.16.0.1") {
		t.Fatalf("GLBP : %+v", fs)
	}
	if fs[1].IP != "172.16.0.1" {
		t.Errorf("adresse virtuelle : %+v", fs[1])
	}
	for _, bad := range [][]byte{nil, pkt[:11], pkt[:20], append([]byte{2}, pkt[1:]...)} {
		if fs := parseGLBP(bad, net.IPv4(172, 16, 0, 2)); len(fs) != 0 {
			t.Errorf("paquet invalide accepté : % x", bad)
		}
	}
}

func ripEntry(ip, mask net.IP, metric uint32) []byte {
	e := []byte{0, 2, 0, 0}
	e = append(e, ip.To4()...)
	e = append(e, mask.To4()...)
	e = append(e, 0, 0, 0, 0)
	return binary.BigEndian.AppendUint32(e, metric)
}

func ripResponse() []byte {
	pkt := []byte{2, 2, 0, 0}
	pkt = append(pkt, ripEntry(net.IPv4(10, 1, 0, 0), net.IPv4(255, 255, 0, 0), 1)...)
	pkt = append(pkt, ripEntry(net.IPv4zero, net.IPv4zero, 2)...)
	pkt = append(pkt, ripEntry(net.IPv4(10, 9, 9, 0), net.IPv4(255, 255, 255, 0), 16)...)
	return pkt
}

func TestRIP(t *testing.T) {
	if req := RIPRequest(); len(req) != 24 || req[0] != 1 || req[1] != 2 || req[23] != 16 {
		t.Errorf("demande RIP : % x", req)
	}
	version, routes, ok := RIPRoutes(ripResponse())
	if !ok || version != 2 || len(routes) != 3 {
		t.Fatalf("réponse RIP : v%d %v %v", version, routes, ok)
	}
	if routes[0] != "10.1.0.0/16 (1)" || routes[1] != "default (2)" || routes[2] != "10.9.9.0/24 (unreachable)" {
		t.Errorf("routes : %v", routes)
	}
	fs := parseRIP(ripResponse(), net.IPv4(10, 1, 0, 254))
	if len(fs) != 1 || fs[0].IP != "10.1.0.254" || fs[0].Detail["routeCount"] != "3" {
		t.Fatalf("observation RIP : %+v", fs)
	}
	d := (&collector{fs: fs}).device("")
	if len(d.Announcements) != 1 || !strings.Contains(d.Announcements[0].Fields["routes"], "10.1.0.0/16") {
		t.Errorf("fiche : %+v", d.Announcements)
	}
	// Une demande, un paquet tronqué ou une métrique impossible ne sont pas des réponses.
	bad := ripResponse()
	bad[23] = 99
	for _, p := range [][]byte{RIPRequest(), ripResponse()[:30], bad, nil} {
		if _, _, ok := RIPRoutes(p); ok {
			t.Errorf("paquet invalide accepté : % x", p)
		}
	}
}

func TestRIPDiscover(t *testing.T) {
	quiet(t)
	dstOverride["rip"] = []*net.UDPAddr{fakeUDP(t, func(req []byte) [][]byte {
		if len(req) != 24 || req[0] != 1 {
			return nil
		}
		return [][]byte{ripResponse()}
	})}
	c := runProto(t, testOptions(t, "rip"))
	if fs := c.all(); len(fs) != 1 || fs[0].Protocol != "rip" {
		t.Fatalf("une observation RIP attendue, obtenu %+v", fs)
	}
}
