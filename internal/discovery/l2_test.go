package discovery

import (
	"encoding/binary"
	"net"
	"reflect"
	"testing"
)

func lldpTLV(typ int, val []byte) []byte {
	hdr := uint16(typ)<<9 | uint16(len(val))
	return append(binary.BigEndian.AppendUint16(nil, hdr), val...)
}

func ethernet(dst, src []byte, etherType uint16, payload []byte) []byte {
	frame := append(append([]byte(nil), dst...), src...)
	frame = binary.BigEndian.AppendUint16(frame, etherType)
	return append(frame, payload...)
}

var (
	switchMAC = []byte{0x00, 0x1b, 0x54, 0xaa, 0xbb, 0x01}
	portMAC   = []byte{0x00, 0x1b, 0x54, 0xaa, 0xbb, 0x0d}
)

func lldpFrame() []byte {
	var pdu []byte
	pdu = append(pdu, lldpTLV(1, append([]byte{4}, switchMAC...))...)               // châssis : MAC
	pdu = append(pdu, lldpTLV(2, append([]byte{5}, "GigabitEthernet1/0/13"...))...) // port : nom d'interface
	pdu = append(pdu, lldpTLV(3, []byte{0, 120})...)
	pdu = append(pdu, lldpTLV(4, []byte("Bureau 12 - prise murale"))...)
	pdu = append(pdu, lldpTLV(5, []byte("sw-etage1.exemple.lan"))...)
	pdu = append(pdu, lldpTLV(6, []byte("Cisco IOS Software, C2960X Software, Version 15.2(4)E10"))...)
	pdu = append(pdu, lldpTLV(7, []byte{0x00, 0x14, 0x00, 0x04})...) // capacités : pont+routeur, activé : pont
	pdu = append(pdu, lldpTLV(8, []byte{5, 1, 10, 0, 0, 2, 2, 0, 0, 0, 13, 0})...)
	pdu = append(pdu, lldpTLV(127, []byte{0x00, 0x80, 0xc2, 1, 0x00, 0x14})...)                   // PVID 20
	pdu = append(pdu, lldpTLV(127, append([]byte{0x00, 0x12, 0xbb, 9}, "Cisco Systems"...))...)   // MED : constructeur
	pdu = append(pdu, lldpTLV(127, append([]byte{0x00, 0x12, 0xbb, 10}, "WS-C2960X-24PS"...))...) // MED : modèle
	pdu = append(pdu, lldpTLV(127, append([]byte{0x00, 0x12, 0xbb, 8}, "FOC1234X5YZ"...))...)     // MED : série
	pdu = append(pdu, lldpTLV(0, nil)...)
	return ethernet([]byte{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}, portMAC, etherTypeLLDP, pdu)
}

func TestLLDP(t *testing.T) {
	fs := parseL2Frame(lldpFrame(), "Ethernet 2")
	if len(fs) != 1 {
		t.Fatalf("une observation attendue, obtenu %d", len(fs))
	}
	f := fs[0]
	if f.Protocol != "lldp" || f.IP != "10.0.0.2" || f.MAC != "00:1B:54:AA:BB:01" {
		t.Errorf("observation incorrecte : %+v", f)
	}
	nb := f.Neighbor
	if nb == nil {
		t.Fatal("voisin absent")
	}
	if nb.Source != "capture" || nb.LocalPort != "Ethernet 2" || nb.ChassisID != "00:1B:54:AA:BB:01" || nb.PortID != "GigabitEthernet1/0/13" ||
		nb.PortDescr != "Bureau 12 - prise murale" || nb.SysName != "sw-etage1.exemple.lan" || nb.VLAN != 20 || nb.Platform != "WS-C2960X-24PS" {
		t.Errorf("voisin incorrect : %+v", nb)
	}
	if !reflect.DeepEqual(nb.Capabilities, []string{"bridge"}) || !reflect.DeepEqual(nb.MgmtIPs, []string{"10.0.0.2"}) {
		t.Errorf("capacités/adresses incorrectes : %v %v", nb.Capabilities, nb.MgmtIPs)
	}
	d := (&collector{fs: []Finding{f, f}}).device("")
	if len(d.Announcements) != 1 || len(d.Neighbors) != 0 {
		t.Fatalf("annonce unique attendue, sans voisin : %+v %+v", d.Announcements, d.Neighbors)
	}
	a := d.Announcements[0]
	if a.Protocol != "lldp" || a.Name != "sw-etage1.exemple.lan" || !reflect.DeepEqual(a.Capabilities, []string{"bridge"}) ||
		a.Fields["portId"] != "GigabitEthernet1/0/13" || a.Fields["vlan"] != "20" || a.Fields["mgmtIps"] != "10.0.0.2" {
		t.Errorf("annonce incorrecte : %+v", a)
	}
	if d.Vendor != "Cisco Systems" || d.Model != "WS-C2960X-24PS" || d.Serial != "FOC1234X5YZ" || !hasName(d, "lldp", "sw-etage1.exemple.lan") {
		t.Errorf("fiche incorrecte : %+v", d)
	}
	// Même trame derrière une étiquette 802.1Q.
	tagged := ethernet([]byte{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}, portMAC, etherTypeVLAN, append([]byte{0x00, 0x0a, 0x88, 0xcc}, lldpFrame()[14:]...))
	if fs := parseL2Frame(tagged, ""); len(fs) != 1 || fs[0].Protocol != "lldp" {
		t.Errorf("trame étiquetée non reconnue")
	}
	// Châssis identifié par un nom local, sans adresse de gestion : la MAC source sert d'identité.
	bare := ethernet([]byte{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}, portMAC, etherTypeLLDP,
		append(lldpTLV(1, append([]byte{7}, "poste-12"...)), lldpTLV(2, append([]byte{3}, portMAC...))...))
	fs = parseL2Frame(bare, "")
	if len(fs) != 1 || fs[0].IP != "" || fs[0].MAC != "00:1B:54:AA:BB:0D" || fs[0].Neighbor.PortID != "00:1B:54:AA:BB:0D" {
		t.Errorf("trame minimale : %+v", fs)
	}
}

func cdpTLV(typ uint16, val []byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, typ)
	out = binary.BigEndian.AppendUint16(out, uint16(len(val)+4))
	return append(out, val...)
}

func cdpFrame() []byte {
	pkt := []byte{0x02, 0xb4, 0x00, 0x00}
	pkt = append(pkt, cdpTLV(0x0001, []byte("sw-coeur.exemple.lan"))...)
	pkt = append(pkt, cdpTLV(0x0002, []byte{0, 0, 0, 1, 1, 1, 0xcc, 0, 4, 10, 0, 0, 1})...)
	pkt = append(pkt, cdpTLV(0x0003, []byte("GigabitEthernet0/1"))...)
	pkt = append(pkt, cdpTLV(0x0004, []byte{0, 0, 0, 0x29})...) // routeur + commutateur + IGMP
	pkt = append(pkt, cdpTLV(0x0005, []byte("Cisco IOS Software, C3750 Software (C3750-IPSERVICESK9-M), Version 12.2(55)SE12, RELEASE SOFTWARE (fc2)"))...)
	pkt = append(pkt, cdpTLV(0x0006, []byte("cisco WS-C3750G-24TS"))...)
	pkt = append(pkt, cdpTLV(0x000a, []byte{0x00, 0x63})...)
	pkt = append(pkt, cdpTLV(0x000b, []byte{0x01})...)
	llc := append([]byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00}, pkt...)
	return ethernet([]byte{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, portMAC, uint16(len(llc)), llc)
}

func TestCDP(t *testing.T) {
	fs := parseL2Frame(cdpFrame(), "Ethernet")
	if len(fs) != 1 {
		t.Fatalf("une observation attendue, obtenu %d", len(fs))
	}
	f := fs[0]
	if f.Protocol != "cdp" || f.IP != "10.0.0.1" || f.MAC != "00:1B:54:AA:BB:0D" {
		t.Errorf("observation incorrecte : %+v", f)
	}
	nb := f.Neighbor
	if nb.SysName != "sw-coeur.exemple.lan" || nb.PortID != "GigabitEthernet0/1" || nb.Platform != "cisco WS-C3750G-24TS" ||
		nb.Version != "12.2(55)SE12" || nb.VLAN != 99 || nb.LocalPort != "Ethernet" {
		t.Errorf("voisin incorrect : %+v", nb)
	}
	if !reflect.DeepEqual(nb.Capabilities, []string{"router", "bridge"}) {
		t.Errorf("capacités incorrectes : %v", nb.Capabilities)
	}
	d := (&collector{fs: fs}).device("")
	if d.Vendor != "Cisco" || d.Model != "WS-C3750G-24TS" || d.Announcements[0].Fields["nativeVlan"] != "99" || d.Announcements[0].Fields["duplex"] != "full" {
		t.Errorf("fiche incorrecte : %+v", d)
	}
	// Autre protocole sur la même adresse de groupe (VTP, PID 0x2003) : ignoré.
	other := cdpFrame()
	other[14+7] = 0x03
	if fs := parseL2Frame(other, ""); len(fs) != 0 {
		t.Errorf("une trame non CDP ne doit rien produire")
	}
}

func TestARP(t *testing.T) {
	arp := []byte{0, 1, 8, 0, 6, 4, 0, 2}
	arp = append(arp, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 192, 168, 1, 50)
	arp = append(arp, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 192, 168, 1, 1)
	fs := parseL2Frame(ethernet([]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}, []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}, etherTypeARP, arp), "")
	if len(fs) != 1 || fs[0].IP != "192.168.1.50" || fs[0].MAC != "DE:AD:BE:EF:00:01" || fs[0].Protocol != "arp" {
		t.Fatalf("ARP : %+v", fs)
	}
	// Sonde ARP (adresse émettrice nulle) : pas d'observation.
	copy(arp[14:18], net.IPv4zero.To4())
	if fs := parseL2Frame(ethernet(make([]byte, 6), make([]byte, 6), etherTypeARP, arp), ""); len(fs) != 0 {
		t.Errorf("une sonde ARP ne doit rien produire")
	}
	if got := captureFilter(map[string]bool{"lldp": true, "arp": true}); got != "ether proto 0x88cc or arp" {
		t.Errorf("filtre BPF : %q", got)
	}
}
