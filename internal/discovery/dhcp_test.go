package discovery

import (
	"net"
	"testing"
)

// dhcpPacket construit une demande DHCP de client.
func dhcpPacket(msgType byte, mac []byte, ciaddr net.IP, opts ...[]byte) []byte {
	p := make([]byte, 240)
	p[0], p[1], p[2] = 1, 1, 6
	copy(p[12:16], ciaddr.To4())
	copy(p[28:34], mac)
	copy(p[236:240], []byte{0x63, 0x82, 0x53, 0x63})
	p = append(p, 53, 1, msgType)
	for _, o := range opts {
		p = append(p, o...)
	}
	return append(p, 255)
}

func dhcpOpt(code byte, val []byte) []byte { return append([]byte{code, byte(len(val))}, val...) }

func TestDHCP(t *testing.T) {
	mac := []byte{0x3a, 0x11, 0x22, 0x33, 0x44, 0x55} // MAC privée (bit « administrée localement »)
	pkt := dhcpPacket(3, mac, net.IPv4zero,
		dhcpOpt(61, append([]byte{1}, mac...)),
		dhcpOpt(50, []byte{192, 168, 1, 37}),
		dhcpOpt(12, []byte("Pixel-8")),
		dhcpOpt(60, []byte("android-dhcp-14")),
		dhcpOpt(55, []byte{1, 3, 6, 15, 26, 28, 51, 58, 59, 43, 114, 108}))
	f, ok := parseDHCP(pkt, net.IPv4zero)
	if !ok {
		t.Fatal("demande non reconnue")
	}
	if f.Protocol != "dhcp" || f.IP != "192.168.1.37" || f.MAC != "3A:11:22:33:44:55" {
		t.Errorf("observation incorrecte : %+v", f)
	}
	d := (&collector{fs: []Finding{f, f}}).device("")
	if !hasName(d, "dhcp", "Pixel-8") || d.OS != "Android" || d.OSDetail != "Android 14" || d.MAC != f.MAC {
		t.Errorf("fiche incorrecte : %+v", d)
	}
	if len(d.Announcements) != 1 {
		t.Fatalf("une annonce attendue : %+v", d.Announcements)
	}
	a := d.Announcements[0]
	if a.Platform != "android-dhcp-14" || a.Fields["params"] != "1,3,6,15,26,28,51,58,59,43,114,108" ||
		a.Fields["requestedIp"] != "192.168.1.37" || a.Fields["messageType"] != "request" || a.Fields["fingerprint"] != "android" {
		t.Errorf("annonce incorrecte : %+v", a)
	}
	// DISCOVER : l'adresse demandée n'est qu'un souhait, pas d'IP.
	f, ok = parseDHCP(dhcpPacket(1, mac, net.IPv4zero, dhcpOpt(50, []byte{192, 168, 1, 37}), dhcpOpt(12, []byte("iPhone"))), net.IPv4zero)
	if !ok || f.IP != "" || f.MAC == "" {
		t.Errorf("DISCOVER : %+v %v", f, ok)
	}
	// Renouvellement : ciaddr renseigné.
	f, ok = parseDHCP(dhcpPacket(3, mac, net.IPv4(10, 0, 0, 9), dhcpOpt(55, []byte{1, 121, 3, 6, 15, 108, 114, 119, 252})), net.IPv4(10, 0, 0, 9))
	if !ok || f.IP != "10.0.0.9" {
		t.Errorf("renouvellement : %+v %v", f, ok)
	}
	if d := (&collector{fs: []Finding{f}}).device(""); d.Announcements[0].Fields["fingerprint"] != "apple" || d.OS != "" {
		t.Errorf("empreinte Apple : %+v", d.Announcements[0].Fields)
	}
	// Réponse de serveur (op = 2) : ignorée.
	offer := dhcpPacket(2, mac, net.IPv4zero)
	offer[0] = 2
	if _, ok := parseDHCP(offer, net.IPv4(192, 168, 1, 1)); ok {
		t.Error("une réponse de serveur ne doit rien produire")
	}
}

func TestDHCPListen(t *testing.T) {
	quiet(t)
	sharedListeners = true
	// Port libre choisi par le système, pour ne pas dépendre des privilèges.
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Skip(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	old := dhcpPort
	dhcpPort = port
	t.Cleanup(func() { dhcpPort = old })

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: loopback, Port: port})
		if err != nil {
			return
		}
		defer conn.Close()
		pkt := dhcpPacket(3, []byte{2, 0, 0, 0, 0, 1}, net.IPv4(127, 0, 0, 1), dhcpOpt(12, []byte("tablette")))
		for i := 0; i < 6; i++ {
			sleepMs(100)
			_, _ = conn.Write(pkt)
		}
	}()
	c := runProto(t, testOptions(t, "dhcp"))
	<-done
	fs := c.all()
	if len(fs) != 1 {
		t.Fatalf("une seule observation attendue pour des demandes répétées, obtenu %d", len(fs))
	}
	if fs[0].MAC != "02:00:00:00:00:01" || fs[0].Detail["hostname"] != "tablette" {
		t.Errorf("observation incorrecte : %+v", fs[0])
	}
}
