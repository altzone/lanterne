package igd

import (
	"context"
	"encoding/binary"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// udpServer ouvre un faux serveur UDP sur 127.0.0.1 ; handle reçoit chaque
// datagramme et répond par reply.
func udpServer(t *testing.T, handle func(pkt []byte, reply func([]byte), from *net.UDPAddr)) int {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			handle(pkt, func(b []byte) { conn.WriteToUDP(b, from) }, from)
		}
	}()
	t.Cleanup(func() {
		conn.Close()
		wg.Wait()
	})
	return conn.LocalAddr().(*net.UDPAddr).Port
}

func setPort(t *testing.T, v *int, port int) {
	t.Helper()
	old := *v
	*v = port
	t.Cleanup(func() { *v = old })
}

func ssdpReply(st, location string) []byte {
	return []byte("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: " + st + "\r\nUSN: uuid:1234::" + st +
		"\r\nEXT:\r\nSERVER: Test/1.0 UPnP/1.1 Faux/1.0\r\nLOCATION: " + location + "\r\n\r\n")
}

func TestLocate(t *testing.T) {
	// Second socket sur une autre adresse : ses réponses doivent être ignorées.
	stranger, strangerErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if strangerErr == nil {
		defer stranger.Close()
	}
	var searches atomic.Int32
	port := udpServer(t, func(pkt []byte, reply func([]byte), from *net.UDPAddr) {
		req := string(pkt)
		if !strings.HasPrefix(req, "M-SEARCH * HTTP/1.1\r\n") || !strings.Contains(req, "MAN: \"ssdp:discover\"\r\n") || !strings.Contains(req, "MX: 1\r\n") {
			t.Errorf("recherche SSDP mal formée : %q", req)
			return
		}
		searches.Add(1)
		switch {
		case strings.Contains(req, "ST: upnp:rootdevice\r\n"):
			reply(ssdpReply("upnp:rootdevice", "http://127.0.0.1:8200/dms.xml"))
			reply(ssdpReply("upnp:rootdevice", "http://127.0.0.1:5000/rootDesc.xml"))
			// Annonces à écarter : autre hôte, nom d'hôte, autre protocole,
			// identifiants, message qui n'est pas une réponse, réponse en erreur.
			reply(ssdpReply("upnp:rootdevice", "http://192.0.2.1:5000/rootDesc.xml"))
			reply(ssdpReply("upnp:rootdevice", "http://routeur.lan:5000/rootDesc.xml"))
			reply(ssdpReply("upnp:rootdevice", "ftp://127.0.0.1/rootDesc.xml"))
			reply(ssdpReply("upnp:rootdevice", "http://127.0.0.1@192.0.2.1/rootDesc.xml"))
			reply([]byte("NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\nLOCATION: http://127.0.0.1:1/notify.xml\r\n\r\n"))
			reply([]byte("HTTP/1.1 500 Oups\r\nLOCATION: http://127.0.0.1:1/erreur.xml\r\n\r\n"))
			reply([]byte("n'importe quoi"))
			reply(nil)
			if strangerErr == nil {
				stranger.WriteToUDP(ssdpReply("urn:schemas-upnp-org:device:InternetGatewayDevice:1", "http://127.0.0.1:6666/intrus.xml"), from)
			}
		case strings.Contains(req, "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"):
			// En-têtes en minuscules, fins de ligne nues.
			reply([]byte("HTTP/1.1 200 OK\nst: urn:schemas-upnp-org:device:InternetGatewayDevice:1\nlocation:   http://127.0.0.1:5000/rootDesc.xml  \n\n"))
		}
	})
	setPort(t, &ssdpPort, port)

	start := time.Now()
	got := Locate(context.Background(), lo, 5*time.Second)
	// La description de la passerelle vient en tête, sans doublon.
	want := []string{"http://127.0.0.1:5000/rootDesc.xml", "http://127.0.0.1:8200/dms.xml"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Locate = %q, attendu %q", got, want)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("Locate a attendu %v malgré des réponses immédiates", d)
	}
	if n := searches.Load(); n != 3 {
		t.Errorf("%d recherches émises, 3 attendues", n)
	}
	if strangerErr != nil {
		t.Logf("127.0.0.2 indisponible (%v) : réponse d'un autre hôte non simulée", strangerErr)
	}
}

func TestLocateSilent(t *testing.T) {
	var searches atomic.Int32
	port := udpServer(t, func(pkt []byte, reply func([]byte), from *net.UDPAddr) { searches.Add(1) })
	setPort(t, &ssdpPort, port)

	start := time.Now()
	if got := Locate(context.Background(), lo, 400*time.Millisecond); got != nil {
		t.Errorf("Locate = %q sans aucune réponse", got)
	}
	if d := time.Since(start); d < 350*time.Millisecond || d > 2*time.Second {
		t.Errorf("Locate a rendu la main après %v pour un délai de 400 ms", d)
	}
	time.Sleep(50 * time.Millisecond)
	if n := searches.Load(); n != 6 {
		t.Errorf("%d recherches émises, 6 attendues (une relance)", n)
	}

	// Annulation : retour immédiat.
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start = time.Now()
	if got := Locate(ctx, lo, 10*time.Second); got != nil {
		t.Errorf("Locate = %q après annulation", got)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Locate a rendu la main %v après l'annulation", d)
	}
	if got := Locate(ctx, lo, time.Second); got != nil {
		t.Errorf("Locate = %q sur un contexte annulé", got)
	}
	for _, bad := range []string{"", "routeur.lan", "300.1.1.1"} {
		if got := Locate(context.Background(), bad, 100*time.Millisecond); got != nil {
			t.Errorf("Locate(%q) = %q", bad, got)
		}
	}
}

// Enchaînement complet : localisation SSDP puis lecture.
func TestLocateThenRead(t *testing.T) {
	f := newFakeRouter(t, igdTree(nil, nil, []*fakeService{ipService("203.0.113.7", "Connected")}))
	port := udpServer(t, func(pkt []byte, reply func([]byte), from *net.UDPAddr) {
		reply(ssdpReply("upnp:rootdevice", f.desc()))
	})
	setPort(t, &ssdpPort, port)
	locs := Locate(context.Background(), lo, 2*time.Second)
	if !reflect.DeepEqual(locs, []string{f.desc()}) {
		t.Fatalf("Locate = %q", locs)
	}
	info, err := Read(context.Background(), lo, locs, Options{})
	if err != nil || info == nil || info.ExternalIP != "203.0.113.7" {
		t.Errorf("Read : %+v, %v", info, err)
	}
}

func natpmpReply(version, opcode byte, result uint16, epoch uint32, ip [4]byte) []byte {
	b := make([]byte, 12)
	b[0], b[1] = version, opcode
	binary.BigEndian.PutUint16(b[2:], result)
	binary.BigEndian.PutUint32(b[4:], epoch)
	copy(b[8:], ip[:])
	return b
}

func TestNATPMP(t *testing.T) {
	cases := []struct {
		name  string
		reply []byte
		ip    string
		epoch int64
		none  bool
	}{
		{name: "adresse publique", reply: natpmpReply(0, 128, 0, 86400, [4]byte{203, 0, 113, 5}), ip: "203.0.113.5", epoch: 86400},
		{name: "sans connexion", reply: natpmpReply(0, 128, 0, 1234, [4]byte{}), ip: "", epoch: 1234},
		{name: "octets en trop", reply: append(natpmpReply(0, 128, 0, 7, [4]byte{198, 51, 100, 1}), 1, 2, 3), ip: "198.51.100.1", epoch: 7},
		{name: "échec réseau", reply: natpmpReply(0, 128, 3, 10, [4]byte{}), none: true},
		{name: "version refusée", reply: natpmpReply(0, 128, 1, 10, [4]byte{203, 0, 113, 5}), none: true},
		{name: "mauvais opcode", reply: natpmpReply(0, 129, 0, 10, [4]byte{203, 0, 113, 5}), none: true},
		{name: "écho de la demande", reply: []byte{0, 0}, none: true},
		{name: "mauvaise version", reply: natpmpReply(2, 128, 0, 10, [4]byte{203, 0, 113, 5}), none: true},
		{name: "réponse courte", reply: natpmpReply(0, 128, 0, 10, [4]byte{203, 0, 113, 5})[:11], none: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			port := udpServer(t, func(pkt []byte, reply func([]byte), from *net.UDPAddr) {
				if len(pkt) != 2 || pkt[0] != 0 || pkt[1] != 0 {
					t.Errorf("demande NAT-PMP inattendue : % x (seule la demande d'adresse publique est permise)", pkt)
				}
				reply(c.reply)
			})
			setPort(t, &natpmpPort, port)
			info := NATPMP(context.Background(), lo, 300*time.Millisecond)
			if c.none {
				if info != nil {
					t.Errorf("réponse invalide acceptée : %+v", info)
				}
				return
			}
			if info == nil || info.ExternalIP != c.ip || info.EpochSeconds != c.epoch {
				t.Errorf("NATPMP = %+v, attendu %q / %d", info, c.ip, c.epoch)
			}
		})
	}
}

func TestNATPMPRetry(t *testing.T) {
	// Première demande perdue : la seconde aboutit.
	var requests atomic.Int32
	port := udpServer(t, func(pkt []byte, reply func([]byte), from *net.UDPAddr) {
		if requests.Add(1) == 2 {
			reply(natpmpReply(0, 128, 0, 42, [4]byte{203, 0, 113, 5}))
		}
	})
	setPort(t, &natpmpPort, port)
	if info := NATPMP(context.Background(), lo, time.Second); info == nil || info.ExternalIP != "203.0.113.5" {
		t.Errorf("seconde tentative : %+v", info)
	}
	if n := requests.Load(); n != 2 {
		t.Errorf("%d demandes, 2 attendues", n)
	}

	// Passerelle muette : deux demandes, pas une de plus, puis nil au terme du délai.
	var silent atomic.Int32
	port = udpServer(t, func(pkt []byte, reply func([]byte), from *net.UDPAddr) { silent.Add(1) })
	natpmpPort = port
	start := time.Now()
	if info := NATPMP(context.Background(), lo, 400*time.Millisecond); info != nil {
		t.Errorf("NATPMP = %+v sans réponse", info)
	}
	if d := time.Since(start); d < 350*time.Millisecond || d > 2*time.Second {
		t.Errorf("retour après %v pour un délai de 400 ms", d)
	}
	time.Sleep(50 * time.Millisecond)
	if n := silent.Load(); n != 2 {
		t.Errorf("%d demandes à une passerelle muette, 2 attendues", n)
	}

	// Annulation pendant l'attente.
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start = time.Now()
	if info := NATPMP(ctx, lo, 10*time.Second); info != nil {
		t.Errorf("NATPMP = %+v après annulation", info)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("retour %v après l'annulation", d)
	}
	if info := NATPMP(ctx, lo, time.Second); info != nil {
		t.Errorf("NATPMP = %+v sur un contexte annulé", info)
	}
}

func TestNATPMPClosedOrInvalid(t *testing.T) {
	// Port fermé : nil, sans attendre davantage que le délai.
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	conn.Close()
	setPort(t, &natpmpPort, port)
	start := time.Now()
	if info := NATPMP(context.Background(), lo, 500*time.Millisecond); info != nil {
		t.Errorf("NATPMP = %+v sur un port fermé", info)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("retour après %v", d)
	}
	// NAT-PMP n'existe qu'en IPv4.
	for _, bad := range []string{"", "routeur.lan", "::1", "fe80::1%eth0"} {
		if info := NATPMP(context.Background(), bad, 100*time.Millisecond); info != nil {
			t.Errorf("NATPMP(%q) = %+v", bad, info)
		}
	}
}
