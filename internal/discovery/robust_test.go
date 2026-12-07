package discovery

import (
	"context"
	"math/rand"
	"net"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/altzone/lanterne/internal/model"
)

// TestMalformedPackets soumet à chaque analyseur toutes les troncatures d'un
// paquet valide, des paquets à octets altérés et du bruit : aucun ne doit
// paniquer.
func TestMalformedPackets(t *testing.T) {
	src := net.IPv4(192, 168, 1, 10)
	mdnsSample := func() []byte {
		m := new(dns.Msg)
		m.Response = true
		inst := `Salon._airplay._tcp.local.`
		m.Answer = []dns.RR{
			&dns.PTR{Hdr: rrHeader(mdnsEnumName, dns.TypePTR), Ptr: "_airplay._tcp.local."},
			&dns.PTR{Hdr: rrHeader("_airplay._tcp.local.", dns.TypePTR), Ptr: inst},
			&dns.SRV{Hdr: rrHeader(inst, dns.TypeSRV), Port: 7000, Target: "tv.local."},
			&dns.TXT{Hdr: rrHeader(inst, dns.TypeTXT), Txt: []string{"model=AppleTV6,2"}},
			&dns.A{Hdr: rrHeader("tv.local.", dns.TypeA), A: src},
		}
		b, _ := m.Pack()
		return b
	}()
	base, _ := url.Parse("http://192.168.1.10/")
	parsers := []struct {
		name   string
		sample []byte
		run    func(data []byte)
	}{
		{"nbstat", nbstatReply(7, nbNames, []byte{1, 2, 3, 4, 5, 6}), func(d []byte) { parseNBSTAT(d, 7) }},
		{"mndp", mndpPacket(), func(d []byte) { parseMNDP(d, src, "eth") }},
		{"ubnt", ubntPacket(2), func(d []byte) { parseUBNT(d, src, "eth") }},
		{"sadp", []byte(`<ProbeMatch><MAC>aa-bb-cc-dd-ee-ff</MAC><DeviceDescription>X</DeviceDescription></ProbeMatch>`), func(d []byte) { parseSADP(d, src) }},
		{"dahua", dahuaPacket([]byte(`{"mac":"aa:bb:cc:dd:ee:ff","params":{"deviceInfo":{"DeviceType":"X","Port":1}}}`)), func(d []byte) { parseDahua(d, src) }},
		{"kasa", kasaCrypt([]byte(`{"system":{"get_sysinfo":{"model":"HS100","alias":"a","mac":"aa:bb:cc:dd:ee:ff"}}}`), true), func(d []byte) { parseKasa(d, src) }},
		{"dhcp", dhcpPacket(3, []byte{2, 0, 0, 0, 0, 1}, src, dhcpOpt(12, []byte("x")), dhcpOpt(55, []byte{1, 3}), dhcpOpt(81, []byte{0, 0, 0, 'a'})), func(d []byte) { parseDHCP(d, src) }},
		{"lldp", lldpFrame(), func(d []byte) { parseL2Frame(d, "eth") }},
		{"cdp", cdpFrame(), func(d []byte) { parseL2Frame(d, "eth") }},
		{"ssdp", []byte("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.10/d.xml\r\nST: upnp:rootdevice\r\nUSN: uuid:1::upnp:rootdevice\r\n\r\n"), func(d []byte) { parseSSDP(d) }},
		{"upnp", []byte(upnpDescription), func(d []byte) { parseUPnPDescription(d, base) }},
		{"wsd", wsdProbeMatch("urn:uuid:1", "a:Device b:PrintDeviceType", "onvif://www.onvif.org/name/x%2", "http://192.168.1.10/x"), func(d []byte) {
			for _, m := range parseWSDMatches(d) {
				m.info()
			}
		}},
		{"wsdmeta", []byte(wsdMetadata), func(d []byte) { parseWSDMetadata(d) }},
		{"mdns", mdnsSample, func(d []byte) {
			b := newMDNSBrowser(newSession(Options{}, func(Finding) {}, false), "")
			b.handlePacket(d, src)
			b.flush(true)
		}},
	}
	rng := rand.New(rand.NewSource(42))
	for _, p := range parsers {
		p := p
		t.Run(p.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panique sur paquet malformé : %v", r)
				}
			}()
			p.run(nil)
			p.run([]byte{})
			for i := 0; i <= len(p.sample); i++ {
				p.run(p.sample[:i])
			}
			for i := 0; i < 3000; i++ {
				mut := append([]byte(nil), p.sample...)
				for k := 0; k < 1+rng.Intn(4); k++ {
					mut[rng.Intn(len(mut))] = byte(rng.Intn(256))
				}
				if rng.Intn(4) == 0 {
					mut = mut[:rng.Intn(len(mut)+1)]
				}
				p.run(mut)
			}
			for i := 0; i < 500; i++ {
				noise := make([]byte, rng.Intn(600))
				rng.Read(noise)
				p.run(noise)
			}
		})
	}
}

// TestApplyIdempotent : appliquer deux fois chaque observation donne la même
// fiche qu'une seule application, et ne touche jamais au type.
func TestApplyIdempotent(t *testing.T) {
	src := net.IPv4(192, 168, 1, 10)
	var fs []Finding
	add := func(f Finding, ok bool) {
		if !ok {
			t.Fatalf("échantillon non reconnu")
		}
		fs = append(fs, f)
	}
	add(parseMNDP(mndpPacket(), src, "eth"))
	add(parseUBNT(ubntPacket(1), src, "eth"))
	add(parseDHCP(dhcpPacket(3, []byte{2, 0, 0, 0, 0, 1}, src, dhcpOpt(12, []byte("x")), dhcpOpt(60, []byte("MSFT 5.0"))), src))
	fs = append(fs, parseL2Frame(lldpFrame(), "eth")...)
	fs = append(fs, parseL2Frame(cdpFrame(), "eth")...)
	info, _ := parseNBSTAT(nbstatReply(7, nbNames, []byte{1, 2, 3, 4, 5, 6}), 7)
	fs = append(fs, netbiosFinding("192.168.1.10", info))
	fs = append(fs, mdnsServiceFinding("192.168.1.10", model.MDNSService{Instance: "A", Type: "_ipp._tcp", Host: "a.local", Port: 631, TXT: map[string]string{"ty": "X"}}, []string{"fe80::1"}))
	fs = append(fs, ssdpFinding("192.168.1.10", model.UPnPDevice{Location: "http://192.168.1.10/d.xml", USN: "uuid:1::x", ST: []string{"a", "b"}, FriendlyName: "F", Manufacturer: "M", ModelName: "N"}))
	fs = append(fs, wsdFinding("192.168.1.10", model.WSDInfo{EndpointRef: "urn:uuid:1", Types: []string{"Device"}, XAddrs: []string{"http://192.168.1.10/"}, FriendlyName: "W"}))
	fs = append(fs, llmnrFinding("192.168.1.10", "PC-1"))

	once := &model.Device{Type: model.TypePrinter, TypeConfidence: 77, MAC: "00:00:00:00:00:99"}
	twice := &model.Device{Type: model.TypePrinter, TypeConfidence: 77, MAC: "00:00:00:00:00:99"}
	for _, f := range fs {
		f.Apply(once)
		f.Apply(twice)
		f.Apply(twice)
	}
	for _, f := range fs {
		f.Apply(twice) // et une troisième passe dans un autre ordre d'entrelacement
	}
	if !reflect.DeepEqual(once, twice) {
		t.Errorf("Apply n'est pas idempotent :\n une fois : %+v\ndeux fois : %+v", once, twice)
	}
	if once.Type != model.TypePrinter || once.TypeConfidence != 77 {
		t.Errorf("le type a été modifié : %q %d", once.Type, once.TypeConfidence)
	}
	if once.MAC != "00:00:00:00:00:99" {
		t.Errorf("la MAC existante a été écrasée : %s", once.MAC)
	}
	// Une observation ne partage pas ses dictionnaires avec la fiche.
	f := mdnsServiceFinding("1.2.3.4", model.MDNSService{Type: "_x._tcp", Instance: "i", TXT: map[string]string{"k": "v"}}, nil)
	a, b := &model.Device{}, &model.Device{}
	f.Apply(a)
	f.Apply(b)
	a.MDNS[0].TXT["k"] = "modifié"
	if b.MDNS[0].TXT["k"] != "v" {
		t.Errorf("les fiches partagent le même dictionnaire TXT")
	}
	f.Apply(nil) // ne doit pas paniquer
	Finding{}.Apply(a)
	Finding{}.ApplyLocal(nil)
	if item := fs[0].Feed(); item.Protocol != "mndp" || item.Summary == "" || item.IP != "192.168.1.10" {
		t.Errorf("Feed : %+v", item)
	}
}

func TestProtocolsAndLifecycle(t *testing.T) {
	quiet(t)
	infos := Protocols()
	ids := map[string]ProtocolInfo{}
	for _, p := range infos {
		if _, dup := ids[p.ID]; dup {
			t.Errorf("identifiant en double : %s", p.ID)
		}
		ids[p.ID] = p
	}
	for _, want := range []string{"mdns", "ssdp", "wsd", "netbios", "llmnr", "mndp", "ubnt", "sadp", "dahua", "kasa", "dhcp", "lldp", "cdp", "arp"} {
		if _, ok := ids[want]; !ok {
			t.Errorf("protocole absent de Protocols() : %s", want)
		}
	}
	if _, hidden := ids["capture"]; hidden {
		t.Error("l'exécuteur interne ne doit pas être listé")
	}
	if !ids["lldp"].NeedsCapture || ids["mdns"].NeedsCapture || ids["mdns"].Transport != "multicast" || ids["netbios"].Transport != "unicast" {
		t.Errorf("métadonnées de protocole incorrectes : %+v", infos)
	}
	if infos[0].ID != "mdns" {
		t.Errorf("ordre d'affichage : %s en premier", infos[0].ID)
	}

	// Run respecte la durée demandée.
	start := time.Now()
	opts := testOptions(t, "ssdp", "wsd", "mndp", "ubnt", "sadp", "dahua", "kasa", "lldp", "cdp", "arp")
	opts.Duration = 300 * time.Millisecond
	if err := Run(context.Background(), opts, func(Finding) {}); err != nil {
		t.Errorf("Run : %v", err)
	}
	if el := time.Since(start); el < 250*time.Millisecond || el > 3*time.Second {
		t.Errorf("Run a duré %v pour une fenêtre de 300 ms", el)
	}
	// Annulation par l'appelant : erreur de contexte, retour rapide.
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	opts.Duration = 30 * time.Second
	start = time.Now()
	if err := Run(ctx, opts, func(Finding) {}); err != context.Canceled {
		t.Errorf("Run annulé : erreur %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("Run n'a pas rendu la main après annulation")
	}
	// Listen : tourne jusqu'à l'annulation et retourne nil.
	ctx, cancel = context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Listen(ctx, opts, func(Finding) {}) }()
	time.Sleep(200 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("Listen s'est arrêté seul : %v", err)
	default:
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Listen : %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Listen n'a pas rendu la main après annulation")
	}
	// Protocole inconnu : rien à lancer, pas d'erreur.
	opts = testOptions(t, "inconnu")
	opts.Duration = 50 * time.Millisecond
	if err := Run(context.Background(), opts, func(Finding) {}); err != nil {
		t.Errorf("Run sans protocole : %v", err)
	}
	if ok, detail := CaptureAvailable(); detail == "" {
		t.Errorf("CaptureAvailable doit expliquer la situation (ok=%v)", ok)
	}
}

func TestHelpers(t *testing.T) {
	_, n, _ := net.ParseCIDR("192.168.10.0/23")
	if got := directedBroadcast(n); got.String() != "192.168.11.255" {
		t.Errorf("broadcast dirigé = %v", got)
	}
	_, n, _ = net.ParseCIDR("10.0.0.4/31")
	if got := directedBroadcast(n); got != nil {
		t.Errorf("pas de broadcast pour un /31 : %v", got)
	}
	if directedBroadcast(nil) != nil {
		t.Error("réseau absent")
	}
	for in, want := range map[string]string{
		"aa-bb-cc-dd-ee-ff": "AA:BB:CC:DD:EE:FF", "AABB.CCDD.EEFF": "AA:BB:CC:DD:EE:FF", "aabbccddeeff": "AA:BB:CC:DD:EE:FF",
		"00:00:00:00:00:00": "", "zz:bb:cc:dd:ee:ff": "", "aa:bb": "",
	} {
		if got := normalizeMAC(in); got != want {
			t.Errorf("normalizeMAC(%q) = %q, attendu %q", in, got, want)
		}
	}
	if got := cleanString("  caf\xe9\x00\x07 \tok ", 0); got != "café  ok" {
		t.Errorf("cleanString = %q", got)
	}
	if got := cleanString("éééé", 3); got != "é" {
		t.Errorf("troncature UTF-8 = %q", got)
	}
	if got := stripLocal("Mon-Mac.local."); got != "Mon-Mac" {
		t.Errorf("stripLocal = %q", got)
	}
	s := newSession(Options{Subnet: n}, nil, true)
	dd := s.newDedup()
	old := passiveReemit
	passiveReemit = 30 * time.Millisecond
	defer func() { passiveReemit = old }()
	dd.interval = passiveReemit
	if !dd.fresh("k") || dd.fresh("k") {
		t.Error("dédoublonnage immédiat")
	}
	time.Sleep(40 * time.Millisecond)
	if !dd.fresh("k") {
		t.Error("en mode écoute, une observation doit pouvoir être réémise après le délai")
	}
}
