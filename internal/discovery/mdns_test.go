package discovery

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/altzone/lanterne/internal/model"
)

func rrHeader(name string, t uint16) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: t, Class: dns.ClassINET | 0x8000, Ttl: 120}
}

// fakeMDNS simule un répondeur mDNS annonçant une imprimante (réponse
// complète) et un service AirPlay (réponses au fil des questions de suivi).
func fakeMDNS(t *testing.T) *net.UDPAddr {
	const (
		ippInst = `HP\032LaserJet\032Pro._ipp._tcp.local.`
		airInst = `Salon._airplay._tcp.local.`
	)
	return fakeUDP(t, func(req []byte) [][]byte {
		q := new(dns.Msg)
		if err := q.Unpack(req); err != nil || len(q.Question) == 0 {
			return nil
		}
		r := new(dns.Msg)
		r.Id = q.Id
		r.Response = true
		r.Authoritative = true
		qq := q.Question[0]
		switch strings.ToLower(qq.Name) {
		case mdnsEnumName:
			r.Answer = append(r.Answer,
				&dns.PTR{Hdr: rrHeader(mdnsEnumName, dns.TypePTR), Ptr: "_ipp._tcp.local."},
				&dns.PTR{Hdr: rrHeader(mdnsEnumName, dns.TypePTR), Ptr: "_airplay._tcp.local."},
				&dns.PTR{Hdr: rrHeader(mdnsEnumName, dns.TypePTR), Ptr: "_custom-thing._udp.local."})
		case "_ipp._tcp.local.":
			r.Answer = append(r.Answer, &dns.PTR{Hdr: rrHeader("_ipp._tcp.local.", dns.TypePTR), Ptr: ippInst})
			r.Extra = append(r.Extra,
				&dns.SRV{Hdr: rrHeader(ippInst, dns.TypeSRV), Port: 631, Target: "hp-printer.local."},
				&dns.TXT{Hdr: rrHeader(ippInst, dns.TypeTXT), Txt: []string{"ty=HP LaserJet Pro M404", "usb_MFG=HP", "Color=F", "flag"}},
				&dns.A{Hdr: rrHeader("hp-printer.local.", dns.TypeA), A: net.IPv4(127, 0, 0, 1)},
				&dns.AAAA{Hdr: rrHeader("hp-printer.local.", dns.TypeAAAA), AAAA: net.ParseIP("fe80::1234")})
		case "_airplay._tcp.local.":
			r.Answer = append(r.Answer, &dns.PTR{Hdr: rrHeader("_airplay._tcp.local.", dns.TypePTR), Ptr: airInst})
		case "_custom-thing._udp.local.":
			r.Answer = append(r.Answer, &dns.PTR{Hdr: rrHeader("_custom-thing._udp.local.", dns.TypePTR), Ptr: `Bo\195\174te.\.1._custom-thing._udp.local.`})
		case strings.ToLower(airInst):
			if qq.Qtype == dns.TypeSRV {
				r.Answer = append(r.Answer, &dns.SRV{Hdr: rrHeader(airInst, dns.TypeSRV), Port: 7000, Target: "Apple-TV.local."})
			} else if qq.Qtype == dns.TypeTXT {
				r.Answer = append(r.Answer, &dns.TXT{Hdr: rrHeader(airInst, dns.TypeTXT), Txt: []string{"model=AppleTV6,2", "DeviceID=AA:BB:CC:DD:EE:FF"}})
			}
		case "apple-tv.local.":
			if qq.Qtype == dns.TypeA {
				r.Answer = append(r.Answer, &dns.A{Hdr: rrHeader("Apple-TV.local.", dns.TypeA), A: net.IPv4(127, 0, 0, 1)})
			}
		case "1.0.0.127.in-addr.arpa.":
			r.Answer = append(r.Answer, &dns.PTR{Hdr: rrHeader("1.0.0.127.in-addr.arpa.", dns.TypePTR), Ptr: "Apple-TV.local."})
		default:
			return nil
		}
		out, err := r.Pack()
		if err != nil {
			t.Errorf("empaquetage de la réponse : %v", err)
			return nil
		}
		return [][]byte{out}
	})
}

func checkMDNSDevice(t *testing.T, c *collector) {
	t.Helper()
	for _, f := range c.all() {
		if f.IP != "127.0.0.1" || f.Protocol != "mdns" {
			t.Errorf("observation inattendue : %+v", f)
		}
	}
	d := c.device("mdns")
	if !hasSource(d, "mdns") {
		t.Errorf("source mdns absente : %v", d.Sources)
	}
	byType := map[string]int{}
	for i, s := range d.MDNS {
		byType[s.Type] = i + 1
	}
	i := byType["_ipp._tcp"]
	if i == 0 {
		t.Fatalf("service _ipp._tcp absent : %+v", d.MDNS)
	}
	ipp := d.MDNS[i-1]
	if ipp.Instance != "HP LaserJet Pro" || ipp.Host != "hp-printer.local" || ipp.Port != 631 {
		t.Errorf("service ipp incorrect : %+v", ipp)
	}
	if ipp.TXT["ty"] != "HP LaserJet Pro M404" || ipp.TXT["usb_mfg"] != "HP" || ipp.TXT["color"] != "F" {
		t.Errorf("TXT ipp incorrect : %v", ipp.TXT)
	}
	if _, ok := ipp.TXT["flag"]; !ok {
		t.Errorf("attribut booléen TXT perdu : %v", ipp.TXT)
	}
	j := byType["_airplay._tcp"]
	if j == 0 {
		t.Fatalf("service _airplay._tcp absent : %+v", d.MDNS)
	}
	air := d.MDNS[j-1]
	if air.Instance != "Salon" || air.Host != "Apple-TV.local" || air.Port != 7000 || air.TXT["model"] != "AppleTV6,2" || air.TXT["deviceid"] != "AA:BB:CC:DD:EE:FF" {
		t.Errorf("service airplay incorrect (questions de suivi) : %+v", air)
	}
	if k := byType["_custom-thing._udp"]; k == 0 {
		t.Errorf("type découvert par énumération absent : %+v", d.MDNS)
	} else if got := d.MDNS[k-1].Instance; got != "Boîte..1" {
		t.Errorf("nom d'instance échappé mal décodé : %q", got)
	}
	if !hasName(d, "mdns", "hp-printer") || !hasName(d, "mdns", "Apple-TV") {
		t.Errorf("noms mDNS absents : %+v", d.Names)
	}
	if len(d.IPv6) != 1 || d.IPv6[0] != "fe80::1234" {
		t.Errorf("IPv6 attendue fe80::1234, obtenu %v", d.IPv6)
	}
	if d.Type != "" || d.TypeConfidence != 0 {
		t.Errorf("Apply ne doit pas toucher au type : %q %d", d.Type, d.TypeConfidence)
	}
}

func TestMDNSDiscover(t *testing.T) {
	quiet(t)
	old := mdnsDst
	mdnsDst = fakeMDNS(t)
	t.Cleanup(func() { mdnsDst = old })
	c := runProto(t, testOptions(t, "mdns"))
	checkMDNSDevice(t, c)
	if d := c.device("mdns"); d.Vendor != "HP" {
		t.Errorf("constructeur tiré de usb_MFG attendu, obtenu %q", d.Vendor)
	}
}

func TestMDNSProbeHost(t *testing.T) {
	quiet(t)
	old := mdnsPort
	mdnsPort = fakeMDNS(t).Port
	t.Cleanup(func() { mdnsPort = old })
	c := &collector{}
	for _, f := range ProbeHost(context.Background(), "127.0.0.1", testOptions(t, "mdns")) {
		c.emit(f)
	}
	checkMDNSDevice(t, c)
}

func TestMDNSProxyAttribution(t *testing.T) {
	// Un réflecteur (192.168.1.1) relaie l'annonce d'un hôte d'un autre
	// sous-réseau : le service doit être rattaché à l'adresse annoncée.
	s := newSession(Options{Subnet: &net.IPNet{IP: net.IPv4(192, 168, 1, 0), Mask: net.CIDRMask(24, 32)}}, nil, false)
	c := &collector{}
	s.emitFn = c.emit
	b := newMDNSBrowser(s, "")
	inst := "NAS._smb._tcp.local."
	m := new(dns.Msg)
	m.Response = true
	m.Answer = []dns.RR{
		&dns.PTR{Hdr: rrHeader("_smb._tcp.local.", dns.TypePTR), Ptr: inst},
		&dns.SRV{Hdr: rrHeader(inst, dns.TypeSRV), Port: 445, Target: "nas.local."},
		&dns.A{Hdr: rrHeader("nas.local.", dns.TypeA), A: net.IPv4(10, 0, 0, 7)},
	}
	buf, _ := m.Pack()
	b.handlePacket(buf, net.IPv4(192, 168, 1, 1))
	b.flush(true)
	fs := c.all()
	if len(fs) == 0 {
		t.Fatal("aucune observation")
	}
	for _, f := range fs {
		if f.IP != "10.0.0.7" {
			t.Errorf("service rattaché à %s au lieu de 10.0.0.7 (%s)", f.IP, f.Summary)
		}
	}
	// Hôte à plusieurs adresses dont l'IP source : on garde la source.
	c2 := &collector{}
	s.emitFn = c2.emit
	b = newMDNSBrowser(s, "")
	m.Answer[2] = &dns.A{Hdr: rrHeader("nas.local.", dns.TypeA), A: net.IPv4(172, 17, 0, 1)}
	m.Answer = append(m.Answer, &dns.A{Hdr: rrHeader("nas.local.", dns.TypeA), A: net.IPv4(192, 168, 1, 20)})
	buf, _ = m.Pack()
	b.handlePacket(buf, net.IPv4(192, 168, 1, 20))
	b.flush(true)
	for _, f := range c2.all() {
		if f.IP != "192.168.1.20" {
			t.Errorf("hôte multi-adresses rattaché à %s au lieu de l'IP source", f.IP)
		}
	}
}

func TestMDNSHardware(t *testing.T) {
	apply := func(svc model.MDNSService) *model.Device {
		d := &model.Device{}
		mdnsServiceFinding("192.168.1.5", svc, nil).Apply(d)
		return d
	}
	if d := apply(model.MDNSService{Type: "_airplay._tcp", Instance: "Salon", TXT: map[string]string{"model": "AppleTV6,2"}}); d.Model != "AppleTV6,2" {
		t.Errorf("modèle AirPlay : %q", d.Model)
	}
	// File CUPS partagée par un Mac : l'hôte n'est pas une imprimante HP.
	d := apply(model.MDNSService{Type: "_ipp._tcp", Instance: "HP LaserJet @ MacBook de Jean", TXT: map[string]string{"ty": "HP LaserJet", "rp": "printers/HP_LaserJet", "usb_mfg": "HP"}})
	if d.Model != "" || d.Vendor != "" {
		t.Errorf("une file partagée ne doit pas définir le matériel : %q %q", d.Vendor, d.Model)
	}
	// Icône falsifiée par Samba : laissée au classifieur.
	if d := apply(model.MDNSService{Type: "_device-info._tcp", Instance: "nas", TXT: map[string]string{"model": "RackMac"}}); d.Model != "" {
		t.Errorf("_device-info ne doit pas définir le modèle : %q", d.Model)
	}
}

func TestMDNSNames(t *testing.T) {
	cases := []struct{ in, inst, typ string }{
		{`Imprimante\032bureau._ipp._tcp.local.`, "Imprimante bureau", "_ipp._tcp"},
		{`a\.b._HTTP._TCP.local.`, "a.b", "_http._tcp"},
		{`x._sub._ipp._tcp.local.`, "", ""},
		{`_ipp._tcp.local.`, "", ""},
		{`host.local.`, "", ""},
	}
	for _, c := range cases {
		inst, typ, ok := parseMDNSInstance(c.in)
		if inst != c.inst || typ != c.typ || ok != (c.inst != "") {
			t.Errorf("parseMDNSInstance(%q) = %q, %q, %v", c.in, inst, typ, ok)
		}
	}
	if got := mdnsTypeOf("_IPP._tcp.local."); got != "_ipp._tcp" {
		t.Errorf("mdnsTypeOf = %q", got)
	}
	if got := mdnsTypeOf("_printer._sub._ipp._tcp.local."); got != "" {
		t.Errorf("un sous-type ne doit pas être pris pour un type : %q", got)
	}
	if got := reverseIPv4("4.3.2.1.in-addr.arpa."); got != "1.2.3.4" {
		t.Errorf("reverseIPv4 = %q", got)
	}
	if got := dnsUnescape(`caf\195\169\ \999`); got != "café 999" {
		t.Errorf("dnsUnescape = %q", got)
	}
}
