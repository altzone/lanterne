package udpscan

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

// fakeService répond sur un port UDP local ; answer rend la réponse à une
// requête (nil = silence). via renvoie la réponse depuis un autre port.
func fakeService(t *testing.T, via bool, answer func(req []byte) []byte) int {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			resp := answer(append([]byte(nil), buf[:n]...))
			if resp == nil {
				continue
			}
			if via {
				o, err := net.DialUDP("udp4", nil, src)
				if err == nil {
					_, _ = o.Write(resp)
					o.Close()
				}
				continue
			}
			_, _ = c.WriteToUDP(resp, src)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func byService(id string) probe {
	for _, p := range catalog {
		if p.id == id {
			return p
		}
	}
	panic("sonde inconnue : " + id)
}

func TestScan(t *testing.T) {
	ntp := byService("ntp")
	ntp.port = fakeService(t, false, func(req []byte) []byte {
		if len(req) != 48 || req[0] != 0x23 {
			return nil
		}
		resp := make([]byte, 48)
		resp[0], resp[1] = 0x24, 2
		return resp
	})
	dns := byService("dns")
	dns.port = fakeService(t, false, func(req []byte) []byte {
		resp := append([]byte(nil), req...)
		resp[2], resp[3] = 0x81, 0x80
		return resp
	})
	// TFTP répond depuis un port éphémère.
	tftp := byService("tftp")
	tftp.port = fakeService(t, true, func(req []byte) []byte {
		if !bytes.HasPrefix(req, []byte{0, 1}) {
			return nil
		}
		return append([]byte{0, 5, 0, 1}, "File not found\x00"...)
	})
	// Un service qui renvoie n'importe quoi ne compte pas.
	sip := byService("sip")
	sip.port = fakeService(t, false, func(req []byte) []byte { return req })
	// Un service muet ne compte pas, et ne retarde rien au-delà du délai.
	snmp := byService("snmp")
	snmp.port = fakeService(t, false, func([]byte) []byte { return nil })

	start := time.Now()
	got, err := scan(context.Background(), netip.MustParseAddr("127.0.0.1"), []probe{ntp, dns, tftp, sip, snmp}, Options{Timeout: 700 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Errorf("scan trop long : %v", el)
	}
	want := map[string]string{"ntp": "ntp.stratum|2", "dns": "dns.recursive|", "tftp": "|"}
	if len(got) != len(want) {
		t.Fatalf("résultats : %+v", got)
	}
	for _, r := range got {
		info, ok := want[r.ID]
		if !ok || info != r.Note+"|"+r.Value || r.Name == "" {
			t.Errorf("résultat inattendu : %+v", r)
		}
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].Port > got[i].Port {
			t.Errorf("résultats non triés : %+v", got)
		}
	}
	if _, err := scan(context.Background(), netip.MustParseAddr("::1"), nil, Options{}); err == nil {
		t.Error("une adresse IPv6 doit être refusée")
	}
}

func TestScanCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	got, err := Scan(ctx, netip.MustParseAddr("127.0.0.1"), Options{Timeout: 5 * time.Second})
	if err != nil || len(got) != 0 || time.Since(start) > time.Second {
		t.Errorf("scan annulé : %v %v en %v", got, err, time.Since(start))
	}
}

func TestCatalog(t *testing.T) {
	seen := map[int]bool{}
	for _, p := range catalog {
		if p.port <= 0 || p.port > 65535 || p.id == "" || p.name == "" || p.read == nil {
			t.Errorf("sonde incomplète : %+v", p)
		}
		if seen[p.port] {
			t.Errorf("port %d en double", p.port)
		}
		seen[p.port] = true
		payloads := p.payloads()
		if len(payloads) == 0 {
			t.Errorf("%s : aucune requête", p.name)
		}
		for _, payload := range payloads {
			if len(payload) == 0 || len(payload) > 1400 {
				t.Errorf("%s : requête de %d octets", p.name, len(payload))
			}
			// Une requête renvoyée telle quelle (écho) n'est pas une réponse.
			if _, ok := p.read(payload); ok {
				t.Errorf("%s : la sonde accepte sa propre requête comme réponse", p.name)
			}
		}
		for _, junk := range [][]byte{nil, {0}, []byte("bonjour"), bytes.Repeat([]byte{0xff}, 64)} {
			if _, ok := p.read(junk); ok {
				t.Errorf("%s : réponse quelconque acceptée (% x)", p.name, junk)
			}
		}
	}
	if s := Services(); len(s) != len(catalog) || s[0].Port != 53 {
		t.Errorf("catalogue : %+v", s)
	}
}

func TestPayloadLengths(t *testing.T) {
	// Les longueurs déclarées dans les en-têtes doivent être exactes : un
	// service sérieux jette une requête mal formée sans répondre.
	for name, pkt := range map[string][]byte{"IKEv1": ikeV1MainMode(), "IKEv2": ikeV2Init()} {
		if int(binary.BigEndian.Uint32(pkt[24:28])) != len(pkt) {
			t.Errorf("%s : longueur déclarée %d, réelle %d", name, binary.BigEndian.Uint32(pkt[24:28]), len(pkt))
		}
	}
	for name, pkt := range map[string][]byte{"SNMPv2c": snmpV2Get(), "SNMPv3": snmpV3Discovery(), "CLDAP": cldapRootDSE()} {
		if pkt[0] != 0x30 || int(pkt[1]) != len(pkt)-2 {
			t.Errorf("%s : longueur BER %d, réelle %d", name, pkt[1], len(pkt)-2)
		}
	}
	if b := bacnetReadProperty(); int(binary.BigEndian.Uint16(b[2:4])) != len(b) {
		t.Errorf("BACnet : longueur")
	}
	if k := knxDescription(); int(binary.BigEndian.Uint16(k[4:6])) != len(k) {
		t.Errorf("KNX : longueur")
	}
	if n := nbstatRequest(); len(n) != 50 {
		t.Errorf("NetBIOS : %d octets", len(n))
	}
	if q := dnsQuery(true); !bytes.Contains(q, []byte("\x09_services\x07_dns-sd\x04_udp\x05local\x00")) {
		t.Errorf("mDNS : % x", q)
	}
}

func TestReaders(t *testing.T) {
	// SNMP v2c : réponse à sysDescr.0.
	descr := "RouterOS RB5009UG+S+"
	vb := append(append([]byte{0x06, 0x08}, sysDescrOID...), 0x04, byte(len(descr)))
	vb = append(vb, descr...)
	pdu := append([]byte{0x02, 0x04, 0x4c, 0x41, 0x4e, 0x54, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, byte(len(vb) + 2), 0x30, byte(len(vb))}, vb...)
	msg := append([]byte{0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c', 0xa2, byte(len(pdu))}, pdu...)
	resp := append([]byte{0x30, byte(len(msg))}, msg...)
	if info, ok := readSNMP(resp); !ok || info != "snmp.public|"+descr {
		t.Errorf("SNMP v2c : %q %v", info, ok)
	}
	v3 := snmpV3Discovery()
	v3[len(v3)-14] = 0xa8 // rapport
	if info, ok := readSNMP(v3); !ok || info != "snmp.v3" {
		t.Errorf("SNMP v3 : %q %v", info, ok)
	}

	// NetBIOS : un nom de poste.
	nb := make([]byte, 57)
	nb[0], nb[1], nb[2], nb[56] = txid[0], txid[1], 0x84, 1
	nb = append(nb, "PC-ACCUEIL     \x00\x04\x00"...)
	if info, ok := readNBStat(nb); !ok || info != "name|PC-ACCUEIL" {
		t.Errorf("NetBIOS : %q %v", info, ok)
	}

	// IKE : la réponse reprend le témoin de l'initiateur.
	ike := ikeV2Init()
	copy(ike[8:16], "Reponse!")
	ike[19] = 0x20
	if info, ok := readIKE(ike); !ok || info != "version|IKEv2" {
		t.Errorf("IKE : %q %v", info, ok)
	}
	if _, ok := readIKENATT(append([]byte{0, 0, 0, 0}, ike...)); !ok {
		t.Error("IKE NAT-T")
	}

	if info, ok := readSSDP([]byte("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nSERVER: Linux UPnP/1.0 Freebox\r\n\r\n")); !ok || info != "server|Linux UPnP/1.0 Freebox" {
		t.Errorf("SSDP : %q %v", info, ok)
	}
	if info, ok := readSIP([]byte("SIP/2.0 200 OK\r\nUser-Agent: Asterisk PBX 18.2\r\n\r\n")); !ok || info != "server|Asterisk PBX 18.2" {
		t.Errorf("SIP : %q %v", info, ok)
	}
	if info, ok := readSQLBrowser(append([]byte{5, 0, 0}, "ServerName;SRV;InstanceName;SQLEXPRESS;IsClustered;No;;"...)); !ok || info != "mssql.instances|SQLEXPRESS" {
		t.Errorf("SQL Server : %q %v", info, ok)
	}
	if info, ok := readNATPMP([]byte{0, 128, 0, 0, 0, 0, 1, 0, 203, 0, 113, 7}); !ok || info != "natpmp.external|203.0.113.7" {
		t.Errorf("NAT-PMP : %q %v", info, ok)
	}
	rip := append([]byte{2, 2, 0, 0}, make([]byte, 40)...)
	if info, ok := readRIP(rip); !ok || info != "rip.v2|2" {
		t.Errorf("RIP : %q %v", info, ok)
	}
	if info, ok := readMemcached(append([]byte{txid[0], txid[1], 0, 0, 0, 1, 0, 0}, "VERSION 1.6.21\r\n"...)); !ok || info != "version|1.6.21" {
		t.Errorf("memcached : %q %v", info, ok)
	}
	if got := clean("a\x00b\tc  d\xff", 4); got != "a b…" {
		t.Errorf("clean = %q", got)
	}
}
