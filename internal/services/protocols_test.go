package services

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// readFrame lit un message de session NetBIOS côté serveur de test.
func readFrame(c net.Conn) []byte {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil
	}
	body := make([]byte, int(hdr[1])<<16|int(hdr[2])<<8|int(hdr[3]))
	if _, err := io.ReadFull(c, body); err != nil {
		return nil
	}
	return body
}

// ---- SMB ----------------------------------------------------------------------

// fakeSMB2 répond à la négociation SMB2 et au premier échange de session.
// Les demandes SMB1 sont refusées (connexion fermée).
func fakeSMB2(dialect uint16, secMode uint16, challenge []byte) func(net.Conn) {
	return func(c net.Conn) {
		req := readFrame(c)
		if !bytes.HasPrefix(req, smb2Magic) {
			return
		}
		neg := make([]byte, 64+65)
		copy(neg, smb2Magic)
		binary.LittleEndian.PutUint16(neg[4:], 64)
		binary.LittleEndian.PutUint16(neg[64:], 65)
		binary.LittleEndian.PutUint16(neg[66:], secMode)
		binary.LittleEndian.PutUint16(neg[68:], dialect)
		c.Write(nbss(neg))

		req = readFrame(c)
		if len(req) < 66 || binary.LittleEndian.Uint16(req[12:]) != 1 {
			return
		}
		blob := append([]byte{0xa1, 0x81, 0x80, 0x30, 0x7e}, challenge...) // faux préfixe SPNEGO
		resp := make([]byte, 64+8)
		copy(resp, smb2Magic)
		binary.LittleEndian.PutUint16(resp[4:], 64)
		binary.LittleEndian.PutUint32(resp[8:], 0xC0000016) // STATUS_MORE_PROCESSING_REQUIRED
		binary.LittleEndian.PutUint16(resp[12:], 1)
		binary.LittleEndian.PutUint16(resp[64:], 9)
		binary.LittleEndian.PutUint16(resp[68:], 72)
		binary.LittleEndian.PutUint16(resp[70:], uint16(len(blob)))
		c.Write(nbss(append(resp, blob...)))
	}
}

func TestSMB2(t *testing.T) {
	p := at(445, serve(t, fakeSMB2(0x0311, 0x03, testNTLMChallenge(10, 0, 22631))))
	expect(t, "Service", p.Service, "smb")
	expect(t, "Product", p.Product, "Microsoft Windows SMB")
	expect(t, "Version", p.Version, "3.1.1")
	expectExtra(t, p, "smb.dialect", "3.1.1")
	expectExtra(t, p, "smb.signing", "required")
	expectExtra(t, p, "smb.v1", "false")
	expectExtra(t, p, "ntlm.computer", "PC-ACCUEIL")
	expectExtra(t, p, "ntlm.domain", "CORP")
	expectExtra(t, p, "ntlm.dnsComputer", "pc-accueil.corp.example.com")
	expectExtra(t, p, "ntlm.dnsDomain", "corp.example.com")
	expectExtra(t, p, "ntlm.osBuild", "10.0.22631")
	expectExtra(t, p, "ntlm.osName", "Windows 11")
	expectExtra(t, p, HintOS, "Windows")

	// Samba : annonce 6.1 build 0, signature facultative.
	p = at(445, serve(t, fakeSMB2(0x0302, 0x01, testNTLMChallenge(6, 1, 0))))
	expect(t, "Product", p.Product, "Samba")
	expectExtra(t, p, "smb.signing", "enabled")
	expectExtra(t, p, "ntlm.osBuild", "6.1.0")
	expectExtra(t, p, "ntlm.osName", "")
	expectExtra(t, p, HintOS, "")
}

func TestSMB2NegotiateRequest(t *testing.T) {
	req := smb2Negotiate()
	if len(req)%2 != 0 || len(req) < 64+36 {
		t.Fatalf("longueur %d", len(req))
	}
	ctxOff := int(binary.LittleEndian.Uint32(req[64+28:]))
	if ctxOff%8 != 0 || ctxOff >= len(req) {
		t.Fatalf("décalage des contextes %d", ctxOff)
	}
	if typ := binary.LittleEndian.Uint16(req[ctxOff:]); typ != 1 {
		t.Errorf("premier contexte de type %d", typ)
	}
	if n := binary.LittleEndian.Uint16(req[ctxOff+2:]); n != 38 {
		t.Errorf("longueur du contexte d'intégrité %d", n)
	}
	second := ctxOff + 8 + 38
	second += (8 - second%8) % 8
	if typ := binary.LittleEndian.Uint16(req[second:]); typ != 2 {
		t.Errorf("second contexte de type %d", typ)
	}
}

// fakeSMB1 ne parle que SMB1, en sécurité étendue.
func fakeSMB1(challenge []byte) func(net.Conn) {
	return func(c net.Conn) {
		req := readFrame(c)
		if !bytes.HasPrefix(req, smb1Magic) {
			return // SMB2 refusé
		}
		neg := smb1Header(0x72)
		words := make([]byte, 34)
		words[2] = 0x0F                                       // signature exigée
		binary.LittleEndian.PutUint32(words[19:], 0x80000004) // sécurité étendue, Unicode
		neg = append(neg, 17)
		neg = append(neg, words...)
		neg = binary.LittleEndian.AppendUint16(neg, 16)
		neg = append(neg, make([]byte, 16)...) // GUID du serveur
		c.Write(nbss(neg))

		req = readFrame(c)
		if len(req) < 33 || req[4] != 0x73 {
			return
		}
		resp := smb1Header(0x73)
		binary.LittleEndian.PutUint32(resp[5:], 0xC0000016)
		w := make([]byte, 8)
		w[0] = 0xFF
		binary.LittleEndian.PutUint16(w[6:], uint16(len(challenge)))
		data := append([]byte{}, challenge...)
		if (33+8+2+len(data))%2 != 0 {
			data = append(data, 0)
		}
		for _, s := range []string{"Unix", "Samba 4.15.13-Ubuntu", "WORKGROUP"} {
			data = append(data, utf16Bytes(s)...)
			data = append(data, 0, 0)
		}
		resp = append(resp, 4)
		resp = append(resp, w...)
		resp = binary.LittleEndian.AppendUint16(resp, uint16(len(data)))
		c.Write(nbss(append(resp, data...)))
	}
}

func TestSMB1(t *testing.T) {
	p := at(445, serve(t, fakeSMB1(testNTLMChallenge(6, 1, 0))))
	expect(t, "Service", p.Service, "smb")
	expect(t, "Product", p.Product, "Samba")
	expect(t, "Version", p.Version, "4.15.13-Ubuntu")
	expectExtra(t, p, "smb.v1", "true")
	expectExtra(t, p, "smb.dialect", "1.0")
	expectExtra(t, p, "smb.signing", "required")
	expectExtra(t, p, "smb.nativeOs", "Unix")
	expectExtra(t, p, "smb.nativeLanMan", "Samba 4.15.13-Ubuntu")
	expectExtra(t, p, "ntlm.computer", "PC-ACCUEIL")
}

func TestSMB1ClassicSecurity(t *testing.T) {
	// Vieux serveur sans sécurité étendue : domaine et nom en clair (OEM).
	addr := serve(t, func(c net.Conn) {
		req := readFrame(c)
		if !bytes.HasPrefix(req, smb1Magic) {
			return
		}
		neg := smb1Header(0x72)
		words := make([]byte, 34)
		words[33] = 8 // longueur du défi
		data := append(make([]byte, 8), "ATELIER\x00VIEUXNAS\x00"...)
		neg = append(neg, 17)
		neg = append(neg, words...)
		neg = binary.LittleEndian.AppendUint16(neg, uint16(len(data)))
		c.Write(nbss(append(neg, data...)))
	})
	p := at(445, addr)
	expectExtra(t, p, "smb.v1", "true")
	expectExtra(t, p, "smb.signing", "disabled")
	expectExtra(t, p, "ntlm.domain", "ATELIER")
	expectExtra(t, p, "ntlm.computer", "VIEUXNAS")
}

func TestSMBOverNetBIOS(t *testing.T) {
	inner := fakeSMB2(0x0210, 0x01, testNTLMChallenge(6, 1, 7601))
	addr := serve(t, func(c net.Conn) {
		// Demande de session NetBIOS (type 0x81) attendue d'abord.
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x81 {
			return
		}
		io.CopyN(io.Discard, c, int64(hdr[2])<<8|int64(hdr[3]))
		c.Write([]byte{0x82, 0, 0, 0})
		inner(c)
	})
	p := at(139, addr)
	expect(t, "Service", p.Service, "netbios-ssn")
	expectExtra(t, p, "smb.dialect", "2.1")
	expectExtra(t, p, "ntlm.osName", "Windows 7 / Server 2008 R2")
}

// ---- RDP ----------------------------------------------------------------------

func rdpConfirm(kind byte, value uint32) []byte {
	resp := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0, 0, 0x12, 0x34, 0x00, kind, 0x00, 0x08, 0x00, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(resp[15:], value)
	return resp
}

func TestRDPWithNLA(t *testing.T) {
	cert := testCert(t, "srv-rds.corp.example.com")
	challenge := testNTLMChallenge(10, 0, 20348)
	addr := serve(t, func(c net.Conn) {
		req := make([]byte, 19)
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		requested := binary.LittleEndian.Uint32(req[15:])
		if requested&rdpProtoHybrid == 0 {
			c.Write(rdpConfirm(0x03, 5)) // NLA exigé
			return
		}
		c.Write(rdpConfirm(0x02, rdpProtoHybrid))
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
		if tc.Handshake() != nil {
			return
		}
		buf := make([]byte, 512)
		n, _ := tc.Read(buf)
		if !bytes.Contains(buf[:n], ntlmSignature) {
			return
		}
		tc.Write(append([]byte{0x30, 0x82, 0x01, 0x00, 0xa0, 0x03, 0x02, 0x01, 0x06}, challenge...))
		time.Sleep(100 * time.Millisecond)
	})
	p := at(3389, addr)
	expect(t, "Service", p.Service, "rdp")
	expect(t, "Product", p.Product, "Microsoft Remote Desktop")
	expectExtra(t, p, "rdp.security", "nla")
	expectExtra(t, p, "rdp.nla", "true")
	expectExtra(t, p, "rdp.nlaRequired", "true")
	expectExtra(t, p, "tls.cn", "srv-rds.corp.example.com")
	expectExtra(t, p, "ntlm.computer", "PC-ACCUEIL")
	expectExtra(t, p, "ntlm.osName", "Windows Server 2022")
	if !p.TLS {
		t.Error("TLS attendu")
	}
}

func TestRDPLegacy(t *testing.T) {
	// Serveur ancien : confirmation X.224 sans négociation de sécurité.
	addr := serve(t, func(c net.Conn) {
		io.ReadFull(c, make([]byte, 19))
		c.Write([]byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0, 0, 0x12, 0x34, 0x00})
	})
	p := at(3389, addr)
	expect(t, "Service", p.Service, "rdp")
	expectExtra(t, p, "rdp.security", "standard")
	expectExtra(t, p, "rdp.nla", "false")
	if p.TLS {
		t.Error("TLS inattendu")
	}

	// TLS sans NLA (xrdp, par exemple).
	cert := testCert(t, "xrdp")
	addr = serve(t, func(c net.Conn) {
		io.ReadFull(c, make([]byte, 19))
		c.Write(rdpConfirm(0x02, rdpProtoTLS))
		tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
	})
	p = at(3389, addr)
	expectExtra(t, p, "rdp.security", "tls")
	expectExtra(t, p, "tls.cn", "xrdp")
	if !p.TLS {
		t.Error("TLS attendu")
	}
}

// ---- protocoles divers ----------------------------------------------------------

func TestRTSP(t *testing.T) {
	addr := serve(t, func(c net.Conn) {
		buf := make([]byte, 512)
		n, _ := c.Read(buf)
		if !bytes.HasPrefix(buf[:n], []byte("OPTIONS rtsp://")) {
			return
		}
		io.WriteString(c, "RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Hikvision-Webs\r\nPublic: OPTIONS, DESCRIBE, PLAY\r\n\r\n")
	})
	p := at(554, addr)
	expect(t, "Service", p.Service, "rtsp")
	expect(t, "Product", p.Product, "Hikvision RTSP")
	expectExtra(t, p, "rtsp.methods", "OPTIONS, DESCRIBE, PLAY")
	expectExtra(t, p, HintType, model.TypeCamera)
}

func TestPJL(t *testing.T) {
	var received []byte
	addr := serve(t, func(c net.Conn) {
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		received = append([]byte{}, buf[:n]...)
		io.WriteString(c, "@PJL INFO ID\r\n\"HP LaserJet Pro M404dn\"\r\n\x0c")
	})
	p := at(9100, addr)
	expect(t, "Service", p.Service, "jetdirect")
	expect(t, "Product", p.Product, "HP LaserJet Pro M404dn")
	expectExtra(t, p, "pjl.id", "HP LaserJet Pro M404dn")
	expectExtra(t, p, HintType, model.TypePrinter)
	expectExtra(t, p, HintVendor, "HP")
	// La requête doit être encadrée par la séquence UEL et ne contenir que du PJL.
	if !bytes.HasPrefix(received, []byte("\x1b%-12345X@PJL INFO ID\r\n")) || !bytes.HasSuffix(received, []byte("\x1b%-12345X")) {
		t.Errorf("requête PJL inattendue : %q", received)
	}

	// SkipPJL : rien n'est envoyé.
	touched := false
	addr = serve(t, func(c net.Conn) {
		touched = true
		io.Copy(io.Discard, c)
	})
	opts := testOpts
	opts.SkipPJL = true
	p = identify(context.Background(), "127.0.0.1", 9100, opts, addr)
	expect(t, "Service", p.Service, "jetdirect")
	if touched {
		t.Error("SkipPJL : aucune connexion attendue")
	}

	// Un service web sur 9100 (exportateur de métriques) n'est pas une imprimante.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<title>Node Exporter</title>")
	}))
	defer srv.Close()
	p = at(9100, httpAddr(srv))
	expect(t, "Service", p.Service, "http")
	expectExtra(t, p, HintType, "")
}

func TestIPP(t *testing.T) {
	ippResponse := func() []byte {
		var b []byte
		attr := func(tag byte, name, value string) {
			b = append(b, tag)
			b = binary.BigEndian.AppendUint16(b, uint16(len(name)))
			b = append(b, name...)
			b = binary.BigEndian.AppendUint16(b, uint16(len(value)))
			b = append(b, value...)
		}
		b = append(b, 2, 0, 0, 0, 0, 0, 0, 1, 0x01)
		attr(0x47, "attributes-charset", "utf-8")
		attr(0x48, "attributes-natural-language", "en")
		b = append(b, 0x04)
		attr(0x41, "printer-make-and-model", "Brother HL-L2350DW series")
		attr(0x42, "printer-name", "Brother_HL_L2350DW")
		attr(0x41, "printer-location", "Bureau 2")
		attr(0x23, "printer-state", "\x00\x00\x00\x03")
		return append(b, 0x03)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "debut/1.30")
		fmt.Fprint(w, "<title>Brother HL-L2350DW series</title>")
	})
	mux.HandleFunc("/ipp/print", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || len(body) < 9 || body[3] != 0x0b {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/ipp")
		w.Write(ippResponse())
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := at(631, httpAddr(srv))
	expect(t, "Service", p.Service, "ipp")
	expect(t, "Product", p.Product, "Brother HL-L2350DW series")
	expectExtra(t, p, "ipp.makeModel", "Brother HL-L2350DW series")
	expectExtra(t, p, "ipp.name", "Brother_HL_L2350DW")
	expectExtra(t, p, "ipp.location", "Bureau 2")
	expectExtra(t, p, HintType, model.TypePrinter)
	expectExtra(t, p, HintVendor, "Brother")
	if p.HTTP == nil || p.HTTP.Title == "" {
		t.Error("informations HTTP attendues")
	}

	// Réponses IPP tronquées : jamais de panique.
	full := ippResponse()
	for i := 0; i <= len(full); i++ {
		parseIPP(full[:i])
	}
}

// ldapEntry fabrique un SearchResultEntry suivi d'un SearchResultDone.
func ldapEntry(attrs map[string][]string) []byte {
	var list []byte
	for name, values := range attrs {
		var set []byte
		for _, v := range values {
			set = append(set, der(0x04, []byte(v))...)
		}
		list = append(list, der(0x30, append(der(0x04, []byte(name)), der(0x31, set)...))...)
	}
	entry := der(0x64, append(der(0x04, nil), der(0x30, list)...))
	msg := der(0x30, append([]byte{0x02, 0x01, 0x01}, entry...))
	done := der(0x30, append([]byte{0x02, 0x01, 0x01}, der(0x65, []byte{0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})...))
	return append(msg, done...)
}

func TestLDAP(t *testing.T) {
	respond := func(attrs map[string][]string) func(net.Conn) {
		return func(c net.Conn) {
			buf := make([]byte, 1024)
			n, _ := c.Read(buf)
			if n < 10 || buf[0] != 0x30 {
				return
			}
			c.Write(ldapEntry(attrs))
		}
	}
	p := at(389, serve(t, respond(map[string][]string{
		"defaultNamingContext":    {"DC=corp,DC=example,DC=com"},
		"rootDomainNamingContext": {"DC=example,DC=com"},
		"dnsHostName":             {"dc01.corp.example.com"},
		"domainFunctionality":     {"7"},
		"supportedExtension":      {"1.2.840.113556.1.4.1781", "1.3.6.1.4.1.1466.20037"},
	})))
	expect(t, "Service", p.Service, "ldap")
	expect(t, "Product", p.Product, "Microsoft Active Directory")
	expect(t, "Version", p.Version, "level 2016")
	expectExtra(t, p, "ldap.dc", "true")
	expectExtra(t, p, "ldap.domain", "corp.example.com")
	expectExtra(t, p, "ldap.forest", "example.com")
	expectExtra(t, p, "ldap.dnsHostName", "dc01.corp.example.com")
	expectExtra(t, p, "starttls", "true")
	expectExtra(t, p, HintOS, "Windows")
	expectExtra(t, p, HintType, model.TypeServer)

	p = at(389, serve(t, respond(map[string][]string{
		"objectClass":    {"top", "OpenLDAProotDSE"},
		"namingContexts": {"dc=maison,dc=lan"},
	})))
	expect(t, "Product", p.Product, "OpenLDAP")
	expectExtra(t, p, "ldap.dc", "")

	// Réponses tronquées : jamais de panique.
	full := ldapEntry(map[string][]string{"dnsHostName": {"x"}})
	for i := 0; i <= len(full); i++ {
		parseLDAPEntry(full[:i])
	}
}

func TestMSSQL(t *testing.T) {
	addr := serve(t, func(c net.Conn) {
		req := make([]byte, 47)
		if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x12 {
			return
		}
		payload := []byte{
			0x00, 0x00, 0x0b, 0x00, 0x06, // VERSION
			0x01, 0x00, 0x11, 0x00, 0x01, // ENCRYPTION
			0xff,
			15, 0, 0x10, 0x7d, 0, 0, // 15.0.4221
			0x00,
		}
		hdr := []byte{0x04, 0x01, 0, byte(8 + len(payload)), 0, 0, 1, 0}
		c.Write(append(hdr, payload...))
	})
	p := at(1433, addr)
	expect(t, "Service", p.Service, "mssql")
	expect(t, "Product", p.Product, "Microsoft SQL Server 2019")
	expect(t, "Version", p.Version, "15.0.4221")
	expectExtra(t, p, "mssql.encryption", "off")
}

func TestMQTT(t *testing.T) {
	broker := func(code byte) func(net.Conn) {
		return func(c net.Conn) {
			buf := make([]byte, 64)
			n, _ := c.Read(buf)
			if n < 12 || buf[0] != 0x10 || string(buf[4:8]) != "MQTT" {
				return
			}
			c.Write([]byte{0x20, 0x02, 0x00, code})
			c.Read(buf)
		}
	}
	p := at(1883, serve(t, broker(0)))
	expect(t, "Service", p.Service, "mqtt")
	expectExtra(t, p, "mqtt.auth", "none")
	p = at(1883, serve(t, broker(5)))
	expectExtra(t, p, "mqtt.auth", "required")
}

func TestMikroTikAPI(t *testing.T) {
	addr := serve(t, func(c net.Conn) {
		buf := make([]byte, 16)
		n, _ := c.Read(buf)
		if string(buf[:n]) != "\x06/login\x00" {
			return
		}
		io.WriteString(c, "\x05!trap\x1a=message=cannot log in\x00")
	})
	p := at(8728, addr)
	expect(t, "Service", p.Service, "mikrotik-api")
	expectExtra(t, p, HintVendor, "MikroTik")
	expectExtra(t, p, HintType, model.TypeRouter)
}

func TestDNSVersion(t *testing.T) {
	server := func(txt string) func(net.Conn) {
		return func(c net.Conn) {
			hdr := make([]byte, 2)
			if _, err := io.ReadFull(c, hdr); err != nil {
				return
			}
			q := make([]byte, binary.BigEndian.Uint16(hdr))
			if _, err := io.ReadFull(c, q); err != nil {
				return
			}
			resp := append([]byte{}, q...)
			resp[2] |= 0x80
			if txt != "" {
				resp[7] = 1 // ANCOUNT
				resp = append(resp, 0xC0, 0x0C, 0x00, 0x10, 0x00, 0x03, 0, 0, 0, 0, 0, byte(len(txt)+1), byte(len(txt)))
				resp = append(resp, txt...)
			}
			c.Write(append([]byte{byte(len(resp) >> 8), byte(len(resp))}, resp...))
		}
	}
	p := at(53, serve(t, server("dnsmasq-2.90")))
	expect(t, "Service", p.Service, "dns")
	expect(t, "Product", p.Product, "dnsmasq")
	expect(t, "Version", p.Version, "2.90")
	expectExtra(t, p, "dns.version", "dnsmasq-2.90")

	p = at(53, serve(t, server("9.18.24-0ubuntu0.22.04.1-Ubuntu")))
	expect(t, "Product", p.Product, "BIND")

	p = at(53, serve(t, server("")))
	expect(t, "Service", p.Service, "dns")
	expect(t, "Product", p.Product, "")
}

func TestAFP(t *testing.T) {
	addr := serve(t, func(c net.Conn) {
		if _, err := io.ReadFull(c, make([]byte, 16)); err != nil {
			return
		}
		name, machine := "Mac mini de Paul", "Macmini9,1"
		payload := make([]byte, 10)
		payload = append(payload, byte(len(name)))
		payload = append(payload, name...)
		binary.BigEndian.PutUint16(payload, uint16(len(payload)))
		payload = append(payload, byte(len(machine)))
		payload = append(payload, machine...)
		hdr := make([]byte, 16)
		hdr[0], hdr[1], hdr[3] = 0x01, 0x03, 0x01
		binary.BigEndian.PutUint32(hdr[8:], uint32(len(payload)))
		c.Write(append(hdr, payload...))
	})
	p := at(548, addr)
	expect(t, "Service", p.Service, "afp")
	expectExtra(t, p, "afp.server", "Mac mini de Paul")
	expectExtra(t, p, "afp.machine", "Macmini9,1")
	expectExtra(t, p, HintVendor, "Apple")
	expectExtra(t, p, HintOS, "macOS")
	expectExtra(t, p, HintModel, "Macmini9,1")
}

func TestSIP(t *testing.T) {
	phone := func(agentHeader string) func(net.Conn) {
		return func(c net.Conn) {
			buf := make([]byte, 1024)
			n, _ := c.Read(buf)
			if !bytes.HasPrefix(buf[:n], []byte("OPTIONS sip:")) {
				return
			}
			io.WriteString(c, "SIP/2.0 200 OK\r\nCSeq: 1 OPTIONS\r\n"+agentHeader+"\r\nContent-Length: 0\r\n\r\n")
		}
	}
	p := at(5060, serve(t, phone("User-Agent: Yealink SIP-T46S 66.85.0.5")))
	expect(t, "Service", p.Service, "sip")
	expect(t, "Product", p.Product, "Yealink SIP-T46S")
	expectExtra(t, p, HintType, model.TypeVoIP)
	expectExtra(t, p, HintVendor, "Yealink")

	p = at(5060, serve(t, phone("Server: FRITZ!OS")))
	expectExtra(t, p, HintType, model.TypeRouter)

	p = at(5060, serve(t, phone("Server: TelephoneInconnu/1.0")))
	expect(t, "Product", p.Product, "TelephoneInconnu/1.0")
	expectExtra(t, p, HintType, model.TypeVoIP)
}

func TestRedis(t *testing.T) {
	reply := func(s string) func(net.Conn) {
		return func(c net.Conn) {
			buf := make([]byte, 16)
			c.Read(buf)
			io.WriteString(c, s)
		}
	}
	p := at(6379, serve(t, reply("+PONG\r\n")))
	expect(t, "Service", p.Service, "redis")
	expectExtra(t, p, "redis.auth", "none")
	p = at(6379, serve(t, reply("-NOAUTH Authentication required.\r\n")))
	expectExtra(t, p, "redis.auth", "required")
}

// ---- robustesse -----------------------------------------------------------------

// TestGarbage : chaque sonde spécialisée reçoit des réponses absurdes ou
// tronquées. Aucune ne doit paniquer, et toutes doivent rendre la main.
func TestGarbage(t *testing.T) {
	payloads := [][]byte{
		{},
		{0x00},
		bytes.Repeat([]byte{0xFF}, 300),
		bytes.Repeat([]byte{0x00}, 300),
		[]byte("\x00\x00\x00\x40\xfeSMB" + strings.Repeat("\x00", 60)),
		[]byte("\x00\x00\x00\x25\xffSMBr" + strings.Repeat("\x00", 32)),
		[]byte("\x00\xff\xff\xff\xfeSMB"),
		[]byte("\x03\x00\x00\x0b\x06\xd0"),
		[]byte("\x03\x00\xff\xff\x0e\xd0\x00\x00\x12\x34\x00\x02\x00\x08\x00"),
		[]byte("\x30\x84\xff\xff\xff\xff\x02\x01\x01"),
		[]byte("\x30\x0c\x02\x01\x01\x64\x07\x04\x00\x30\x83\xff\xff\xff"),
		[]byte("\x04\x01\x00\x10\x00\x00\x01\x00\x00\xff\xff\x00\x06\x01\xff\xff"),
		[]byte("\x00\x20\x4c\x4e\x80\x00\x00\x01\x00\x09\xc0\xc0\xc0\xc0" + strings.Repeat("\xc0", 20)),
		[]byte("\x01\x03\x00\x01\x00\x00\x00\x00\x00\x00\x00\x0c\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"),
		[]byte("HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n<title>tronqu"),
		[]byte("RTSP/1.0"),
		[]byte("SIP/2.0 200"),
		[]byte("\x20\x02"),
		[]byte("@PJL INFO ID\r\n\""),
		[]byte("220-"),
		[]byte("\xff\xfd"),
		[]byte("\x0a\x00\x00\x00\x0a5.7"),
		[]byte("SSH-"),
		[]byte("\x15\x03\x01\x00\x02\x02\x28"),
		[]byte("\x16\x03\x03\xff\xff\x02\x00"),
	}
	ports := []int{21, 22, 23, 25, 53, 80, 110, 139, 143, 389, 443, 445, 548, 554, 631, 636,
		993, 1433, 1883, 3306, 3389, 5060, 5900, 5985, 6379, 8728, 8883, 9100, 40000}

	opts := Options{Timeout: 250 * time.Millisecond}
	for i, payload := range payloads {
		payload := payload
		t.Run(fmt.Sprint("charge", i), func(t *testing.T) {
			t.Parallel()
			// Le serveur envoie sa réponse d'emblée, puis de nouveau après
			// chaque message reçu : il couvre les protocoles où le serveur
			// parle en premier comme ceux où il répond.
			addr := serve(t, func(c net.Conn) {
				c.Write(payload)
				buf := make([]byte, 4096)
				for i := 0; i < 4; i++ {
					_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
					if _, err := c.Read(buf); err != nil {
						return
					}
					c.Write(payload)
				}
			})
			var wg sync.WaitGroup
			for _, port := range ports {
				wg.Add(1)
				go func(port int) {
					defer wg.Done()
					p := identify(context.Background(), "127.0.0.1", port, opts, addr)
					if p.Number != port || p.Proto != "tcp" {
						t.Errorf("port %d : résultat incohérent %+v", port, p)
					}
					if len(p.Banner) > 4*maxBanner {
						t.Errorf("port %d : bannière non bornée", port)
					}
				}(port)
			}
			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(2 * time.Minute):
				t.Errorf("blocage sur la charge %q", payload)
			}
		})
	}
}

func TestIdentifyRespectsContext(t *testing.T) {
	addr := serve(t, func(c net.Conn) { io.Copy(io.Discard, c) })
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	for _, port := range []int{445, 3389, 80, 40000} {
		identify(ctx, "127.0.0.1", port, Options{Timeout: 5 * time.Second}, addr)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("l'annulation n'a pas interrompu l'identification (%v)", d)
	}
}
