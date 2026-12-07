package tlsaudit

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// newAuditor fabrique un auditeur pour tester les sondes brutes isolément.
func newAuditor(ip string, port int, startTLS string) *auditor {
	return &auditor{
		ctx:      context.Background(),
		addr:     net.JoinHostPort(ip, strconv.Itoa(port)),
		ip:       ip,
		opts:     Options{Timeout: 3 * time.Second},
		startTLS: startTLS,
		now:      time.Now(),
	}
}

// Les ClientHello faits main doivent être acceptés par une vraie pile TLS.
func TestRawHelloAgainstRealServer(t *testing.T) {
	t.Parallel()
	cert := testCA.issue(t, spec{cn: "device", ips: loopback, key: rsa2048()}, testCA)
	ip, port := serveTLS(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10, MaxVersion: tls.VersionTLS12,
	})
	a := newAuditor(ip, port, "")
	a.sni = "device.lan"
	for _, v := range []uint16{verTLS10, verTLS11, verTLS12} {
		res := a.rawHello(v, broadSuites, true)
		if !res.connected || !res.ok || res.timedOut {
			t.Fatalf("%s : %+v", versionName(v), res)
		}
		if res.version != v {
			t.Errorf("%s : version répondue %s", versionName(v), versionName(res.version))
		}
		if !slices.Contains(broadSuites, res.suite) || strings.HasPrefix(suiteName(res.suite), "0x") {
			t.Errorf("%s : suite %04x", versionName(v), res.suite)
		}
		if len(res.certs) != 2 || !bytes.Equal(res.certs[0], cert.Certificate[0]) || !bytes.Equal(res.certs[1], testCA.cert.Raw) {
			t.Errorf("%s : %d certificats relus", versionName(v), len(res.certs))
		}
	}
	// SSL 3.0 et SSL 2.0 sont refusés par crypto/tls.
	if res := a.rawHello(verSSL3, broadSuites, true); res.ok || !res.connected {
		t.Errorf("SSL 3.0 : %+v", res)
	}
	if supported, tested := a.ssl2Hello(); supported || !tested {
		t.Errorf("SSL 2.0 : accepté=%v testé=%v", supported, tested)
	}
	// Une suite que le serveur n'a pas.
	if res := a.rawHello(verTLS12, []uint16{0x0003, 0x0018}, false); res.ok {
		t.Errorf("suite EXPORT acceptée : %+v", res)
	}
	// Suite précise : le serveur doit la retenir.
	if res := a.rawHello(verTLS12, []uint16{0xC014}, false); !res.ok || res.suite != 0xC014 {
		t.Errorf("suite imposée : %+v", res)
	}
	if res := a.rawHello(verTLS12, nil, false); res.ok || res.connected {
		t.Errorf("aucune suite : %+v", res)
	}
}

func TestClientHelloLayout(t *testing.T) {
	t.Parallel()
	for _, v := range []uint16{verSSL3, verTLS10, verTLS12} {
		hello := clientHello(v, []uint16{0x002F, 0x0035}, "device.lan")
		if hello[0] != 0x16 || int(hello[3])<<8|int(hello[4]) != len(hello)-5 {
			t.Fatalf("%s : en-tête d'enregistrement invalide", versionName(v))
		}
		version, suites, ok := parseClientHello(hello[5:])
		if !ok || version != v || !slices.Equal(suites, []uint16{0x002F, 0x0035, 0x00FF}) {
			t.Errorf("%s : version %04x, suites %04x", versionName(v), version, suites)
		}
		if n := int(hello[6])<<16 | int(hello[7])<<8 | int(hello[8]); n != len(hello)-9 {
			t.Errorf("%s : longueur du message %d, attendu %d", versionName(v), n, len(hello)-9)
		}
		hasSNI := bytes.Contains(hello, []byte("device.lan"))
		if v == verSSL3 && hasSNI {
			t.Error("SSL 3.0 : pas d'extensions attendues")
		}
		if v != verSSL3 && !hasSNI {
			t.Errorf("%s : SNI absent", versionName(v))
		}
	}
	// La couche d'enregistrement n'annonce jamais plus que TLS 1.0.
	if hello := clientHello(verTLS12, []uint16{0x002F}, ""); hello[1] != 0x03 || hello[2] != 0x01 {
		t.Errorf("version d'enregistrement %02x%02x", hello[1], hello[2])
	}
	if hello := clientHello(verSSL3, []uint16{0x002F}, ""); hello[1] != 0x03 || hello[2] != 0x00 {
		t.Errorf("version d'enregistrement %02x%02x", hello[1], hello[2])
	}
}

func TestSuiteTables(t *testing.T) {
	t.Parallel()
	seen := map[uint16]bool{}
	for _, id := range broadSuites {
		if seen[id] {
			t.Errorf("suite %04x en double", id)
		}
		seen[id] = true
	}
	if len(broadSuites) != len(strongSuites)+len(weakSuites) || len(broadSuites) > 120 {
		t.Errorf("%d suites dans le ClientHello large", len(broadSuites))
	}
	// Les noms doivent être ceux de crypto/tls pour les suites qu'il connaît.
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if slices.Contains(s.SupportedVersions, uint16(tls.VersionTLS13)) {
			continue
		}
		if got := suiteName(s.ID); got != s.Name {
			t.Errorf("suite %04x : %q, crypto/tls dit %q", s.ID, got, s.Name)
		}
	}
	for name, want := range map[string]int{
		"TLS_RSA_WITH_RC4_128_SHA":              classWeak,
		"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA":   classWeak,
		"TLS_RSA_EXPORT_WITH_RC4_40_MD5":        classInsecure,
		"TLS_DH_anon_WITH_AES_128_CBC_SHA":      classInsecure,
		"TLS_RSA_WITH_NULL_SHA":                 classInsecure,
		"TLS_RSA_WITH_DES_CBC_SHA":              classInsecure,
		"TLS_RSA_WITH_AES_128_CBC_SHA":          classLegacy,
		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256": -1,
		"TLS_AES_128_GCM_SHA256":                -1,
		"":                                      -1,
	} {
		if got := cipherClass(name); got != want {
			t.Errorf("cipherClass(%q) = %d, attendu %d", name, got, want)
		}
	}
	if suiteName(0x1301) != "TLS_AES_128_GCM_SHA256" || versionName(0x0304) != "TLS 1.3" || versionName(0x0299) != "0x0299" {
		t.Error("noms de suite ou de version")
	}
}

func TestSSL3Only(t *testing.T) {
	t.Parallel()
	cert := selfSign(t, spec{cn: "ancient", ips: loopback})
	srv := &legacyServer{min: verSSL3, max: verSSL3, suites: []uint16{0x0005, 0x000A, 0x002F}, certs: cert.Certificate}
	ip, port := listen(t, srv.handle)

	// Audit simple : crypto/tls échoue, la réponse brute donne tout.
	rep := audit(t, ip, port, Options{})
	if rep.Error != "" {
		t.Fatalf("erreur : %s", rep.Error)
	}
	if rep.NegotiatedVersion != "SSL 3.0" || rep.NegotiatedCipher != "TLS_RSA_WITH_RC4_128_SHA" {
		t.Errorf("négociation : %q %q", rep.NegotiatedVersion, rep.NegotiatedCipher)
	}
	if rep.Cert == nil || rep.Cert.CommonName != "ancient" {
		t.Fatalf("certificat : %+v", rep.Cert)
	}
	wantIssue(t, rep, "ssl3_enabled", model.SeverityCritical)
	if issue := wantIssue(t, rep, "no_tls12", model.SeverityCritical); issue.Detail != "SSL 3.0" {
		t.Errorf("détail : %q", issue.Detail)
	}
	wantCodes(t, rep, "ssl3_enabled", "no_tls12", "self_signed", "weak_cipher", "no_forward_secrecy")
	wantGrade(t, rep, "F")

	// Audit approfondi : versions et suites faibles une à une.
	rep = audit(t, ip, port, Options{Deep: true})
	wantVersions(t, rep, "SSL 3.0")
	weak := wantIssue(t, rep, "weak_cipher", model.SeverityWarning)
	if !strings.Contains(weak.Detail, "TLS_RSA_WITH_RC4_128_SHA") || !strings.Contains(weak.Detail, "TLS_RSA_WITH_3DES_EDE_CBC_SHA") {
		t.Errorf("weak_cipher : %q", weak.Detail)
	}
	wantCodes(t, rep, "ssl3_enabled", "no_tls12", "self_signed", "weak_cipher", "legacy_cipher", "no_forward_secrecy")
	if !slices.Equal(rep.WeakCiphers, []string{"TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA"}) {
		t.Errorf("suites faibles : %v", rep.WeakCiphers)
	}
}

func TestSSL2AndInsecureCiphers(t *testing.T) {
	t.Parallel()
	cert := selfSign(t, spec{cn: "museum", ips: loopback})
	srv := &legacyServer{
		min: verSSL3, max: verTLS10, ssl2: true,
		suites: []uint16{0x0035, 0x0005, 0x0003, 0x0018, 0x0009, 0x0002},
		certs:  cert.Certificate,
	}
	ip, port := listen(t, srv.handle)
	rep := audit(t, ip, port, Options{Deep: true})
	if rep.Error != "" {
		t.Fatalf("erreur : %s", rep.Error)
	}
	wantVersions(t, rep, "SSL 2.0", "SSL 3.0", "TLS 1.0")
	wantIssue(t, rep, "ssl2_enabled", model.SeverityCritical)
	wantIssue(t, rep, "ssl3_enabled", model.SeverityCritical)
	wantIssue(t, rep, "tls10_enabled", model.SeverityWarning)
	insecure := wantIssue(t, rep, "insecure_cipher", model.SeverityCritical)
	for _, name := range []string{"TLS_RSA_EXPORT_WITH_RC4_40_MD5", "TLS_DH_anon_WITH_RC4_128_MD5", "TLS_RSA_WITH_DES_CBC_SHA", "TLS_RSA_WITH_NULL_SHA"} {
		if !strings.Contains(insecure.Detail, name) {
			t.Errorf("insecure_cipher sans %s : %q", name, insecure.Detail)
		}
	}
	wantCodes(t, rep, "ssl2_enabled", "ssl3_enabled", "tls10_enabled", "no_tls12", "insecure_cipher", "weak_cipher", "legacy_cipher", "self_signed", "no_forward_secrecy")
	if len(rep.WeakCiphers) != 6 || cipherClass(rep.WeakCiphers[0]) != classInsecure || cipherClass(rep.WeakCiphers[5]) != classLegacy {
		t.Errorf("suites faibles : %v", rep.WeakCiphers)
	}
	wantGrade(t, rep, "F")
}

func TestAnonymousOnly(t *testing.T) {
	t.Parallel()
	// Suites anonymes seulement : aucun certificat n'est présenté.
	srv := &legacyServer{min: verTLS10, max: verTLS12, suites: []uint16{0x0034, 0x0018}}
	ip, port := listen(t, srv.handle)
	rep := audit(t, ip, port, Options{})
	if !strings.HasPrefix(rep.Error, ErrNoCert+": ") || rep.Cert != nil {
		t.Errorf("erreur %q, certificat %+v", rep.Error, rep.Cert)
	}
	if rep.NegotiatedVersion != "TLS 1.2" || rep.NegotiatedCipher != "TLS_DH_anon_WITH_AES_128_CBC_SHA" {
		t.Errorf("négociation : %q %q", rep.NegotiatedVersion, rep.NegotiatedCipher)
	}
	wantCodes(t, rep, "insecure_cipher", "no_tls13")
	wantGrade(t, rep, "F")

	rep = audit(t, ip, port, Options{Deep: true})
	wantVersions(t, rep, "TLS 1.0", "TLS 1.1", "TLS 1.2")
	if !slices.Equal(rep.WeakCiphers, []string{"TLS_DH_anon_WITH_AES_128_CBC_SHA", "TLS_DH_anon_WITH_RC4_128_MD5"}) {
		t.Errorf("suites faibles : %v", rep.WeakCiphers)
	}
}

func TestDHEOnlyServer(t *testing.T) {
	t.Parallel()
	// crypto/tls n'implémente pas l'échange DHE : tout passe par la réponse
	// brute, y compris les tests de version.
	cert := testCA.issue(t, spec{cn: "dhe", ips: loopback, key: rsa2048()})
	srv := &legacyServer{min: verTLS10, max: verTLS12, suites: []uint16{0x009F, 0x0039}, certs: cert.Certificate}
	ip, port := listen(t, srv.handle)
	rep := audit(t, ip, port, Options{Deep: true})
	if rep.Error != "" {
		t.Fatalf("erreur : %s", rep.Error)
	}
	if rep.NegotiatedCipher != "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384" || !rep.Trusted {
		t.Errorf("suite %q, confiance %v", rep.NegotiatedCipher, rep.Trusted)
	}
	wantVersions(t, rep, "TLS 1.0", "TLS 1.1", "TLS 1.2")
	wantCodes(t, rep, "tls10_enabled", "tls11_enabled", "no_tls13", "legacy_cipher")
	wantGrade(t, rep, "C")
}

func TestFragmentedFlight(t *testing.T) {
	t.Parallel()
	// La volée du serveur arrive découpée en petits enregistrements.
	cert := testCA.issue(t, spec{cn: "frag", ips: loopback, pub: weakRSAPublicKey(t)}, testCA)
	for _, size := range []int{1, 40, 500} {
		srv := &legacyServer{min: verTLS10, max: verTLS12, suites: []uint16{0x009C}, certs: cert.Certificate, fragment: size}
		ip, port := listen(t, srv.handle)
		rep := audit(t, ip, port, Options{})
		if rep.Error != "" || rep.Cert == nil || rep.Cert.CommonName != "frag" || len(rep.Chain) != 1 {
			if size == 1 {
				// Plus de 64 enregistrements : la lecture est volontairement
				// bornée, seul l'échec propre est exigé.
				if !strings.HasPrefix(rep.Error, ErrNoCert) && !strings.HasPrefix(rep.Error, ErrHandshake) {
					t.Errorf("fragments de 1 octet : %q", rep.Error)
				}
				continue
			}
			t.Errorf("fragments de %d octets : erreur %q, certificat %+v", size, rep.Error, rep.Cert)
		}
	}
}

func TestBadCertificate(t *testing.T) {
	t.Parallel()
	srv := &legacyServer{min: verTLS10, max: verTLS12, suites: []uint16{0x009C}, certs: [][]byte{[]byte("ceci n'est pas un certificat")}}
	ip, port := listen(t, srv.handle)
	rep := audit(t, ip, port, Options{})
	if !strings.HasPrefix(rep.Error, ErrBadCert+": ") || rep.Cert != nil {
		t.Errorf("erreur %q, certificat %+v", rep.Error, rep.Cert)
	}
	if rep.NegotiatedVersion != "TLS 1.2" {
		t.Errorf("version : %q", rep.NegotiatedVersion)
	}
}

// Réponses malformées après le ClientHello : jamais de panique, jamais
// d'attente au-delà des délais.
func TestMalformedFlights(t *testing.T) {
	t.Parallel()
	cert := selfSign(t, spec{cn: "x", ips: loopback})
	hello := handshakeMsg(0x02, serverHelloBody(verTLS12, 0x009C))
	rec := func(payload []byte) []byte { return tlsRecord(0x16, verTLS12, payload) }
	big := make([]byte, 16384)

	flights := map[string][]byte{
		"ServerHello tronqué":            rec(hello[:20]),
		"ServerHello trop court":         rec(handshakeMsg(0x02, []byte{3, 3, 1, 2, 3})),
		"session trop longue":            rec(handshakeMsg(0x02, append(append([]byte{3, 3}, make([]byte, 32)...), 200, 1, 2))),
		"version absurde":                rec(handshakeMsg(0x02, serverHelloBody(0x7f7f, 0x009C))),
		"version SSL 2":                  rec(handshakeMsg(0x02, serverHelloBody(0x0002, 0x009C))),
		"message géant":                  rec([]byte{0x02, 0xff, 0xff, 0xff, 0, 0}),
		"enregistrement géant":           {0x16, 3, 3, 0xff, 0xff, 1, 2, 3},
		"longueur nulle":                 {0x16, 3, 3, 0, 0},
		"Certificate vide":               append(rec(hello), rec(handshakeMsg(0x0b, nil))...),
		"Certificate longueurs fausses":  append(rec(hello), rec(handshakeMsg(0x0b, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 2}))...),
		"Certificate tronqué":            append(rec(hello), rec(handshakeMsg(0x0b, certificateBody(cert.Certificate))[:60])...),
		"Certificate longueur zéro":      append(rec(hello), rec(handshakeMsg(0x0b, []byte{0, 0, 3, 0, 0, 0}))...),
		"deux ServerHello":               append(rec(hello), rec(hello)...),
		"Certificate avant ServerHello":  rec(handshakeMsg(0x0b, certificateBody(cert.Certificate))),
		"messages inconnus sans fin":     bytes.Repeat(rec(handshakeMsg(0x63, big[:1000])), 300),
		"fragments sans fin":             bytes.Repeat(rec(big), 40),
		"ServerHelloDone seul":           rec(handshakeMsg(0x0e, nil)),
		"alerte après ServerHello":       append(rec(hello), 0x15, 3, 3, 0, 2, 2, 40),
		"octets aléatoires":              bytes.Repeat([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0xde, 0xad, 0xbe, 0xef, 0x00}, 50),
		"SERVER-HELLO SSL 2 tronqué":     {0x80, 0x05, 0x04, 0x00, 0x01},
		"SERVER-HELLO SSL 2 sans suites": {0x80, 0x0b, 0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	}
	for name, flight := range flights {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ip, port := listen(t, func(conn net.Conn) {
				buf := make([]byte, 4096)
				if _, err := conn.Read(buf); err != nil {
					return
				}
				_, _ = conn.Write(flight)
				_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
				_, _ = conn.Read(buf)
			})
			for _, deep := range []bool{false, true} {
				start := time.Now()
				rep := audit(t, ip, port, Options{Deep: deep, Timeout: time.Second})
				if rep.Cert != nil || rep.Error == "" {
					t.Errorf("deep=%v : certificat %+v, erreur %q", deep, rep.Cert, rep.Error)
				}
				if rep.Versions != nil {
					if supported, _, _ := versionState(rep, "SSL 2.0"); supported {
						t.Errorf("deep=%v : SSL 2.0 vu comme accepté", deep)
					}
				}
				if d := time.Since(start); d > 20*time.Second {
					t.Errorf("deep=%v : audit trop long (%v)", deep, d)
				}
			}
		})
	}
}

func TestParseCertificateMsg(t *testing.T) {
	t.Parallel()
	a, b := []byte("premier"), []byte("second")
	got := parseCertificateMsg(certificateBody([][]byte{a, b}))
	if len(got) != 2 || !bytes.Equal(got[0], a) || !bytes.Equal(got[1], b) {
		t.Errorf("certificats : %q", got)
	}
	for _, msg := range [][]byte{nil, {0}, {0, 0, 0}, {0, 0, 9, 0, 0, 3, 1}, {0xff, 0xff, 0xff}, {0, 0, 3, 0, 0, 0}} {
		if got := parseCertificateMsg(msg); len(got) != 0 {
			t.Errorf("%v : %q", msg, got)
		}
	}
	// Jamais plus de 16 certificats.
	var many [][]byte
	for i := 0; i < 40; i++ {
		many = append(many, []byte{byte(i)})
	}
	if got := parseCertificateMsg(certificateBody(many)); len(got) != 16 {
		t.Errorf("%d certificats retenus", len(got))
	}
}

func TestEnumerateBounded(t *testing.T) {
	t.Parallel()
	// Un serveur qui accepte tout : l'énumération s'arrête d'elle-même.
	var all []uint16
	for _, s := range weakSuites {
		all = append(all, s.id)
	}
	srv := &legacyServer{min: verTLS10, max: verTLS12, suites: all}
	ip, port := listen(t, srv.handle)
	a := newAuditor(ip, port, "")
	got := a.enumerate(suitesOfClass(classInsecure))
	if len(got) != maxSuiteRounds || srv.count() != maxSuiteRounds {
		t.Errorf("%d suites retenues en %d connexions", len(got), srv.count())
	}
	// Un serveur incohérent, qui choisit toujours la même suite.
	ip, port = listen(t, func(conn net.Conn) {
		buf := make([]byte, 4096)
		if _, err := conn.Read(buf); err != nil {
			return
		}
		_, _ = conn.Write(tlsRecord(0x16, verTLS12, handshakeMsg(0x02, serverHelloBody(verTLS12, 0x0005))))
	})
	a = newAuditor(ip, port, "")
	if got := a.enumerate(suitesOfClass(classWeak)); !slices.Equal(got, []uint16{0x0005}) {
		t.Errorf("serveur incohérent : %04x", got)
	}
	if got := a.enumerate(suitesOfClass(classInsecure)); len(got) != 0 {
		t.Errorf("suite non proposée retenue : %04x", got)
	}
}
