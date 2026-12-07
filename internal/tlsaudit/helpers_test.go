package tlsaudit

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// testCA est l'unique racine reconnue pendant les tests.
var testCA *authority

func TestMain(m *testing.M) {
	swallowPanics = false
	testCA = newAuthority("Lanterne Test Root", nil)
	rootsOverride = x509.NewCertPool()
	rootsOverride.AddCert(testCA.cert)
	os.Exit(m.Run())
}

// ---- certificats ------------------------------------------------------------

// authority est une autorité de certification de test.
type authority struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// spec décrit un certificat à fabriquer.
type spec struct {
	cn        string
	dns       []string
	ips       []net.IP
	notBefore time.Time // zéro : il y a une heure
	notAfter  time.Time // zéro : dans 90 jours
	key       crypto.Signer
	pub       crypto.PublicKey // clé publique imposée (clé volontairement faible)
	sigAlg    x509.SignatureAlgorithm
	ca        bool
}

var serial int64

var serialMu sync.Mutex

func nextSerial() *big.Int {
	serialMu.Lock()
	defer serialMu.Unlock()
	serial++
	return big.NewInt(1000 + serial)
}

func ecKey() crypto.Signer {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return key
}

var (
	rsaOnce sync.Once
	rsaKey  *rsa.PrivateKey
)

// rsa2048 retourne une clé RSA 2048 bits partagée (longue à générer).
func rsa2048() crypto.Signer {
	rsaOnce.Do(func() {
		var err error
		if rsaKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	return rsaKey
}

func (s spec) template() *x509.Certificate {
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: s.cn, Organization: []string{"Lanterne"}},
		DNSNames:              s.dns,
		IPAddresses:           s.ips,
		NotBefore:             s.notBefore,
		NotAfter:              s.notAfter,
		SignatureAlgorithm:    s.sigAlg,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = now.Add(-time.Hour)
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = now.Add(90 * 24 * time.Hour)
	}
	if s.ca {
		tmpl.IsCA = true
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = nil
	}
	return tmpl
}

// newAuthority crée une autorité, racine (parent nil) ou intermédiaire.
func newAuthority(cn string, parent *authority) *authority {
	key := ecKey()
	now := time.Now()
	tmpl := spec{cn: cn, ca: true, notBefore: now.Add(-2 * 365 * 24 * time.Hour), notAfter: now.Add(10 * 365 * 24 * time.Hour)}.template()
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, key.Public(), signerKey)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return &authority{cert: cert, key: key}
}

// issue délivre un certificat ; chain liste les autorités à présenter à la
// suite de la feuille.
func (ca *authority) issue(t testing.TB, s spec, chain ...*authority) tls.Certificate {
	t.Helper()
	if s.key == nil {
		s.key = ecKey()
	}
	pub := s.pub
	if pub == nil {
		pub = s.key.Public()
	}
	der, err := x509.CreateCertificate(rand.Reader, s.template(), ca.cert, pub, ca.key)
	if err != nil {
		t.Fatalf("création du certificat : %v", err)
	}
	out := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: s.key}
	for _, c := range chain {
		out.Certificate = append(out.Certificate, c.cert.Raw)
	}
	return out
}

// selfSign crée un certificat auto-signé.
func selfSign(t testing.TB, s spec) tls.Certificate {
	t.Helper()
	if s.key == nil {
		s.key = ecKey()
	}
	tmpl := s.template()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, s.key.Public(), s.key)
	if err != nil {
		t.Fatalf("création du certificat : %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: s.key}
}

var loopback = []net.IP{net.IPv4(127, 0, 0, 1)}

// ---- serveurs ---------------------------------------------------------------

// listen ouvre un écouteur local et sert chaque connexion avec handle.
func listen(t testing.TB, handle func(net.Conn)) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				handle(conn)
			}()
		}
	}()
	return "127.0.0.1", ln.Addr().(*net.TCPAddr).Port
}

// serveTLS lance un serveur TLS direct.
func serveTLS(t testing.TB, cfg *tls.Config) (string, int) {
	return listen(t, func(conn net.Conn) { serveConn(conn, cfg) })
}

func serveConn(conn net.Conn, cfg *tls.Config) {
	tc := tls.Server(conn, cfg)
	if tc.Handshake() == nil {
		_, _ = io.Copy(io.Discard, tc)
	}
}

// audit lance un audit avec un délai court.
func audit(t testing.TB, ip string, port int, opts Options) *model.TLSReport {
	t.Helper()
	if opts.Timeout == 0 {
		opts.Timeout = 3 * time.Second
	}
	rep := Audit(context.Background(), ip, port, opts)
	if rep == nil {
		t.Fatal("Audit a retourné nil")
	}
	return rep
}

// ---- vérifications ----------------------------------------------------------

func findIssue(rep *model.TLSReport, code string) *model.TLSIssue {
	for i := range rep.Issues {
		if rep.Issues[i].Code == code {
			return &rep.Issues[i]
		}
	}
	return nil
}

func wantIssue(t testing.TB, rep *model.TLSReport, code, severity string) *model.TLSIssue {
	t.Helper()
	issue := findIssue(rep, code)
	if issue == nil {
		t.Fatalf("constat %q absent ; constats : %+v (erreur %q)", code, rep.Issues, rep.Error)
	}
	if issue.Severity != severity {
		t.Errorf("constat %q : sévérité %q, attendu %q", code, issue.Severity, severity)
	}
	return issue
}

func wantNoIssue(t testing.TB, rep *model.TLSReport, codes ...string) {
	t.Helper()
	for _, code := range codes {
		if issue := findIssue(rep, code); issue != nil {
			t.Errorf("constat %q inattendu : %+v", code, *issue)
		}
	}
}

func wantCodes(t testing.TB, rep *model.TLSReport, codes ...string) {
	t.Helper()
	var got []string
	for _, issue := range rep.Issues {
		got = append(got, issue.Code)
	}
	want := slices.Clone(codes)
	slices.Sort(want)
	sorted := slices.Clone(got)
	slices.Sort(sorted)
	if !slices.Equal(sorted, want) {
		t.Errorf("constats %v, attendu %v (erreur %q)", got, codes, rep.Error)
	}
}

func wantGrade(t testing.TB, rep *model.TLSReport, grade string) {
	t.Helper()
	if rep.Grade != grade {
		t.Errorf("note %q, attendu %q ; constats : %+v", rep.Grade, grade, rep.Issues)
	}
}

func versionState(rep *model.TLSReport, name string) (supported, tested, found bool) {
	for _, v := range rep.Versions {
		if v.Name == name {
			return v.Supported, v.Tested, true
		}
	}
	return false, false, false
}

func wantVersions(t testing.TB, rep *model.TLSReport, supported ...string) {
	t.Helper()
	if len(rep.Versions) != len(versionOrder) {
		t.Fatalf("versions : %+v", rep.Versions)
	}
	for i, v := range rep.Versions {
		if v.Name != versionOrder[i] {
			t.Errorf("version n°%d : %q, attendu %q", i, v.Name, versionOrder[i])
		}
		if !v.Tested {
			t.Errorf("%s non testé", v.Name)
		}
		if want := slices.Contains(supported, v.Name); v.Supported != want {
			t.Errorf("%s : accepté=%v, attendu %v", v.Name, v.Supported, want)
		}
	}
}

// ---- serveur ancien simulé --------------------------------------------------

// legacyServer imite la première volée d'un serveur SSL/TLS ancien : il lit
// le ClientHello et répond ServerHello, Certificate et ServerHelloDone sans
// jamais aller plus loin. Il sert à simuler ce que crypto/tls ne sait plus
// faire côté serveur (SSL 2.0, SSL 3.0, suites EXPORT, NULL, anonymes...).
type legacyServer struct {
	min, max uint16   // versions acceptées (SSL 3.0 à TLS 1.2)
	suites   []uint16 // suites acceptées, par ordre de préférence
	certs    [][]byte // certificats DER présentés
	ssl2     bool     // répond aussi aux CLIENT-HELLO SSL 2.0
	fragment int      // si > 0, découpe la réponse en enregistrements de cette taille

	mu     sync.Mutex
	hellos int // nombre de ClientHello reçus
}

func (s *legacyServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hellos
}

func (s *legacyServer) handle(conn net.Conn) {
	first := make([]byte, 2)
	if _, err := io.ReadFull(conn, first); err != nil {
		return
	}
	if first[0]&0x80 != 0 {
		// Enregistrement SSL 2.0 : en-tête de deux octets.
		body := make([]byte, int(first[0]&0x7f)<<8|int(first[1]))
		if _, err := io.ReadFull(conn, body); err != nil || !s.ssl2 {
			return
		}
		_, _ = conn.Write(ssl2ServerHello())
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	rest := make([]byte, 3)
	if _, err := io.ReadFull(conn, rest); err != nil || first[0] != 0x16 {
		return
	}
	payload := make([]byte, binary.BigEndian.Uint16(rest[1:]))
	if _, err := io.ReadFull(conn, payload); err != nil {
		return
	}
	version, offered, ok := parseClientHello(payload)
	if !ok {
		return
	}
	s.mu.Lock()
	s.hellos++
	s.mu.Unlock()

	if version > s.max {
		version = s.max
	}
	chosen := uint16(0)
	for _, id := range s.suites {
		if slices.Contains(offered, id) {
			chosen = id
			break
		}
	}
	if version < s.min || chosen == 0 {
		// Alerte fatale handshake_failure.
		_, _ = conn.Write(tlsRecord(0x15, max(version, verSSL3), []byte{2, 40}))
		return
	}
	flight := handshakeMsg(0x02, serverHelloBody(version, chosen))
	if len(s.certs) > 0 {
		flight = append(flight, handshakeMsg(0x0b, certificateBody(s.certs))...)
	}
	flight = append(flight, handshakeMsg(0x0e, nil)...)
	size := s.fragment
	if size <= 0 {
		size = len(flight)
	}
	var out []byte
	for len(flight) > 0 {
		n := min(size, len(flight))
		out = append(out, tlsRecord(0x16, version, flight[:n])...)
		flight = flight[n:]
	}
	_, _ = conn.Write(out)
	_, _ = io.Copy(io.Discard, conn)
}

// parseClientHello extrait la version et les suites d'un ClientHello.
func parseClientHello(hs []byte) (version uint16, suites []uint16, ok bool) {
	// type(1) longueur(3) version(2) aléa(32) session(1+n) suites(2+n)
	if len(hs) < 4+2+32+1 || hs[0] != 0x01 {
		return 0, nil, false
	}
	version = binary.BigEndian.Uint16(hs[4:])
	p := hs[4+2+32:]
	sid := int(p[0])
	if len(p) < 1+sid+2 {
		return 0, nil, false
	}
	p = p[1+sid:]
	n := int(binary.BigEndian.Uint16(p))
	p = p[2:]
	if n > len(p) {
		return 0, nil, false
	}
	for i := 0; i+1 < n; i += 2 {
		suites = append(suites, binary.BigEndian.Uint16(p[i:]))
	}
	return version, suites, true
}

func tlsRecord(typ byte, version uint16, payload []byte) []byte {
	rec := []byte{typ, byte(version >> 8), byte(version), byte(len(payload) >> 8), byte(len(payload))}
	return append(rec, payload...)
}

func handshakeMsg(typ byte, body []byte) []byte {
	msg := []byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(msg, body...)
}

func serverHelloBody(version, suite uint16) []byte {
	body := binary.BigEndian.AppendUint16(nil, version)
	body = append(body, make([]byte, 32)...) // aléa
	body = append(body, 0)                   // pas de session
	body = binary.BigEndian.AppendUint16(body, suite)
	return append(body, 0) // pas de compression
}

func certificateBody(certs [][]byte) []byte {
	var list []byte
	for _, der := range certs {
		list = append(list, byte(len(der)>>16), byte(len(der)>>8), byte(len(der)))
		list = append(list, der...)
	}
	body := []byte{byte(len(list) >> 16), byte(len(list) >> 8), byte(len(list))}
	return append(body, list...)
}

// ssl2ServerHello : SERVER-HELLO SSL 2.0 proposant deux suites.
func ssl2ServerHello() []byte {
	cert := []byte("certificat factice")
	specs := []byte{0x01, 0x00, 0x80, 0x07, 0x00, 0xC0}
	connID := make([]byte, 16)
	msg := []byte{0x04, 0x00, 0x01, 0x00, 0x02}
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(cert)))
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(specs)))
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(connID)))
	msg = append(msg, cert...)
	msg = append(msg, specs...)
	msg = append(msg, connID...)
	return append([]byte{0x80 | byte(len(msg)>>8), byte(len(msg))}, msg...)
}
