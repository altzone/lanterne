package tlsaudit

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

const day24 = 24 * time.Hour

// modern : configuration serveur saine (TLS 1.2 et 1.3).
func modern(cert tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
}

func TestHealthy(t *testing.T) {
	t.Parallel()
	cert := testCA.issue(t, spec{cn: "device.lan", dns: []string{"device.lan"}, ips: loopback})
	cfg := modern(cert)
	cfg.NextProtos = []string{"h2", "http/1.1"}
	ip, port := serveTLS(t, cfg)

	before := time.Now()
	rep := audit(t, ip, port, Options{Names: []string{"device.lan", "Device.LAN."}, ServerName: "device.lan"})
	if rep.Error != "" {
		t.Fatalf("erreur inattendue : %s", rep.Error)
	}
	if rep.Port != port || rep.StartTLS != "" || rep.ServerName != "device.lan" || rep.Deep {
		t.Errorf("en-tête du rapport : %+v", rep)
	}
	if rep.CheckedAt.Before(before) || rep.CheckedAt.After(time.Now()) {
		t.Errorf("CheckedAt = %v", rep.CheckedAt)
	}
	if rep.NegotiatedVersion != "TLS 1.3" || !strings.HasPrefix(rep.NegotiatedCipher, "TLS_") {
		t.Errorf("négociation : %q %q", rep.NegotiatedVersion, rep.NegotiatedCipher)
	}
	if rep.ALPN != "h2" {
		t.Errorf("ALPN = %q", rep.ALPN)
	}
	if !rep.Trusted || rep.TrustError != "" {
		t.Errorf("confiance : %v %q", rep.Trusted, rep.TrustError)
	}
	if !rep.HostnameOK || !slices.Equal(rep.NamesTested, []string{"device.lan", "127.0.0.1"}) {
		t.Errorf("noms : %v %v", rep.HostnameOK, rep.NamesTested)
	}
	if len(rep.Versions) != 0 || len(rep.WeakCiphers) != 0 || len(rep.Chain) != 0 {
		t.Errorf("rapport simple attendu : %+v", rep)
	}
	wantCodes(t, rep)
	wantGrade(t, rep, "A")

	c := rep.Cert
	if c == nil {
		t.Fatal("certificat absent")
	}
	sum := sha256.Sum256(cert.Certificate[0])
	if c.CommonName != "device.lan" || c.IssuerCN != "Lanterne Test Root" ||
		!strings.Contains(c.Subject, "CN=device.lan") || !strings.Contains(c.Issuer, "CN=Lanterne Test Root") {
		t.Errorf("noms du certificat : %+v", c)
	}
	if !slices.Equal(c.SANs, []string{"device.lan", "127.0.0.1"}) {
		t.Errorf("SANs = %v", c.SANs)
	}
	if c.KeyType != "ECDSA" || c.KeyBits != 256 || c.SigAlg != "ECDSA-SHA256" {
		t.Errorf("clé et signature : %s %d %s", c.KeyType, c.KeyBits, c.SigAlg)
	}
	if c.SHA256 != hex.EncodeToString(sum[:]) || len(c.SHA1) != 40 || c.Serial == "" {
		t.Errorf("empreintes : %q %q %q", c.SHA256, c.SHA1, c.Serial)
	}
	if c.DaysLeft < 89 || c.DaysLeft > 90 || c.Expired || c.NotYet || c.SelfSigned || c.IsCA {
		t.Errorf("validité : %+v", c)
	}
}

func TestIPOnlyAndSNI(t *testing.T) {
	t.Parallel()
	// Une adresse IP passée comme ServerName ne doit pas partir en SNI.
	cert := testCA.issue(t, spec{cn: "device", ips: loopback})
	ip, port := serveTLS(t, modern(cert))
	rep := audit(t, ip, port, Options{ServerName: "127.0.0.1"})
	if rep.ServerName != "" {
		t.Errorf("ServerName = %q", rep.ServerName)
	}
	if !rep.HostnameOK || !slices.Equal(rep.NamesTested, []string{"127.0.0.1"}) {
		t.Errorf("noms : %v %v", rep.HostnameOK, rep.NamesTested)
	}
	wantCodes(t, rep)
}

func TestChainWithIntermediate(t *testing.T) {
	t.Parallel()
	inter := newAuthority("Lanterne Test Intermediate", testCA)
	cert := inter.issue(t, spec{cn: "device.lan", ips: loopback}, inter)
	ip, port := serveTLS(t, modern(cert))
	rep := audit(t, ip, port, Options{})
	if !rep.Trusted {
		t.Errorf("chaîne non validée : %s", rep.TrustError)
	}
	if len(rep.Chain) != 1 || rep.Chain[0].CommonName != "Lanterne Test Intermediate" || !rep.Chain[0].IsCA {
		t.Errorf("chaîne : %+v", rep.Chain)
	}
	wantCodes(t, rep)

	// Sans l'intermédiaire, la chaîne est incomplète.
	bare := inter.issue(t, spec{cn: "device.lan", ips: loopback})
	ip, port = serveTLS(t, modern(bare))
	rep = audit(t, ip, port, Options{})
	if rep.Trusted || rep.TrustError != "unknown_authority: Lanterne Test Intermediate" {
		t.Errorf("confiance : %v %q", rep.Trusted, rep.TrustError)
	}
	if issue := wantIssue(t, rep, "untrusted_chain", model.SeverityWarning); issue.Detail != "Lanterne Test Intermediate" {
		t.Errorf("détail : %q", issue.Detail)
	}
}

func TestCertExpired(t *testing.T) {
	t.Parallel()
	now := time.Now()
	cert := testCA.issue(t, spec{cn: "old", ips: loopback, notBefore: now.Add(-100 * day24), notAfter: now.Add(-10 * day24)})
	ip, port := serveTLS(t, modern(cert))
	rep := audit(t, ip, port, Options{})
	issue := wantIssue(t, rep, "cert_expired", model.SeverityCritical)
	if issue.Detail != now.Add(-10*day24).UTC().Format("2006-01-02") {
		t.Errorf("détail : %q", issue.Detail)
	}
	// Seule la date est en cause : pas de « chaîne non reconnue ».
	wantCodes(t, rep, "cert_expired")
	if rep.Trusted || rep.TrustError != "expired" {
		t.Errorf("confiance : %v %q", rep.Trusted, rep.TrustError)
	}
	if !rep.Cert.Expired || rep.Cert.DaysLeft != -10 {
		t.Errorf("certificat : %+v", rep.Cert)
	}
	wantGrade(t, rep, "F")
}

func TestCertExpiredAndUntrusted(t *testing.T) {
	t.Parallel()
	other := newAuthority("Unknown Root", nil)
	now := time.Now()
	cert := other.issue(t, spec{cn: "old", ips: loopback, notBefore: now.Add(-100 * day24), notAfter: now.Add(-10 * day24)})
	ip, port := serveTLS(t, modern(cert))
	rep := audit(t, ip, port, Options{})
	wantIssue(t, rep, "cert_expired", model.SeverityCritical)
	wantIssue(t, rep, "untrusted_chain", model.SeverityWarning)
}

func TestCertNotYetValid(t *testing.T) {
	t.Parallel()
	now := time.Now()
	cert := testCA.issue(t, spec{cn: "future", ips: loopback, notBefore: now.Add(5 * day24), notAfter: now.Add(95 * day24)})
	ip, port := serveTLS(t, modern(cert))
	rep := audit(t, ip, port, Options{})
	issue := wantIssue(t, rep, "cert_not_yet_valid", model.SeverityCritical)
	if issue.Detail != now.Add(5*day24).UTC().Format("2006-01-02") {
		t.Errorf("détail : %q", issue.Detail)
	}
	wantCodes(t, rep, "cert_not_yet_valid")
	if rep.TrustError != "not_yet_valid" || !rep.Cert.NotYet {
		t.Errorf("confiance : %q, certificat %+v", rep.TrustError, rep.Cert)
	}
	wantGrade(t, rep, "F")
}

func TestCertExpiringSoon(t *testing.T) {
	t.Parallel()
	now := time.Now()
	cert := testCA.issue(t, spec{cn: "soon", ips: loopback, notBefore: now.Add(-80 * day24), notAfter: now.Add(10*day24 + time.Hour)})
	ip, port := serveTLS(t, modern(cert))
	rep := audit(t, ip, port, Options{})
	wantIssue(t, rep, "cert_expiring_soon", model.SeverityWarning)
	wantCodes(t, rep, "cert_expiring_soon")
	if !rep.Trusted || rep.Cert.DaysLeft != 10 {
		t.Errorf("confiance %v, jours restants %d", rep.Trusted, rep.Cert.DaysLeft)
	}
	wantGrade(t, rep, "B")
}

func TestSelfSigned(t *testing.T) {
	t.Parallel()
	cert := selfSign(t, spec{cn: "router.lan", dns: []string{"router.lan"}, ips: loopback})
	ip, port := serveTLS(t, modern(cert))
	rep := audit(t, ip, port, Options{})
	issue := wantIssue(t, rep, "self_signed", model.SeverityWarning)
	if issue.Detail != "router.lan" {
		t.Errorf("détail : %q", issue.Detail)
	}
	// Auto-signé suffit : pas de doublon « chaîne non reconnue ».
	wantCodes(t, rep, "self_signed")
	if rep.Trusted || rep.TrustError != "self_signed" || !rep.Cert.SelfSigned {
		t.Errorf("confiance : %v %q %+v", rep.Trusted, rep.TrustError, rep.Cert)
	}
	wantGrade(t, rep, "B")
}

func TestUntrustedChain(t *testing.T) {
	t.Parallel()
	other := newAuthority("Unknown Root", nil)
	cert := other.issue(t, spec{cn: "device", ips: loopback})
	ip, port := serveTLS(t, modern(cert))
	rep := audit(t, ip, port, Options{})
	issue := wantIssue(t, rep, "untrusted_chain", model.SeverityWarning)
	if issue.Detail != "Unknown Root" || rep.TrustError != "unknown_authority: Unknown Root" {
		t.Errorf("détail %q, raison %q", issue.Detail, rep.TrustError)
	}
	wantCodes(t, rep, "untrusted_chain")
	if rep.Cert.SelfSigned {
		t.Error("certificat vu comme auto-signé")
	}
	wantGrade(t, rep, "B")
}

func TestHostnameMismatch(t *testing.T) {
	t.Parallel()
	// Chaîne reconnue : le nom qui ne correspond pas est un avertissement.
	cert := testCA.issue(t, spec{cn: "other.example", dns: []string{"other.example", "*.wild.example"}})
	ip, port := serveTLS(t, modern(cert))
	rep := audit(t, ip, port, Options{Names: []string{"device.lan"}})
	issue := wantIssue(t, rep, "hostname_mismatch", model.SeverityWarning)
	if issue.Detail != "other.example, *.wild.example" {
		t.Errorf("détail : %q", issue.Detail)
	}
	if rep.HostnameOK || !slices.Equal(rep.NamesTested, []string{"device.lan", "127.0.0.1"}) {
		t.Errorf("noms : %v %v", rep.HostnameOK, rep.NamesTested)
	}
	wantCodes(t, rep, "hostname_mismatch")
	wantGrade(t, rep, "B")

	// Un joker couvre un nom connu de l'hôte.
	rep = audit(t, ip, port, Options{Names: []string{"nas.wild.example"}})
	if !rep.HostnameOK {
		t.Error("le joker aurait dû correspondre")
	}
	wantCodes(t, rep)

	// Chaîne non reconnue : simple information.
	self := selfSign(t, spec{cn: "other.example", dns: []string{"other.example"}})
	ip, port = serveTLS(t, modern(self))
	rep = audit(t, ip, port, Options{})
	wantIssue(t, rep, "hostname_mismatch", model.SeverityInfo)
	wantCodes(t, rep, "self_signed", "hostname_mismatch")
	wantGrade(t, rep, "B")
}

func TestNoSAN(t *testing.T) {
	t.Parallel()
	// Common Name seul : la correspondance retombe sur le CN.
	cert := testCA.issue(t, spec{cn: "printer.lan"})
	ip, port := serveTLS(t, modern(cert))
	rep := audit(t, ip, port, Options{Names: []string{"PRINTER.lan"}})
	issue := wantIssue(t, rep, "no_san", model.SeverityWarning)
	if issue.Detail != "printer.lan" {
		t.Errorf("détail : %q", issue.Detail)
	}
	if !rep.HostnameOK {
		t.Error("le Common Name aurait dû correspondre")
	}
	wantCodes(t, rep, "no_san")

	// CN = adresse IP, auto-signé : cas typique d'un équipement réseau.
	self := selfSign(t, spec{cn: "127.0.0.1"})
	ip, port = serveTLS(t, modern(self))
	rep = audit(t, ip, port, Options{})
	wantIssue(t, rep, "no_san", model.SeverityInfo)
	if !rep.HostnameOK {
		t.Error("le Common Name (adresse IP) aurait dû correspondre")
	}
	wantCodes(t, rep, "self_signed", "no_san")

	rep = audit(t, ip, port, Options{Names: []string{"autre"}})
	if !rep.HostnameOK { // l'adresse IP est toujours testée
		t.Error("l'adresse IP aurait dû correspondre")
	}
}

func TestWeakSignatureSHA1(t *testing.T) {
	t.Parallel()
	// Feuille signée en SHA-1 par une autorité RSA.
	caKey := rsa2048()
	caTmpl := spec{cn: "SHA1 Root", ca: true, notBefore: time.Now().Add(-365 * day24)}.template()
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	ca := &authority{cert: caCert, key: caKey}
	cert := ca.issue(t, spec{cn: "device", ips: loopback, sigAlg: x509.SHA1WithRSA})
	ip, port := serveTLS(t, modern(cert))
	rep := audit(t, ip, port, Options{})
	issue := wantIssue(t, rep, "weak_signature", model.SeverityWarning)
	if issue.Detail != "SHA1-RSA" || rep.Cert.SigAlg != "SHA1-RSA" {
		t.Errorf("détail %q, algorithme %q", issue.Detail, rep.Cert.SigAlg)
	}
	wantCodes(t, rep, "weak_signature", "untrusted_chain")

	// Auto-signé en SHA-1 : toujours reconnu comme auto-signé.
	self := selfSign(t, spec{cn: "device", ips: loopback, key: rsa2048(), sigAlg: x509.SHA1WithRSA})
	ip, port = serveTLS(t, modern(self))
	rep = audit(t, ip, port, Options{})
	wantCodes(t, rep, "weak_signature", "self_signed")
	wantGrade(t, rep, "C")
}

func TestSignatureSeverity(t *testing.T) {
	t.Parallel()
	cases := map[x509.SignatureAlgorithm]string{
		x509.MD2WithRSA:      model.SeverityCritical,
		x509.MD5WithRSA:      model.SeverityCritical,
		x509.SHA1WithRSA:     model.SeverityWarning,
		x509.DSAWithSHA1:     model.SeverityWarning,
		x509.ECDSAWithSHA1:   model.SeverityWarning,
		x509.SHA256WithRSA:   "",
		x509.ECDSAWithSHA384: "",
		x509.PureEd25519:     "",
	}
	for alg, want := range cases {
		if got := signatureSeverity(alg); got != want {
			t.Errorf("%v : %q, attendu %q", alg, got, want)
		}
	}
}

func TestKeySeverity(t *testing.T) {
	t.Parallel()
	cases := []struct {
		typ  string
		bits int
		want string
	}{
		{"RSA", 512, model.SeverityCritical},
		{"RSA", 1023, model.SeverityCritical},
		{"RSA", 1024, model.SeverityWarning},
		{"RSA", 2047, model.SeverityWarning},
		{"RSA", 2048, ""},
		{"RSA", 4096, ""},
		{"RSA", 0, ""},
		{"ECDSA", 160, model.SeverityCritical},
		{"ECDSA", 224, ""},
		{"ECDSA", 256, ""},
		{"Ed25519", 256, ""},
		{"DSA", 512, model.SeverityCritical},
		{"DSA", 2048, model.SeverityWarning},
		{"", 0, ""},
	}
	for _, c := range cases {
		if got := keySeverity(c.typ, c.bits); got != c.want {
			t.Errorf("%s %d : %q, attendu %q", c.typ, c.bits, got, c.want)
		}
	}
}

func TestWeakKeyRSA1024(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	cert := testCA.issue(t, spec{cn: "device", ips: loopback, key: key})
	ip, port := serveTLS(t, modern(cert))
	rep := audit(t, ip, port, Options{})
	issue := wantIssue(t, rep, "weak_key", model.SeverityWarning)
	if issue.Detail != "RSA 1024" || rep.Cert.KeyType != "RSA" || rep.Cert.KeyBits != 1024 {
		t.Errorf("détail %q, clé %s %d", issue.Detail, rep.Cert.KeyType, rep.Cert.KeyBits)
	}
	wantCodes(t, rep, "weak_key")
	wantGrade(t, rep, "B")
}

// weakRSAPublicKey fabrique une clé publique RSA de 512 bits, que crypto/rsa
// refuse de générer et d'utiliser.
func weakRSAPublicKey(t testing.TB) *rsa.PublicKey {
	t.Helper()
	p, err := rand.Prime(rand.Reader, 256)
	if err != nil {
		t.Fatal(err)
	}
	q, err := rand.Prime(rand.Reader, 256)
	if err != nil {
		t.Fatal(err)
	}
	return &rsa.PublicKey{N: new(big.Int).Mul(p, q), E: 65537}
}

func TestWeakKeyRSA512(t *testing.T) {
	t.Parallel()
	// crypto/tls ne peut pas conclure avec une clé aussi courte : le
	// certificat est relu dans la réponse brute du serveur.
	cert := testCA.issue(t, spec{cn: "ancient", ips: loopback, pub: weakRSAPublicKey(t)})
	srv := &legacyServer{min: verTLS10, max: verTLS12, suites: []uint16{0x009C, 0x002F}, certs: cert.Certificate}
	ip, port := listen(t, srv.handle)
	rep := audit(t, ip, port, Options{})
	if rep.Error != "" {
		t.Fatalf("erreur : %s", rep.Error)
	}
	issue := wantIssue(t, rep, "weak_key", model.SeverityCritical)
	if bits := rep.Cert.KeyBits; issue.Detail != "RSA 512" && issue.Detail != "RSA 511" || bits < 511 || bits > 512 {
		t.Errorf("détail %q, taille %d", issue.Detail, bits)
	}
	if rep.NegotiatedVersion != "TLS 1.2" || rep.NegotiatedCipher != "TLS_RSA_WITH_AES_128_GCM_SHA256" {
		t.Errorf("négociation : %q %q", rep.NegotiatedVersion, rep.NegotiatedCipher)
	}
	if !rep.Trusted {
		t.Errorf("chaîne non validée : %s", rep.TrustError)
	}
	wantGrade(t, rep, "F")
}

func TestLongValidity(t *testing.T) {
	t.Parallel()
	now := time.Now()
	cert := testCA.issue(t, spec{cn: "device", ips: loopback, notBefore: now.Add(-day24), notAfter: now.Add(3649 * day24)})
	ip, port := serveTLS(t, modern(cert))
	rep := audit(t, ip, port, Options{})
	issue := wantIssue(t, rep, "long_validity", model.SeverityInfo)
	if issue.Detail != "3650" {
		t.Errorf("détail : %q", issue.Detail)
	}
	wantCodes(t, rep, "long_validity")
	wantGrade(t, rep, "A") // une information ne change pas la note

	// 398 jours : limite admise.
	cert = testCA.issue(t, spec{cn: "device", ips: loopback, notBefore: now.Add(-day24), notAfter: now.Add(397 * day24)})
	ip, port = serveTLS(t, modern(cert))
	wantCodes(t, audit(t, ip, port, Options{}))
}

func TestTLS10Only(t *testing.T) {
	t.Parallel()
	cert := testCA.issue(t, spec{cn: "old", ips: loopback, key: rsa2048()})
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10, MaxVersion: tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
	}
	ip, port := serveTLS(t, cfg)

	// Audit simple : tout est déduit de la version et de la suite négociées.
	rep := audit(t, ip, port, Options{})
	if rep.NegotiatedVersion != "TLS 1.0" || rep.NegotiatedCipher != "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" {
		t.Fatalf("négociation : %q %q (%s)", rep.NegotiatedVersion, rep.NegotiatedCipher, rep.Error)
	}
	wantIssue(t, rep, "tls10_enabled", model.SeverityWarning)
	if issue := wantIssue(t, rep, "no_tls12", model.SeverityCritical); issue.Detail != "TLS 1.0" {
		t.Errorf("détail : %q", issue.Detail)
	}
	wantIssue(t, rep, "legacy_cipher", model.SeverityInfo)
	wantCodes(t, rep, "tls10_enabled", "no_tls12", "legacy_cipher")
	if !slices.Equal(rep.WeakCiphers, []string{"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"}) {
		t.Errorf("suites faibles : %v", rep.WeakCiphers)
	}
	wantGrade(t, rep, "F")
	if rep.Issues[0].Code != "no_tls12" {
		t.Errorf("les constats critiques doivent venir en tête : %+v", rep.Issues)
	}

	// Audit approfondi : même verdict, versions détaillées.
	rep = audit(t, ip, port, Options{Deep: true})
	if !rep.Deep {
		t.Error("Deep non renseigné")
	}
	wantVersions(t, rep, "TLS 1.0")
	wantCodes(t, rep, "tls10_enabled", "no_tls12", "legacy_cipher")
}

func TestDeepVersions(t *testing.T) {
	t.Parallel()
	cert := testCA.issue(t, spec{cn: "device", ips: loopback})
	cases := []struct {
		name      string
		min, max  uint16
		supported []string
		codes     []string
	}{
		{"1.0-1.3", tls.VersionTLS10, tls.VersionTLS13, []string{"TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"}, []string{"tls10_enabled", "tls11_enabled", "legacy_cipher"}},
		{"1.1-1.2", tls.VersionTLS11, tls.VersionTLS12, []string{"TLS 1.1", "TLS 1.2"}, []string{"tls11_enabled", "no_tls13", "legacy_cipher"}},
		{"1.2", tls.VersionTLS12, tls.VersionTLS12, []string{"TLS 1.2"}, []string{"no_tls13", "legacy_cipher"}},
		{"1.2-1.3", tls.VersionTLS12, tls.VersionTLS13, []string{"TLS 1.2", "TLS 1.3"}, []string{"legacy_cipher"}},
		{"1.3", tls.VersionTLS13, tls.VersionTLS13, []string{"TLS 1.3"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ip, port := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: c.min, MaxVersion: c.max})
			rep := audit(t, ip, port, Options{Deep: true})
			if rep.Error != "" {
				t.Fatalf("erreur : %s", rep.Error)
			}
			wantVersions(t, rep, c.supported...)
			wantCodes(t, rep, c.codes...)
			if want := c.supported[len(c.supported)-1]; rep.NegotiatedVersion != want {
				t.Errorf("version négociée %q, attendu %q", rep.NegotiatedVersion, want)
			}
		})
	}
}

func TestNoTLS13Simple(t *testing.T) {
	t.Parallel()
	cert := testCA.issue(t, spec{cn: "device", ips: loopback})
	ip, port := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12})
	rep := audit(t, ip, port, Options{})
	// TLS 1.0 et 1.1 sont activés mais un audit simple ne peut pas le savoir.
	wantIssue(t, rep, "no_tls13", model.SeverityInfo)
	wantCodes(t, rep, "no_tls13")
	wantGrade(t, rep, "A")
}

func TestCipherIssuesSimple(t *testing.T) {
	t.Parallel()
	cert := testCA.issue(t, spec{cn: "device", ips: loopback, key: rsa2048()})
	cases := []struct {
		suite uint16
		codes []string
		grade string
	}{
		{tls.TLS_RSA_WITH_RC4_128_SHA, []string{"weak_cipher", "no_forward_secrecy", "no_tls13"}, "B"},
		{tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, []string{"weak_cipher", "no_tls13"}, "B"},
		{tls.TLS_RSA_WITH_AES_256_CBC_SHA, []string{"legacy_cipher", "no_forward_secrecy", "no_tls13"}, "A"},
		{tls.TLS_RSA_WITH_AES_128_GCM_SHA256, []string{"no_forward_secrecy", "no_tls13"}, "A"},
		{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, []string{"no_tls13"}, "A"},
		{tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, []string{"no_tls13"}, "A"},
	}
	for _, c := range cases {
		name := tls.CipherSuiteName(c.suite)
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ip, port := serveTLS(t, &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
				CipherSuites: []uint16{c.suite},
			})
			rep := audit(t, ip, port, Options{})
			if rep.NegotiatedCipher != name {
				t.Fatalf("suite négociée %q (%s)", rep.NegotiatedCipher, rep.Error)
			}
			wantCodes(t, rep, c.codes...)
			wantGrade(t, rep, c.grade)
			for _, code := range []string{"weak_cipher", "legacy_cipher", "no_forward_secrecy"} {
				if issue := findIssue(rep, code); issue != nil && issue.Detail != name {
					t.Errorf("%s : détail %q", code, issue.Detail)
				}
			}
		})
	}
}

func TestDeepWeakCiphers(t *testing.T) {
	t.Parallel()
	cert := testCA.issue(t, spec{cn: "device", ips: loopback, key: rsa2048()})
	ip, port := serveTLS(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
			tls.TLS_RSA_WITH_RC4_128_SHA,
			tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,
		},
	})
	rep := audit(t, ip, port, Options{Deep: true})
	if rep.NegotiatedCipher != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" {
		t.Fatalf("suite négociée %q (%s)", rep.NegotiatedCipher, rep.Error)
	}
	wantVersions(t, rep, "TLS 1.2")
	weak := wantIssue(t, rep, "weak_cipher", model.SeverityWarning)
	legacy := wantIssue(t, rep, "legacy_cipher", model.SeverityInfo)
	wantCodes(t, rep, "weak_cipher", "legacy_cipher", "no_tls13")
	for _, name := range []string{"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_RC4_128_SHA", "TLS_ECDHE_RSA_WITH_RC4_128_SHA"} {
		if !strings.Contains(weak.Detail, name) {
			t.Errorf("weak_cipher sans %s : %q", name, weak.Detail)
		}
	}
	for _, name := range []string{"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA"} {
		if !strings.Contains(legacy.Detail, name) {
			t.Errorf("legacy_cipher sans %s : %q", name, legacy.Detail)
		}
	}
	if len(rep.WeakCiphers) != 5 {
		t.Fatalf("suites faibles : %v", rep.WeakCiphers)
	}
	// Les pires d'abord : RC4 et 3DES avant les suites CBC.
	for i, name := range rep.WeakCiphers {
		if isLegacy := cipherClass(name) == classLegacy; isLegacy != (i >= 3) {
			t.Errorf("ordre des suites faibles : %v", rep.WeakCiphers)
		}
	}
	wantGrade(t, rep, "B")
}

func TestGrade(t *testing.T) {
	t.Parallel()
	mk := func(severities ...string) []model.TLSIssue {
		var out []model.TLSIssue
		for _, s := range severities {
			out = append(out, model.TLSIssue{Severity: s})
		}
		return out
	}
	w, i, c := model.SeverityWarning, model.SeverityInfo, model.SeverityCritical
	cases := []struct {
		issues []model.TLSIssue
		want   string
	}{
		{nil, "A"},
		{mk(i, i, i), "A"},
		{mk(w), "B"},
		{mk(w, i, w), "C"},
		{mk(w, w, w), "D"},
		{mk(w, w, w, w), "E"},
		{mk(w, w, w, w, w, w), "E"},
		{mk(i, c), "F"},
		{mk(w, w, c, w), "F"},
	}
	for _, tc := range cases {
		if got := grade(tc.issues); got != tc.want {
			t.Errorf("%v : %q, attendu %q", tc.issues, got, tc.want)
		}
	}
}

func TestMultipleWarnings(t *testing.T) {
	t.Parallel()
	// Auto-signé, bientôt expiré, clé de 1024 bits, TLS 1.0 et 1.1 activés.
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := selfSign(t, spec{cn: "cam", ips: loopback, key: key, notBefore: now.Add(-300 * day24), notAfter: now.Add(3 * day24)})
	ip, port := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12})
	rep := audit(t, ip, port, Options{Deep: true})
	wantCodes(t, rep, "self_signed", "cert_expiring_soon", "weak_key", "tls10_enabled", "tls11_enabled", "no_tls13", "legacy_cipher")
	wantGrade(t, rep, "E")
	// Avertissements avant les informations.
	seenInfo := false
	for _, issue := range rep.Issues {
		if issue.Severity == model.SeverityInfo {
			seenInfo = true
		} else if seenInfo {
			t.Errorf("constats mal triés : %+v", rep.Issues)
			break
		}
	}
}

func TestMatchName(t *testing.T) {
	t.Parallel()
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"nas.lan", "NAS.lan", true},
		{"nas.lan.", "nas.lan", true},
		{"nas.lan", "nas", false},
		{"*.lan", "nas.lan", true},
		{"*.lan", "a.b.lan", false},
		{"*.lan", "lan", false},
		{"192.168.1.1", "192.168.1.1", true},
		{"192.168.1.1", "192.168.1.2", false},
		{"*.168.1.1", "192.168.1.1", false},
		{"::1", "0:0:0:0:0:0:0:1", true},
		{"", "nas", false},
		{"nas", "", false},
	}
	for _, c := range cases {
		if got := matchName(c.pattern, c.host); got != c.want {
			t.Errorf("matchName(%q, %q) = %v", c.pattern, c.host, got)
		}
	}
}

func TestPorts(t *testing.T) {
	t.Parallel()
	for port, want := range map[int]string{21: "ftp", 25: "smtp", 587: "smtp", 110: "pop3", 143: "imap", 389: "ldap", 3389: "rdp", 5432: "postgres", 443: "", 993: "", 80: ""} {
		if got := StartTLSFor(port); got != want {
			t.Errorf("StartTLSFor(%d) = %q, attendu %q", port, got, want)
		}
	}
	for port, want := range map[int]bool{443: true, 8443: true, 993: true, 25: true, 3389: true, 636: true, 80: false, 22: false, 21: false, 389: false} {
		if got := LikelyTLS(port); got != want {
			t.Errorf("LikelyTLS(%d) = %v", port, got)
		}
	}
}

func TestConnectFailed(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	for _, deep := range []bool{false, true} {
		rep := audit(t, "127.0.0.1", port, Options{Deep: deep, Timeout: time.Second})
		if !strings.HasPrefix(rep.Error, ErrConnect+": ") {
			t.Errorf("erreur : %q", rep.Error)
		}
		if rep.Grade != "" || len(rep.Issues) != 0 || rep.Cert != nil || len(rep.Versions) != 0 {
			t.Errorf("rapport vide attendu : %+v", rep)
		}
	}
}

func TestNotTLS(t *testing.T) {
	t.Parallel()
	replies := map[string][]byte{
		"http":      []byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"),
		"ssh":       []byte("SSH-2.0-OpenSSH_9.6\r\n"),
		"fermeture": nil,
		"binaire":   {0x16, 0x03, 0x03, 0xff, 0xff, 0x01, 0x02},
		"vide":      {0x16, 0x03, 0x03, 0x00, 0x00},
		"alerte":    {0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28},
	}
	for name, reply := range replies {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ip, port := listen(t, func(conn net.Conn) {
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf)
				_, _ = conn.Write(reply)
			})
			for _, deep := range []bool{false, true} {
				start := time.Now()
				rep := audit(t, ip, port, Options{Deep: deep, Timeout: time.Second})
				if !strings.HasPrefix(rep.Error, ErrHandshake+": ") {
					t.Errorf("erreur : %q", rep.Error)
				}
				if rep.Grade != "" || len(rep.Issues) != 0 || rep.Cert != nil {
					t.Errorf("rapport vide attendu : %+v", rep)
				}
				if d := time.Since(start); d > 8*time.Second {
					t.Errorf("audit trop long : %v", d)
				}
			}
		})
	}
}

func TestSilentServer(t *testing.T) {
	t.Parallel()
	ip, port := listen(t, func(conn net.Conn) {
		buf := make([]byte, 4096)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	})
	// Serveur muet : deux délais au plus, même en audit approfondi.
	start := time.Now()
	rep := audit(t, ip, port, Options{Deep: true, Timeout: 400 * time.Millisecond})
	if !strings.HasPrefix(rep.Error, ErrHandshake+": ") {
		t.Errorf("erreur : %q", rep.Error)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("audit trop long sur un serveur muet : %v", d)
	}
	if len(rep.Versions) != 0 || rep.Deep {
		t.Errorf("l'audit approfondi n'aurait pas dû être tenté : %+v", rep)
	}
}

func TestContextCancel(t *testing.T) {
	t.Parallel()
	ip, port := listen(t, func(conn net.Conn) {
		buf := make([]byte, 4096)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	})
	for _, deep := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(150*time.Millisecond, cancel)
		start := time.Now()
		rep := Audit(ctx, ip, port, Options{Deep: deep, Timeout: 10 * time.Second})
		cancel()
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("l'annulation n'a pas interrompu l'audit : %v", d)
		}
		if rep == nil || rep.Error == "" {
			t.Errorf("erreur attendue : %+v", rep)
		}
	}

	// Contexte déjà annulé.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if rep := Audit(ctx, ip, port, Options{Deep: true}); rep == nil || !strings.HasPrefix(rep.Error, ErrConnect) {
		t.Errorf("rapport : %+v", rep)
	}
}

func TestDefaultTimeout(t *testing.T) {
	t.Parallel()
	cert := testCA.issue(t, spec{cn: "device", ips: loopback})
	ip, port := serveTLS(t, modern(cert))
	rep := Audit(context.Background(), ip, port, Options{}) // délai par défaut
	if rep.Error != "" || rep.Cert == nil {
		t.Errorf("rapport : %+v", rep)
	}
}

func TestDaysLeft(t *testing.T) {
	t.Parallel()
	now := time.Now()
	cases := []struct {
		delta time.Duration
		want  int
	}{
		{10*day24 + time.Hour, 10},
		{23 * time.Hour, 0},
		{-time.Hour, -1},
		{-10*day24 - time.Second, -10},
		{-400 * day24, -400},
	}
	for _, c := range cases {
		if got := daysLeft(now.Add(c.delta), now); got != c.want {
			t.Errorf("daysLeft(%v) = %d, attendu %d", c.delta, got, c.want)
		}
	}
}

func TestForPort(t *testing.T) {
	t.Parallel()
	starttls := map[string]string{"starttls": "true"}
	cases := []struct {
		port     model.Port
		startTLS string
		ok       bool
	}{
		{model.Port{Number: 443, Proto: "tcp", Service: "https", TLS: true}, "", true},
		{model.Port{Number: 9999, Service: "https", TLS: true}, "", true},
		{model.Port{Number: 80, Proto: "tcp", Service: "http"}, "", false},
		{model.Port{Number: 25, Proto: "tcp", Service: "smtp", TLS: true, Extra: starttls}, "smtp", true},
		{model.Port{Number: 2526, Proto: "tcp", Service: "smtp", TLS: true, Extra: starttls}, "smtp", true},
		{model.Port{Number: 25, Proto: "tcp", Service: "smtp"}, "", false},
		{model.Port{Number: 465, Proto: "tcp", Service: "smtps", TLS: true}, "", true},
		{model.Port{Number: 143, Proto: "tcp", Service: "imap", TLS: true, Extra: starttls}, "imap", true},
		{model.Port{Number: 110, Proto: "tcp", Service: "pop3", TLS: true, Extra: starttls}, "pop3", true},
		{model.Port{Number: 21, Proto: "tcp", Service: "ftp", TLS: true, Extra: starttls}, "ftp", true},
		{model.Port{Number: 21, Proto: "tcp", Service: "ftp"}, "", false},
		{model.Port{Number: 389, Proto: "tcp", Service: "ldap", TLS: true, Extra: starttls}, "ldap", true},
		{model.Port{Number: 636, Proto: "tcp", Service: "ldaps", TLS: true}, "", true},
		{model.Port{Number: 3389, Proto: "tcp", Service: "rdp", TLS: true}, "rdp", true},
		{model.Port{Number: 33890, Proto: "tcp", Service: "rdp", TLS: true}, "rdp", true},
		{model.Port{Number: 3389, Proto: "tcp", Service: "rdp"}, "", false}, // chiffrement RDP historique seul
		// Port TLS usuel où l'identification n'a rien lu.
		{model.Port{Number: 443, Proto: "tcp", Service: "https"}, "", true},
		{model.Port{Number: 8443, Proto: "tcp"}, "", true},
		{model.Port{Number: 443, Proto: "tcp", Service: "http", HTTP: &model.HTTPInfo{Status: 200}}, "", false},
		{model.Port{Number: 993, Proto: "tcp", Service: "imap", Banner: "* OK ready"}, "", false},
		{model.Port{Number: 443, Proto: "udp", Service: "https", TLS: true}, "", false},
		{model.Port{Number: 22, Proto: "tcp", Service: "ssh", Banner: "SSH-2.0-OpenSSH_9.6"}, "", false},
	}
	for _, c := range cases {
		startTLS, ok := ForPort(c.port)
		if startTLS != c.startTLS || ok != c.ok {
			t.Errorf("ForPort(%d %s tls=%v) = %q, %v ; attendu %q, %v", c.port.Number, c.port.Service, c.port.TLS, startTLS, ok, c.startTLS, c.ok)
		}
	}
}
