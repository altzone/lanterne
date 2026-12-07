package tlsaudit

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// Seuils d'appréciation du certificat.
const (
	expiringSoonDays = 30  // expiration proche
	maxValidityDays  = 398 // durée maximale admise par les navigateurs
)

// Raisons placées dans TLSReport.TrustError (codes stables, éventuellement
// suivis de « : détail »).
const (
	trustSelfSigned       = "self_signed"
	trustUnknownAuthority = "unknown_authority"
	trustExpired          = "expired"
	trustNotYetValid      = "not_yet_valid"
	trustWeakSignature    = "weak_signature"
	trustNoRoots          = "no_system_roots"
	trustInvalid          = "invalid"
)

// certificates analyse le certificat feuille et la chaîne présentée :
// description, validation par le magasin de racines, correspondance des noms,
// puis constats.
func (a *auditor) certificates(rep *model.TLSReport, certs []*x509.Certificate) {
	leaf := certs[0]
	info := certInfo(leaf, a.now)
	rep.Cert = &info
	rep.Chain = nil
	for _, c := range certs[1:] {
		rep.Chain = append(rep.Chain, certInfo(c, a.now))
	}

	// Validité dans le temps.
	switch {
	case info.Expired:
		addIssue(rep, model.SeverityCritical, "cert_expired", day(leaf.NotAfter))
	case info.NotYet:
		addIssue(rep, model.SeverityCritical, "cert_not_yet_valid", day(leaf.NotBefore))
	case info.DaysLeft <= expiringSoonDays:
		addIssue(rep, model.SeverityWarning, "cert_expiring_soon", day(leaf.NotAfter))
	}

	// Chaîne de confiance.
	trusted, reason, dateOnly := a.verify(leaf, certs[1:])
	rep.Trusted = trusted
	rep.TrustError = ""
	if !trusted {
		switch {
		case info.SelfSigned:
			rep.TrustError = trustSelfSigned
			addIssue(rep, model.SeverityWarning, "self_signed", leaf.Subject.CommonName)
		case dateOnly:
			// Seule la date pose problème : déjà signalé ci-dessus.
			rep.TrustError = reason
		default:
			rep.TrustError = reason
			detail := reason
			if reason == trustUnknownAuthority && leaf.Issuer.CommonName != "" {
				detail = leaf.Issuer.CommonName
				rep.TrustError = reason + ": " + leaf.Issuer.CommonName
			}
			addIssue(rep, model.SeverityWarning, "untrusted_chain", detail)
		}
	}

	// Noms : un nom qui ne correspond pas n'a d'importance réelle que si la
	// chaîne est par ailleurs digne de confiance.
	nameSeverity := model.SeverityInfo
	if trusted {
		nameSeverity = model.SeverityWarning
	}
	rep.NamesTested = a.namesToTest()
	rep.HostnameOK = false
	for _, name := range rep.NamesTested {
		if certMatches(leaf, name) {
			rep.HostnameOK = true
			break
		}
	}
	if !rep.HostnameOK {
		addIssue(rep, nameSeverity, "hostname_mismatch", strings.Join(certNames(leaf, 5), ", "))
	}
	if len(info.SANs) == 0 {
		// Les clients modernes ignorent le Common Name.
		addIssue(rep, nameSeverity, "no_san", leaf.Subject.CommonName)
	}

	// Signature : feuille, puis intermédiaires (la signature d'une racine
	// auto-signée ne protège rien et n'est pas jugée).
	if sev := signatureSeverity(leaf.SignatureAlgorithm); sev != "" {
		addIssue(rep, sev, "weak_signature", info.SigAlg)
	}
	for i, c := range certs[1:] {
		if rep.Chain[i].SelfSigned {
			continue
		}
		if sev := signatureSeverity(c.SignatureAlgorithm); sev != "" {
			addIssue(rep, sev, "weak_signature", rep.Chain[i].SigAlg+": "+c.Subject.CommonName)
		}
	}

	// Clé publique.
	if sev := keySeverity(info.KeyType, info.KeyBits); sev != "" {
		addIssue(rep, sev, "weak_key", info.KeyType+" "+strconv.Itoa(info.KeyBits))
	}

	// Durée de validité.
	if days := int(leaf.NotAfter.Sub(leaf.NotBefore).Hours() / 24); days > maxValidityDays {
		addIssue(rep, model.SeverityInfo, "long_validity", strconv.Itoa(days))
	}
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02") }

// certInfo décrit un certificat.
func certInfo(c *x509.Certificate, now time.Time) model.CertInfo {
	sum256 := sha256.Sum256(c.Raw)
	sum1 := sha1.Sum(c.Raw) //nolint:gosec // empreinte d'affichage, pas un usage cryptographique
	info := model.CertInfo{
		Subject:    c.Subject.String(),
		CommonName: c.Subject.CommonName,
		Issuer:     c.Issuer.String(),
		IssuerCN:   c.Issuer.CommonName,
		NotBefore:  c.NotBefore,
		NotAfter:   c.NotAfter,
		DaysLeft:   daysLeft(c.NotAfter, now),
		Expired:    now.After(c.NotAfter),
		NotYet:     now.Before(c.NotBefore),
		SelfSigned: selfSigned(c),
		IsCA:       c.BasicConstraintsValid && c.IsCA,
		SigAlg:     c.SignatureAlgorithm.String(),
		SHA256:     hex.EncodeToString(sum256[:]),
		SHA1:       hex.EncodeToString(sum1[:]),
	}
	if c.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		info.SigAlg = "unknown"
	}
	if c.SerialNumber != nil {
		info.Serial = strings.ToUpper(c.SerialNumber.Text(16))
	}
	info.SANs = append(info.SANs, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		info.SANs = append(info.SANs, ip.String())
	}
	info.KeyType, info.KeyBits = keyInfo(c.PublicKey)
	return info
}

// daysLeft compte les jours entiers avant l'expiration ; après, les jours
// entiers écoulés, en négatif (au moins -1).
func daysLeft(notAfter, now time.Time) int {
	days := int(math.Floor(math.Abs(notAfter.Sub(now).Hours()) / 24))
	if now.After(notAfter) {
		return -max(days, 1)
	}
	return days
}

// keyInfo retourne le type et la taille de la clé publique.
func keyInfo(pub any) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k.N == nil {
			return "RSA", 0
		}
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		if k.Curve == nil {
			return "ECDSA", 0
		}
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	case *dsa.PublicKey:
		if k.P == nil {
			return "DSA", 0
		}
		return "DSA", k.P.BitLen()
	}
	return "", 0
}

// keySeverity juge la robustesse d'une clé ("" si correcte).
func keySeverity(keyType string, bits int) string {
	switch keyType {
	case "RSA":
		switch {
		case bits == 0:
			return ""
		case bits < 1024:
			return model.SeverityCritical
		case bits < 2048:
			return model.SeverityWarning
		}
	case "ECDSA":
		if bits > 0 && bits < 224 {
			return model.SeverityCritical
		}
	case "DSA":
		if bits > 0 && bits < 1024 {
			return model.SeverityCritical
		}
		return model.SeverityWarning // DSA n'est plus accepté par les clients modernes
	}
	return ""
}

// signatureSeverity juge l'algorithme de signature ("" si correct).
func signatureSeverity(alg x509.SignatureAlgorithm) string {
	switch alg {
	case x509.MD2WithRSA, x509.MD5WithRSA:
		return model.SeverityCritical
	case x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return model.SeverityWarning
	}
	return ""
}

// selfSigned indique si le certificat est signé par sa propre clé.
func selfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawSubject, c.RawIssuer) {
		return false
	}
	err := c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature)
	if err == nil {
		return true
	}
	// Algorithme que crypto/x509 refuse de vérifier (MD5, SHA-1...) ou ne
	// connaît pas : sujet et émetteur identiques suffisent.
	var insecure x509.InsecureAlgorithmError
	if errors.As(err, &insecure) || errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return true
	}
	// Une clé trop courte fait aussi échouer la vérification sans rien dire
	// de la signature elle-même.
	if _, bits := keyInfo(c.PublicKey); bits > 0 && bits < 1024 {
		return true
	}
	return false
}

// verify valide la chaîne auprès du magasin de racines. dateOnly indique que
// la chaîne serait valide si le certificat était dans sa période de validité.
func (a *auditor) verify(leaf *x509.Certificate, chain []*x509.Certificate) (trusted bool, reason string, dateOnly bool) {
	inters := x509.NewCertPool()
	for _, c := range chain {
		inters.AddCert(c)
	}
	opts := x509.VerifyOptions{
		Roots:         rootsOverride, // nil : magasin du système
		Intermediates: inters,
		CurrentTime:   a.now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	_, err := leaf.Verify(opts)
	if err == nil {
		return true, "", false
	}
	var inv x509.CertificateInvalidError
	if errors.As(err, &inv) && inv.Reason == x509.Expired {
		// Rejoue la validation à une date où la feuille est valide, pour
		// distinguer « seulement périmé » de « périmé et non reconnu ».
		at, dateReason := a.now, trustExpired
		switch {
		case a.now.After(leaf.NotAfter):
			at = leaf.NotAfter.Add(-time.Minute)
		case a.now.Before(leaf.NotBefore):
			at, dateReason = leaf.NotBefore.Add(time.Minute), trustNotYetValid
		}
		opts.CurrentTime = at
		_, err2 := leaf.Verify(opts)
		if err2 == nil {
			return false, dateReason, true
		}
		if !(errors.As(err2, &inv) && inv.Reason == x509.Expired) {
			err = err2
		}
	}
	return false, trustReason(err), false
}

// trustReason traduit une erreur de validation en code stable.
func trustReason(err error) string {
	var (
		unknown  x509.UnknownAuthorityError
		inv      x509.CertificateInvalidError
		insecure x509.InsecureAlgorithmError
		roots    x509.SystemRootsError
	)
	switch {
	case errors.As(err, &unknown):
		return trustUnknownAuthority
	case errors.As(err, &insecure):
		return trustWeakSignature
	case errors.As(err, &roots):
		return trustNoRoots
	case errors.As(err, &inv):
		if inv.Reason == x509.Expired {
			return trustExpired
		}
	}
	return trustInvalid + ": " + shortError(err)
}

// namesToTest : noms fournis, SNI, puis l'adresse elle-même, sans doublon.
func (a *auditor) namesToTest() []string {
	var names []string
	seen := map[string]bool{}
	add := func(name string) {
		name = strings.TrimSuffix(strings.TrimSpace(name), ".")
		key := strings.ToLower(name)
		if name == "" || seen[key] {
			return
		}
		seen[key] = true
		names = append(names, name)
	}
	for _, n := range a.opts.Names {
		add(n)
	}
	add(a.opts.ServerName)
	add(a.ip)
	return names
}

// certMatches indique si le certificat couvre le nom (ou l'adresse) donné.
// Sans extension SAN, on retombe sur le Common Name comme le faisaient les
// anciens clients : l'absence de SAN est signalée à part.
func certMatches(c *x509.Certificate, name string) bool {
	if c.VerifyHostname(name) == nil {
		return true
	}
	if len(c.DNSNames) > 0 || len(c.IPAddresses) > 0 {
		return false
	}
	return matchName(c.Subject.CommonName, name)
}

// matchName compare un nom de certificat (joker « *. » admis sur le premier
// label) à un nom d'hôte.
func matchName(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if pattern == "" || host == "" {
		return false
	}
	if pattern == host {
		return true
	}
	if pi, hi := net.ParseIP(pattern), net.ParseIP(host); pi != nil && hi != nil {
		return pi.Equal(hi)
	}
	if rest, ok := strings.CutPrefix(pattern, "*."); ok && net.ParseIP(host) == nil {
		i := strings.IndexByte(host, '.')
		return i > 0 && host[i+1:] == rest
	}
	return false
}

// certNames liste les noms portés par le certificat (SAN, sinon Common Name).
func certNames(c *x509.Certificate, max int) []string {
	names := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) == 0 && c.Subject.CommonName != "" {
		names = append(names, c.Subject.CommonName)
	}
	if len(names) > max {
		names = append(names[:max:max], "…")
	}
	return names
}
