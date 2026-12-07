package tlsaudit

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// Versions de protocole (numéros du champ version des messages).
const (
	verSSL2  = 0x0002
	verSSL3  = 0x0300
	verTLS10 = 0x0301
	verTLS11 = 0x0302
	verTLS12 = 0x0303
	verTLS13 = 0x0304
)

// versionName retourne le nom d'usage d'une version de protocole.
func versionName(v uint16) string {
	switch v {
	case verSSL2:
		return "SSL 2.0"
	case verSSL3:
		return "SSL 3.0"
	case verTLS10:
		return "TLS 1.0"
	case verTLS11:
		return "TLS 1.1"
	case verTLS12:
		return "TLS 1.2"
	case verTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04X", v)
}

// Familles de suites faibles.
const (
	classInsecure = iota // NULL, EXPORT, anonymes, DES simple : aucune sécurité réelle
	classWeak            // RC4, 3DES : cassées ou dépréciées
	classLegacy          // CBC avec MAC SHA-1 : héritées, à éviter
)

// suite décrit une suite de chiffrement par son identifiant IANA.
type suite struct {
	id    uint16
	name  string
	class int
}

// weakSuites : suites faibles testées une à une en audit approfondi.
var weakSuites = []suite{
	// Sans chiffrement.
	{0x0001, "TLS_RSA_WITH_NULL_MD5", classInsecure},
	{0x0002, "TLS_RSA_WITH_NULL_SHA", classInsecure},
	{0x003B, "TLS_RSA_WITH_NULL_SHA256", classInsecure},
	{0xC006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA", classInsecure},
	{0xC010, "TLS_ECDHE_RSA_WITH_NULL_SHA", classInsecure},
	// EXPORT (40 ou 56 bits).
	{0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5", classInsecure},
	{0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5", classInsecure},
	{0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", classInsecure},
	{0x0011, "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA", classInsecure},
	{0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", classInsecure},
	{0x0062, "TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA", classInsecure},
	{0x0064, "TLS_RSA_EXPORT1024_WITH_RC4_56_SHA", classInsecure},
	// Anonymes (sans authentification du serveur).
	{0x0017, "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5", classInsecure},
	{0x0018, "TLS_DH_anon_WITH_RC4_128_MD5", classInsecure},
	{0x0019, "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA", classInsecure},
	{0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA", classInsecure},
	{0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA", classInsecure},
	{0x003A, "TLS_DH_anon_WITH_AES_256_CBC_SHA", classInsecure},
	{0x006C, "TLS_DH_anon_WITH_AES_128_CBC_SHA256", classInsecure},
	{0x006D, "TLS_DH_anon_WITH_AES_256_CBC_SHA256", classInsecure},
	{0x00A6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256", classInsecure},
	{0x00A7, "TLS_DH_anon_WITH_AES_256_GCM_SHA384", classInsecure},
	{0xC016, "TLS_ECDH_anon_WITH_RC4_128_SHA", classInsecure},
	{0xC017, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA", classInsecure},
	{0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA", classInsecure},
	{0xC019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA", classInsecure},
	// DES simple (56 bits).
	{0x0009, "TLS_RSA_WITH_DES_CBC_SHA", classInsecure},
	{0x0012, "TLS_DHE_DSS_WITH_DES_CBC_SHA", classInsecure},
	{0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA", classInsecure},
	// RC4.
	{0x0004, "TLS_RSA_WITH_RC4_128_MD5", classWeak},
	{0x0005, "TLS_RSA_WITH_RC4_128_SHA", classWeak},
	{0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", classWeak},
	{0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA", classWeak},
	// 3DES.
	{0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", classWeak},
	{0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", classWeak},
	{0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", classWeak},
	{0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", classWeak},
	{0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", classWeak},
	// CBC avec MAC SHA-1.
	{0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA", classLegacy},
	{0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", classLegacy},
	{0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", classLegacy},
	{0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", classLegacy},
	{0x0032, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", classLegacy},
	{0x0038, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA", classLegacy},
	{0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", classLegacy},
	{0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", classLegacy},
	{0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", classLegacy},
	{0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", classLegacy},
	{0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", classLegacy},
	{0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", classLegacy},
	{0x0045, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA", classLegacy},
	{0x0088, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA", classLegacy},
}

// strongSuites : suites modernes que crypto/tls ne négocie pas toutes (DHE,
// CCM...). Elles complètent la liste des tests de version « à la main ».
var strongSuites = []suite{
	{0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", -1},
	{0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", -1},
	{0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", -1},
	{0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", -1},
	{0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", -1},
	{0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", -1},
	{0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", -1},
	{0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", -1},
	{0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", -1},
	{0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256", -1},
	{0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384", -1},
	{0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", -1},
	{0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", -1},
	{0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", -1},
	{0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", -1},
	{0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256", -1},
	{0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256", -1},
	{0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", -1},
	{0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", -1},
	{0x0096, "TLS_RSA_WITH_SEED_CBC_SHA", -1},
	{0x0007, "TLS_RSA_WITH_IDEA_CBC_SHA", -1},
}

var (
	suiteNames       = map[uint16]string{}
	suiteClassByName = map[string]int{}
	// broadSuites : tout ce qu'un serveur TLS <= 1.2 est susceptible
	// d'accepter, pour les tests de version : suites modernes d'abord, puis
	// héritées, faibles, et enfin sans sécurité.
	broadSuites []uint16
)

func init() {
	for _, s := range strongSuites {
		suiteNames[s.id] = s.name
		broadSuites = append(broadSuites, s.id)
	}
	for _, class := range []int{classLegacy, classWeak, classInsecure} {
		for _, s := range weakSuites {
			if s.class == class {
				broadSuites = append(broadSuites, s.id)
			}
		}
	}
	for _, s := range weakSuites {
		suiteNames[s.id] = s.name
		suiteClassByName[s.name] = s.class
	}
}

// suiteName retourne le nom IANA d'une suite.
func suiteName(id uint16) string {
	if name, ok := suiteNames[id]; ok {
		return name
	}
	return tls.CipherSuiteName(id) // suites TLS 1.3 et repli hexadécimal
}

func suitesOfClass(class int) []uint16 {
	var ids []uint16
	for _, s := range weakSuites {
		if s.class == class {
			ids = append(ids, s.id)
		}
	}
	return ids
}

// rawResult est ce que le serveur a répondu à un ClientHello fait main.
type rawResult struct {
	connected bool // la connexion (et le préambule STARTTLS) a abouti
	ok        bool // un ServerHello a été reçu
	timedOut  bool // le serveur n'a rien répondu dans le délai
	version   uint16
	suite     uint16
	certs     [][]byte // certificats DER, si demandés et présentés
}

// clientHello construit un enregistrement ClientHello SSL 3.0 à TLS 1.2.
func clientHello(version uint16, suites []uint16, sni string) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint16(body, version)
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	body = append(body, random...)
	body = append(body, 0) // pas d'identifiant de session

	// TLS_EMPTY_RENEGOTIATION_INFO_SCSV : équivalent, sans extension, de
	// l'extension renegotiation_info (certains serveurs l'exigent).
	list := append(append([]uint16{}, suites...), 0x00FF)
	body = binary.BigEndian.AppendUint16(body, uint16(2*len(list)))
	for _, s := range list {
		body = binary.BigEndian.AppendUint16(body, s)
	}
	body = append(body, 1, 0) // compression : aucune

	if version > verSSL3 {
		// SSL 3.0 n'a pas d'extensions ; un serveur de cette époque peut
		// rejeter un message qui en contient.
		var ext []byte
		add := func(typ uint16, data []byte) {
			ext = binary.BigEndian.AppendUint16(ext, typ)
			ext = binary.BigEndian.AppendUint16(ext, uint16(len(data)))
			ext = append(ext, data...)
		}
		if sni != "" {
			name := []byte(sni)
			entry := append([]byte{0}, byte(len(name)>>8), byte(len(name)))
			entry = append(entry, name...)
			add(0x0000, append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...))
		}
		// supported_groups : x25519, P-256, P-384, P-521, ffdhe2048.
		add(0x000a, []byte{0, 10, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19, 0x01, 0x00})
		add(0x000b, []byte{1, 0}) // ec_point_formats : non compressé
		if version >= verTLS12 {
			// signature_algorithms, y compris SHA-1 et MD5 pour ne pas faire
			// échouer la négociation avec un serveur ancien.
			algs := []uint16{0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0402, 0x0203, 0x0201, 0x0202, 0x0101}
			data := binary.BigEndian.AppendUint16(nil, uint16(2*len(algs)))
			for _, alg := range algs {
				data = binary.BigEndian.AppendUint16(data, alg)
			}
			add(0x000d, data)
		}
		body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
		body = append(body, ext...)
	}

	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)

	// Version de la couche d'enregistrement : au plus TLS 1.0, comme le font
	// les clients réels, pour rester lisible par les piles anciennes.
	recVersion := version
	if recVersion > verTLS10 {
		recVersion = verTLS10
	}
	rec := []byte{0x16, byte(recVersion >> 8), byte(recVersion), byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

// rawHello envoie un ClientHello fait main et lit la réponse : ServerHello
// (version et suite retenues) et, si wantCerts, le message Certificate.
func (a *auditor) rawHello(version uint16, suites []uint16, wantCerts bool) rawResult {
	var res rawResult
	if len(suites) == 0 || a.ctx.Err() != nil {
		return res
	}
	conn, err := a.dial()
	if err != nil {
		return res
	}
	defer conn.Close()
	res.connected = true
	if _, err := conn.Write(clientHello(version, suites, a.sni)); err != nil {
		return res
	}
	readServerFlight(conn, a.opts.Timeout, wantCerts, &res)
	return res
}

// readServerFlight lit les enregistrements du serveur jusqu'au ServerHello
// (et au Certificate si demandé), une alerte, ou la limite de taille.
func readServerFlight(conn net.Conn, timeout time.Duration, wantCerts bool, res *rawResult) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	var hs []byte // messages de poignée de main réassemblés
	total := 0
	for records := 0; records < 64 && total < 256<<10; records++ {
		hdr := make([]byte, 5)
		if err := readFull(conn, hdr); err != nil {
			res.timedOut = records == 0 && isTimeout(err)
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if hdr[1] != 0x03 || n == 0 || n > 16384+2048 {
			return // pas un enregistrement TLS
		}
		payload := make([]byte, n)
		if readFull(conn, payload) != nil {
			return
		}
		total += n
		if hdr[0] != 0x16 {
			return // alerte ou autre : le serveur refuse
		}
		hs = append(hs, payload...)

		// Dépile les messages complets.
		for len(hs) >= 4 {
			msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if msgLen > 128<<10 {
				return
			}
			if len(hs) < 4+msgLen {
				break
			}
			typ, msg := hs[0], hs[4:4+msgLen]
			hs = hs[4+msgLen:]
			switch typ {
			case 0x02: // ServerHello
				if res.ok || !parseServerHello(msg, res) {
					return
				}
				if !wantCerts {
					return
				}
			case 0x0b: // Certificate
				if res.ok {
					res.certs = parseCertificateMsg(msg)
				}
				return
			case 0x0c, 0x0d, 0x0e:
				// ServerKeyExchange, CertificateRequest ou ServerHelloDone
				// sans Certificate préalable : suite anonyme, rien de plus à
				// attendre.
				return
			}
		}
	}
}

// isTimeout indique si l'erreur est un dépassement de délai réseau.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// parseServerHello lit la version et la suite retenues par le serveur.
func parseServerHello(msg []byte, res *rawResult) bool {
	// version(2) aléa(32) longueur de session(1) session suite(2) compression(1)
	if len(msg) < 35 {
		return false
	}
	version := binary.BigEndian.Uint16(msg)
	sidLen := int(msg[34])
	if len(msg) < 35+sidLen+3 {
		return false
	}
	if version < verSSL3 || version > verTLS12 {
		return false
	}
	res.ok = true
	res.version = version
	res.suite = binary.BigEndian.Uint16(msg[35+sidLen:])
	return true
}

// parseCertificateMsg extrait les certificats DER d'un message Certificate
// (TLS <= 1.2).
func parseCertificateMsg(msg []byte) [][]byte {
	if len(msg) < 3 {
		return nil
	}
	total := int(msg[0])<<16 | int(msg[1])<<8 | int(msg[2])
	msg = msg[3:]
	if total > len(msg) {
		total = len(msg)
	}
	msg = msg[:total]
	var certs [][]byte
	for len(msg) >= 3 && len(certs) < 16 {
		n := int(msg[0])<<16 | int(msg[1])<<8 | int(msg[2])
		msg = msg[3:]
		if n == 0 || n > len(msg) {
			break
		}
		certs = append(certs, msg[:n])
		msg = msg[n:]
	}
	return certs
}

// parseCerts décode les certificats DER. Une erreur n'est retournée que si le
// certificat feuille est illisible : sans lui, la chaîne ne sert à rien.
func parseCerts(ders [][]byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for i, der := range ders {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			if i == 0 {
				return nil, err
			}
			continue
		}
		out = append(out, cert)
	}
	return out, nil
}

// legacyHello tente une poignée de main « à la main » quand crypto/tls a
// échoué : d'abord un ClientHello TLS 1.2 très large, puis SSL 3.0.
func (a *auditor) legacyHello() rawResult {
	res := a.rawHello(verTLS12, broadSuites, true)
	if res.ok || !res.connected || res.timedOut {
		return res
	}
	return a.rawHello(verSSL3, broadSuites, true)
}

// ssl2Hello teste SSL 2.0 : le serveur est considéré compatible s'il répond
// par un SERVER-HELLO proposant au moins une suite.
func (a *auditor) ssl2Hello() (supported, tested bool) {
	if a.ctx.Err() != nil {
		return false, false
	}
	conn, err := a.dial()
	if err != nil {
		return false, false
	}
	defer conn.Close()

	specs := []byte{
		0x01, 0x00, 0x80, // SSL_CK_RC4_128_WITH_MD5
		0x02, 0x00, 0x80, // SSL_CK_RC4_128_EXPORT40_WITH_MD5
		0x03, 0x00, 0x80, // SSL_CK_RC2_128_CBC_WITH_MD5
		0x04, 0x00, 0x80, // SSL_CK_RC2_128_CBC_EXPORT40_WITH_MD5
		0x05, 0x00, 0x80, // SSL_CK_IDEA_128_CBC_WITH_MD5
		0x06, 0x00, 0x40, // SSL_CK_DES_64_CBC_WITH_MD5
		0x07, 0x00, 0xC0, // SSL_CK_DES_192_EDE3_CBC_WITH_MD5
	}
	challenge := make([]byte, 16)
	_, _ = rand.Read(challenge)
	msg := []byte{0x01, 0x00, 0x02} // CLIENT-HELLO, version 2
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(specs)))
	msg = binary.BigEndian.AppendUint16(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(challenge)))
	msg = append(msg, specs...)
	msg = append(msg, challenge...)
	rec := append([]byte{0x80 | byte(len(msg)>>8), byte(len(msg))}, msg...)
	if _, err := conn.Write(rec); err != nil {
		return false, false
	}

	// SERVER-HELLO : en-tête(2) type(1)=4 reprise(1) type de certificat(1)
	// version(2) longueurs certificat(2), suites(2), identifiant(2).
	_ = conn.SetReadDeadline(time.Now().Add(a.opts.Timeout))
	hdr := make([]byte, 13)
	if readFull(conn, hdr) != nil {
		return false, true
	}
	if hdr[0]&0x80 == 0 || hdr[2] != 0x04 {
		return false, true
	}
	version := binary.BigEndian.Uint16(hdr[5:])
	cipherSpecs := binary.BigEndian.Uint16(hdr[9:])
	return version == verSSL2 && cipherSpecs > 0, true
}
