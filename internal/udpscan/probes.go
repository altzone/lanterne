package udpscan

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"unicode"
)

// Une réponse lue est décrite par un code et, s'il y a lieu, une valeur,
// séparés par « | » : "ntp.stratum|2", "server|Asterisk PBX 18". L'interface
// traduit le code ; la valeur vient telle quelle de l'appareil.

// Chaque sonde envoie la plus petite requête valide de son protocole : une
// question à laquelle le service répond de lui-même, sans authentification
// et sans rien changer sur l'appareil.

// txid marque les requêtes qui portent un identifiant ("LA").
var txid = [2]byte{0x4c, 0x41}

func one(b []byte) func() [][]byte { return func() [][]byte { return [][]byte{b} } }

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// clean rend une chaîne reçue du réseau affichable et bornée.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > max {
		s = strings.TrimSpace(string(r[:max])) + "…"
	}
	return s
}

// coded assemble un code et sa valeur ; rien si la valeur est vide.
func coded(code, value string) string {
	if value == "" {
		return ""
	}
	return code + "|" + value
}

// header cherche un en-tête dans une réponse de type HTTP (SSDP, SIP).
func header(resp []byte, name string) string {
	for _, line := range strings.Split(string(resp), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return clean(v, 80)
		}
	}
	return ""
}

var catalog = []probe{
	{port: 53, id: "dns", name: "DNS", payloads: one(dnsQuery(false)), read: readDNS},
	{port: 69, id: "tftp", name: "TFTP", payloads: one(tftpRequest()), read: readTFTP, claim: func(r []byte) bool { _, ok := readTFTP(r); return ok }},
	{port: 111, id: "portmap", name: "Portmap (RPC)", payloads: one(rpcNull()), read: readRPC},
	{port: 123, id: "ntp", name: "NTP", payloads: one(ntpRequest()), read: readNTP},
	{port: 137, id: "netbios", name: "NetBIOS", payloads: one(nbstatRequest()), read: readNBStat},
	{port: 161, id: "snmp", name: "SNMP", payloads: func() [][]byte { return [][]byte{snmpV2Get(), snmpV3Discovery()} }, read: readSNMP},
	{port: 177, id: "xdmcp", name: "XDMCP", payloads: one([]byte{0, 1, 0, 2, 0, 1, 0}), read: readXDMCP},
	{port: 389, id: "cldap", name: "LDAP (CLDAP)", payloads: one(cldapRootDSE()), read: readCLDAP},
	{port: 500, id: "ike", name: "IKE", payloads: func() [][]byte { return [][]byte{ikeV2Init(), ikeV1MainMode()} }, read: readIKE},
	{port: 520, id: "rip", name: "RIP", payloads: one(ripRequest()), read: readRIP},
	{port: 623, id: "ipmi", name: "IPMI / RMCP", payloads: one(rmcpPing()), read: readRMCP},
	{port: 1194, id: "openvpn", name: "OpenVPN", payloads: func() [][]byte { return [][]byte{openVPNReset()} }, read: readOpenVPN},
	{port: 1434, id: "mssql", name: "SQL Server Browser", payloads: one([]byte{0x02}), read: readSQLBrowser},
	{port: 1900, id: "ssdp", name: "SSDP (UPnP)", payloads: one(ssdpSearch()), read: readSSDP, claim: func(r []byte) bool { _, ok := readSSDP(r); return ok }},
	{port: 3478, id: "stun", name: "STUN", payloads: func() [][]byte { return [][]byte{stunBinding()} }, read: readSTUN},
	{port: 3671, id: "knx", name: "KNXnet/IP", payloads: one(knxDescription()), read: readKNX},
	{port: 4500, id: "ike-natt", name: "IKE NAT-T", payloads: func() [][]byte { return [][]byte{append([]byte{0, 0, 0, 0}, ikeV2Init()...)} }, read: readIKENATT},
	{port: 5060, id: "sip", name: "SIP", payloads: func() [][]byte { return [][]byte{sipOptions()} }, read: readSIP},
	{port: 5351, id: "nat-pmp", name: "NAT-PMP", payloads: one([]byte{0, 0}), read: readNATPMP},
	{port: 5353, id: "mdns", name: "mDNS", payloads: one(dnsQuery(true)), read: readDNS},
	{port: 5683, id: "coap", name: "CoAP", payloads: one(coapWellKnown()), read: readCoAP},
	{port: 10001, id: "ubnt", name: "Ubiquiti Discovery", payloads: one([]byte{1, 0, 0, 0}), read: readUbiquiti},
	{port: 11211, id: "memcached", name: "memcached", payloads: one(append([]byte{0x4c, 0x41, 0, 0, 0, 1, 0, 0}, "version\r\n"...)), read: readMemcached},
	{port: 44818, id: "enip", name: "EtherNet/IP", payloads: one(enipListIdentity()), read: readENIP},
	{port: 47808, id: "bacnet", name: "BACnet/IP", payloads: one(bacnetReadProperty()), read: readBACnet},
}

// --- DNS et mDNS -----------------------------------------------------------

// dnsQuery : pour un serveur DNS, la liste des serveurs de la racine ; pour
// mDNS, la liste des services publiés, avec demande de réponse directe.
func dnsQuery(mdns bool) []byte {
	q := []byte{txid[0], txid[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	if !mdns {
		return append(q, 0x00, 0x00, 0x02, 0x00, 0x01) // « . » NS IN
	}
	q[0], q[1], q[2] = 0, 0, 0
	for _, label := range []string{"_services", "_dns-sd", "_udp", "local"} {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0x00, 0x00, 0x0c, 0x80, 0x01) // PTR, classe IN, réponse directe
}

func readDNS(r []byte) (string, bool) {
	if len(r) < 12 || r[2]&0x80 == 0 {
		return "", false
	}
	answers := int(binary.BigEndian.Uint16(r[6:8]))
	if r[0] == 0 && r[1] == 0 { // mDNS
		return fmt.Sprintf("mdns.services|%d", answers), true
	}
	if r[0] != txid[0] || r[1] != txid[1] {
		return "", false
	}
	switch rcode := r[3] & 0x0f; {
	case rcode == 0 && r[3]&0x80 != 0:
		return "dns.recursive", true
	case rcode == 0:
		return "dns.ok", true
	case rcode == 5:
		return "dns.refused", true
	default:
		return fmt.Sprintf("dns.rcode|%d", rcode), true
	}
}

// --- TFTP ------------------------------------------------------------------

// tftpRequest demande un fichier qui n'existe pas : le serveur répond par
// une erreur, depuis un port éphémère.
func tftpRequest() []byte {
	return append([]byte{0, 1}, "lanterne-sonde\x00octet\x00"...)
}

func readTFTP(r []byte) (string, bool) {
	if len(r) < 4 || r[0] != 0 {
		return "", false
	}
	switch r[1] {
	case 5: // erreur
		if int(binary.BigEndian.Uint16(r[2:4])) > 8 {
			return "", false
		}
		return "", true
	case 3: // données : le fichier existait
		return "", binary.BigEndian.Uint16(r[2:4]) == 1
	}
	return "", false
}

// --- Portmap ---------------------------------------------------------------

// rpcNull : appel de la procédure nulle du portmapper (programme 100000 v2).
func rpcNull() []byte {
	b := []byte{txid[0], txid[1], 0x4e, 0x54}
	for _, v := range []uint32{0, 2, 100000, 2, 0, 0, 0, 0, 0} {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return b
}

func readRPC(r []byte) (string, bool) {
	return "", len(r) >= 12 && r[0] == txid[0] && r[1] == txid[1] && binary.BigEndian.Uint32(r[4:8]) == 1
}

// --- NTP -------------------------------------------------------------------

func ntpRequest() []byte {
	b := make([]byte, 48)
	b[0] = 0x23 // version 4, mode client
	return b
}

func readNTP(r []byte) (string, bool) {
	if len(r) < 48 || (r[0]&0x07 != 4 && r[0]&0x07 != 5) {
		return "", false
	}
	switch s := r[1]; {
	case s == 0 || s > 15:
		return "ntp.unsync", true
	case s == 1:
		return "ntp.reference", true
	default:
		return fmt.Sprintf("ntp.stratum|%d", s), true
	}
}

// --- NetBIOS ---------------------------------------------------------------

// nbstatRequest : état du nœud (NBSTAT) pour le nom « * ».
func nbstatRequest() []byte {
	b := []byte{txid[0], txid[1], 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, 'C', 'K'}
	b = append(b, bytes.Repeat([]byte{'A'}, 30)...)
	return append(b, 0x00, 0x00, 0x21, 0x00, 0x01)
}

func readNBStat(r []byte) (string, bool) {
	if len(r) < 57 || r[0] != txid[0] || r[1] != txid[1] || r[2]&0x80 == 0 {
		return "", false
	}
	// En-tête (12), nom encodé (34), type, classe, TTL, longueur (10), nombre de noms (1).
	n := int(r[56])
	names := r[57:]
	for i := 0; i < n && len(names) >= 18; i, names = i+1, names[18:] {
		if names[15] == 0x00 && names[16]&0x80 == 0 { // nom unique de poste de travail
			return "name|" + clean(string(names[:15]), 15), true
		}
	}
	return "", true
}

// --- SNMP ------------------------------------------------------------------

var sysDescrOID = []byte{0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}

// snmpV2Get lit sysDescr.0 avec la communauté de lecture « public ».
func snmpV2Get() []byte {
	b := []byte{0x30, 0x29, 0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c',
		0xa0, 0x1c, 0x02, 0x04, 0x4c, 0x41, 0x4e, 0x54, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
		0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08}
	b = append(b, sysDescrOID...)
	return append(b, 0x05, 0x00)
}

// snmpV3Discovery demande à un agent SNMPv3 son identifiant de moteur :
// l'agent répond sans qu'aucun compte soit présenté.
func snmpV3Discovery() []byte {
	return []byte{0x30, 0x3a, 0x02, 0x01, 0x03,
		0x30, 0x0f, 0x02, 0x02, 0x4c, 0x41, 0x02, 0x03, 0x00, 0xff, 0xe3, 0x04, 0x01, 0x04, 0x02, 0x01, 0x03,
		0x04, 0x10, 0x30, 0x0e, 0x04, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x04, 0x00,
		0x30, 0x12, 0x04, 0x00, 0x04, 0x00, 0xa0, 0x0c, 0x02, 0x02, 0x37, 0xf0, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x00}
}

func readSNMP(r []byte) (string, bool) {
	if len(r) < 10 || r[0] != 0x30 {
		return "", false
	}
	i := bytes.Index(r, []byte{0x02, 0x01})
	if i < 0 || i > 6 || i+2 >= len(r) {
		return "", false
	}
	if r[i+2] == 3 {
		// Rapport (0xa8) ou réponse (0xa2) : la requête, elle, porte 0xa0.
		return "snmp.v3", bytes.IndexByte(r, 0xa8) >= 0 || bytes.IndexByte(r, 0xa2) >= 0
	}
	// Après la version : la communauté, puis l'étiquette de la réponse.
	if r[i+3] != 0x04 || i+5+int(r[i+4]) >= len(r) || r[i+5+int(r[i+4])] != 0xa2 {
		return "", false
	}
	info := "snmp.public"
	if j := bytes.Index(r, sysDescrOID); j >= 0 {
		if descr, ok := berString(r[j+len(sysDescrOID):]); ok && descr != "" {
			info += "|" + clean(descr, 90)
		}
	}
	return info, true
}

// berString lit une chaîne d'octets BER (étiquette 0x04) en tête de b.
func berString(b []byte) (string, bool) {
	if len(b) < 2 || b[0] != 0x04 {
		return "", false
	}
	l, off := int(b[1]), 2
	if b[1]&0x80 != 0 {
		n := int(b[1] & 0x7f)
		if n == 0 || n > 2 || len(b) < 2+n {
			return "", false
		}
		l = 0
		for _, c := range b[2 : 2+n] {
			l = l<<8 | int(c)
		}
		off = 2 + n
	}
	if len(b) < off+l {
		return "", false
	}
	return string(b[off : off+l]), true
}

// readCLDAP reconnaît une réponse de recherche LDAP (entrée ou fin).
func readCLDAP(r []byte) (string, bool) {
	if len(r) < 8 || r[0] != 0x30 {
		return "", false
	}
	i := bytes.Index(r[:8], []byte{0x02, 0x01, 0x01})
	if i < 0 || i+3 >= len(r) {
		return "", false
	}
	return "", r[i+3] == 0x64 || r[i+3] == 0x65
}

// --- XDMCP -----------------------------------------------------------------

func readXDMCP(r []byte) (string, bool) {
	if len(r) < 6 || r[0] != 0 || r[1] != 1 {
		return "", false
	}
	switch binary.BigEndian.Uint16(r[2:4]) {
	case 5: // Willing
		return "xdmcp.willing", true
	case 6: // Unwilling
		return "xdmcp.unwilling", true
	}
	return "", false
}

// --- CLDAP -----------------------------------------------------------------

// cldapRootDSE : lecture de la racine d'un annuaire (un contrôleur de
// domaine Active Directory y répond en UDP).
func cldapRootDSE() []byte {
	b := []byte{0x30, 0x25, 0x02, 0x01, 0x01, 0x63, 0x20, 0x04, 0x00, 0x0a, 0x01, 0x00, 0x0a, 0x01, 0x00,
		0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x01, 0x01, 0x00, 0x87, 0x0b}
	b = append(b, "objectclass"...)
	return append(b, 0x30, 0x00)
}

// --- IKE -------------------------------------------------------------------

var ikeCookie = []byte("Lanterne")

// ikeV1MainMode : première phase d'IKEv1, une proposition courante.
func ikeV1MainMode() []byte {
	transform := func(n byte, last bool, enc, keyLen, hash, group uint16) []byte {
		t := []byte{3, 0, 0, 0, n, 1, 0, 0}
		if last {
			t[0] = 0
		}
		attr := func(typ, val uint16) {
			t = binary.BigEndian.AppendUint16(t, 0x8000|typ)
			t = binary.BigEndian.AppendUint16(t, val)
		}
		attr(1, enc)
		if keyLen != 0 {
			attr(14, keyLen)
		}
		attr(2, hash)
		attr(3, 1) // clé partagée
		attr(4, group)
		attr(11, 1)
		attr(12, 28800)
		binary.BigEndian.PutUint16(t[2:4], uint16(len(t)))
		return t
	}
	var transforms []byte
	transforms = append(transforms, transform(1, false, 7, 256, 4, 14)...) // AES-256, SHA-256, groupe 14
	transforms = append(transforms, transform(2, false, 7, 128, 2, 2)...)  // AES-128, SHA-1, groupe 2
	transforms = append(transforms, transform(3, true, 5, 0, 2, 2)...)     // 3DES, SHA-1, groupe 2
	proposal := append([]byte{0, 0, 0, 0, 1, 1, 0, 3}, transforms...)
	binary.BigEndian.PutUint16(proposal[2:4], uint16(len(proposal)))
	sa := append([]byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1}, proposal...)
	binary.BigEndian.PutUint16(sa[2:4], uint16(len(sa)))
	return ikeHeader(1, 0x10, 2, 0, sa)
}

// ikeV2Init : ouverture d'un échange IKEv2 (IKE_SA_INIT).
func ikeV2Init() []byte {
	transform := func(last bool, typ byte, id uint16, keyLen uint16) []byte {
		t := []byte{3, 0, 0, 0, typ, 0}
		if last {
			t[0] = 0
		}
		t = binary.BigEndian.AppendUint16(t, id)
		if keyLen != 0 {
			t = binary.BigEndian.AppendUint16(t, 0x800e)
			t = binary.BigEndian.AppendUint16(t, keyLen)
		}
		binary.BigEndian.PutUint16(t[2:4], uint16(len(t)))
		return t
	}
	var transforms []byte
	transforms = append(transforms, transform(false, 1, 12, 256)...) // AES-CBC 256
	transforms = append(transforms, transform(false, 2, 5, 0)...)    // PRF HMAC-SHA-256
	transforms = append(transforms, transform(false, 3, 12, 0)...)   // HMAC-SHA-256-128
	transforms = append(transforms, transform(true, 4, 14, 0)...)    // groupe 14
	proposal := append([]byte{0, 0, 0, 0, 1, 1, 0, 4}, transforms...)
	binary.BigEndian.PutUint16(proposal[2:4], uint16(len(proposal)))
	sa := append([]byte{34, 0, 0, 0}, proposal...)
	binary.BigEndian.PutUint16(sa[2:4], uint16(len(sa)))

	public := randBytes(256)
	public[0] &= 0x7f // reste inférieur au module du groupe
	ke := append([]byte{40, 0, 0, 0, 0, 14, 0, 0}, public...)
	binary.BigEndian.PutUint16(ke[2:4], uint16(len(ke)))
	nonce := append([]byte{0, 0, 0, 0}, randBytes(32)...)
	binary.BigEndian.PutUint16(nonce[2:4], uint16(len(nonce)))

	body := append(append(sa, ke...), nonce...)
	return ikeHeader(33, 0x20, 34, 0x08, body)
}

func ikeHeader(next, version, exchange, flags byte, body []byte) []byte {
	h := append([]byte(nil), ikeCookie...)
	h = append(h, make([]byte, 8)...)
	h = append(h, next, version, exchange, flags, 0, 0, 0, 0)
	h = binary.BigEndian.AppendUint32(h, uint32(28+len(body)))
	return append(h, body...)
}

func readIKE(r []byte) (string, bool) {
	if len(r) < 28 || !bytes.Equal(r[:8], ikeCookie) {
		return "", false
	}
	// Une réponse porte le témoin du répondeur, le drapeau « réponse »
	// (IKEv2) ou un échange d'information (refus IKEv1) : pas un écho.
	if bytes.Equal(r[8:16], make([]byte, 8)) && r[19]&0x20 == 0 && r[18] != 5 {
		return "", false
	}
	if r[17]>>4 == 2 {
		return "version|IKEv2", true
	}
	return "version|IKEv1", true
}

func readIKENATT(r []byte) (string, bool) {
	if len(r) < 32 || !bytes.Equal(r[:4], []byte{0, 0, 0, 0}) {
		return "", false
	}
	return readIKE(r[4:])
}

// --- RIP -------------------------------------------------------------------

// ripRequest : demande de table complète (RFC 2453, § 3.9.1).
func ripRequest() []byte {
	b := make([]byte, 24)
	b[0], b[1], b[23] = 1, 2, 16
	return b
}

func readRIP(r []byte) (string, bool) {
	if len(r) < 4 || r[0] != 2 || (r[1] != 1 && r[1] != 2) || (len(r)-4)%20 != 0 {
		return "", false
	}
	return fmt.Sprintf("rip.v%d|%d", r[1], (len(r)-4)/20), true
}

// --- IPMI ------------------------------------------------------------------

// rmcpPing : « êtes-vous là ? » du protocole de gestion des serveurs (ASF).
func rmcpPing() []byte {
	return []byte{0x06, 0x00, 0xff, 0x06, 0x00, 0x00, 0x11, 0xbe, 0x80, 0x00, 0x00, 0x00}
}

func readRMCP(r []byte) (string, bool) {
	if len(r) < 12 || r[0] != 0x06 || r[3] != 0x06 || r[8] != 0x40 {
		return "", false
	}
	if len(r) >= 21 && r[20]&0x80 != 0 {
		return "ipmi.supported", true
	}
	return "", true
}

// --- OpenVPN ---------------------------------------------------------------

// openVPNReset : ouverture de session (P_CONTROL_HARD_RESET_CLIENT_V2). Un
// serveur protégé par « tls-auth » ou « tls-crypt » n'y répond pas.
func openVPNReset() []byte {
	b := append([]byte{0x38}, randBytes(8)...)
	return append(b, 0, 0, 0, 0, 0)
}

func readOpenVPN(r []byte) (string, bool) {
	return "", len(r) >= 14 && (r[0]>>3 == 8 || r[0]>>3 == 2)
}

// --- SQL Server ------------------------------------------------------------

func readSQLBrowser(r []byte) (string, bool) {
	if len(r) < 3 || r[0] != 0x05 {
		return "", false
	}
	var names []string
	parts := strings.Split(string(r[3:]), ";")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "InstanceName" {
			names = append(names, parts[i+1])
		}
	}
	if len(names) == 0 {
		return "", true
	}
	return "mssql.instances|" + clean(strings.Join(names, ", "), 80), true
}

// --- SSDP ------------------------------------------------------------------

func ssdpSearch() []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")
}

func readSSDP(r []byte) (string, bool) {
	if !bytes.HasPrefix(r, []byte("HTTP/1.1 200")) && !bytes.HasPrefix(r, []byte("HTTP/1.0 200")) {
		return "", false
	}
	if !bytes.Contains(bytes.ToUpper(r), []byte("\nST:")) && !bytes.Contains(bytes.ToUpper(r), []byte("\nUSN:")) {
		return "", false
	}
	return coded("server", header(r, "Server")), true
}

// --- STUN ------------------------------------------------------------------

var stunCookie = []byte{0x21, 0x12, 0xa4, 0x42}

func stunBinding() []byte {
	b := append([]byte{0x00, 0x01, 0x00, 0x00}, stunCookie...)
	return append(b, randBytes(12)...)
}

func readSTUN(r []byte) (string, bool) {
	return "", len(r) >= 20 && r[0] == 0x01 && r[1]&0xef == 0x01 && bytes.Equal(r[4:8], stunCookie)
}

// --- KNX -------------------------------------------------------------------

// knxDescription : demande de description à une passerelle KNXnet/IP.
func knxDescription() []byte {
	return []byte{0x06, 0x10, 0x02, 0x03, 0x00, 0x0e, 0x08, 0x01, 0, 0, 0, 0, 0, 0}
}

func readKNX(r []byte) (string, bool) {
	if len(r) < 8 || r[0] != 0x06 || r[1] != 0x10 || r[2] != 0x02 || r[3] != 0x04 {
		return "", false
	}
	if len(r) >= 60 && r[7] == 0x01 {
		name := r[30:60]
		if i := bytes.IndexByte(name, 0); i >= 0 {
			name = name[:i]
		}
		return coded("name", clean(string(name), 30)), true
	}
	return "", true
}

// --- SIP -------------------------------------------------------------------

func sipOptions() []byte {
	tag := fmt.Sprintf("%x", randBytes(6))
	return []byte("OPTIONS sip:lanterne@invalid SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 0.0.0.0:5060;branch=z9hG4bK" + tag + ";rport\r\n" +
		"Max-Forwards: 70\r\n" +
		"From: <sip:lanterne@invalid>;tag=" + tag + "\r\n" +
		"To: <sip:lanterne@invalid>\r\n" +
		"Call-ID: " + tag + "@lanterne\r\n" +
		"CSeq: 1 OPTIONS\r\n" +
		"Accept: application/sdp\r\n" +
		"Content-Length: 0\r\n\r\n")
}

func readSIP(r []byte) (string, bool) {
	if !bytes.HasPrefix(r, []byte("SIP/2.0 ")) {
		return "", false
	}
	if s := header(r, "Server"); s != "" {
		return "server|" + s, true
	}
	return coded("server", header(r, "User-Agent")), true
}

// --- NAT-PMP ---------------------------------------------------------------

func readNATPMP(r []byte) (string, bool) {
	if len(r) < 4 || r[0] != 0 || r[1] != 128 {
		return "", false
	}
	if len(r) >= 12 && binary.BigEndian.Uint16(r[2:4]) == 0 {
		return "natpmp.external|" + net.IP(r[8:12]).String(), true
	}
	return "natpmp", true
}

// --- CoAP ------------------------------------------------------------------

// coapWellKnown : GET /.well-known/core, la liste des ressources.
func coapWellKnown() []byte {
	b := []byte{0x40, 0x01, txid[0], txid[1], 0xbb}
	b = append(b, ".well-known"...)
	b = append(b, 0x04)
	return append(b, "core"...)
}

func readCoAP(r []byte) (string, bool) {
	if len(r) < 4 || r[0]>>6 != 1 || r[1]>>5 < 2 || r[2] != txid[0] || r[3] != txid[1] {
		return "", false
	}
	if i := bytes.IndexByte(r, 0xff); i >= 4 && i+1 < len(r) {
		return coded("resources", clean(string(r[i+1:]), 80)), true
	}
	return "", true
}

// --- Ubiquiti --------------------------------------------------------------

func readUbiquiti(r []byte) (string, bool) {
	return "", len(r) > 4 && (r[0] == 1 || r[0] == 2) && int(binary.BigEndian.Uint16(r[2:4])) == len(r)-4
}

// --- memcached -------------------------------------------------------------

func readMemcached(r []byte) (string, bool) {
	if len(r) < 9 || r[0] != txid[0] || r[1] != txid[1] {
		return "", false
	}
	if v, ok := strings.CutPrefix(string(r[8:]), "VERSION "); ok {
		return coded("version", clean(v, 30)), true
	}
	return "", false
}

// --- EtherNet/IP -----------------------------------------------------------

// enipListIdentity : « qui êtes-vous ? » des automates industriels.
func enipListIdentity() []byte {
	b := make([]byte, 24)
	b[0] = 0x63
	copy(b[12:20], ikeCookie)
	return b
}

func readENIP(r []byte) (string, bool) {
	if len(r) < 26 || r[0] != 0x63 || r[1] != 0 || r[2]|r[3] == 0 {
		return "", false
	}
	if len(r) > 63 {
		if l := int(r[62]); l > 0 && len(r) >= 63+l {
			return coded("name", clean(string(r[63:63+l]), 60)), true
		}
	}
	return "", true
}

// --- BACnet ----------------------------------------------------------------

// bacnetReadProperty lit l'identifiant de l'objet « appareil ».
func bacnetReadProperty() []byte {
	return []byte{0x81, 0x0a, 0x00, 0x11, 0x01, 0x04, 0x00, 0x05, 0x01, 0x0c, 0x0c, 0x02, 0x3f, 0xff, 0xff, 0x19, 0x4b}
}

func readBACnet(r []byte) (string, bool) {
	if len(r) < 7 || r[0] != 0x81 || int(binary.BigEndian.Uint16(r[2:4])) != len(r) {
		return "", false
	}
	// Sans information de routage, l'APDU suit : type 0 = requête (écho).
	return "", r[5]&0x28 != 0 || r[6]>>4 != 0
}
