package services

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Le défi NTLMSSP (message de type 2) qu'un serveur Windows renvoie avant
// toute authentification contient son nom NetBIOS, son domaine, ses noms DNS
// et la version exacte du système. On l'obtient en envoyant un message de
// type 1 sans identifiants : aucune tentative de connexion n'est faite.

var ntlmSignature = []byte("NTLMSSP\x00")

// Drapeaux de négociation NTLMSSP utilisés.
const (
	ntlmUnicode       = 0x00000001
	ntlmRequestTarget = 0x00000004
	ntlmNTLM          = 0x00000200
	ntlmAlwaysSign    = 0x00008000
	ntlmExtendedSec   = 0x00080000
	ntlmTargetInfo    = 0x00800000
	ntlmVersion       = 0x02000000
	ntlm128           = 0x20000000
	ntlm56            = 0x80000000
)

// ntlmNegotiate construit le message NTLMSSP de type 1.
func ntlmNegotiate() []byte {
	msg := make([]byte, 40)
	copy(msg, ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:], 1)
	flags := uint32(ntlmUnicode | ntlmRequestTarget | ntlmNTLM | ntlmAlwaysSign |
		ntlmExtendedSec | ntlmTargetInfo | ntlmVersion | ntlm128 | ntlm56)
	binary.LittleEndian.PutUint32(msg[12:], flags)
	// Domaine et poste vides ; les décalages pointent après l'en-tête.
	binary.LittleEndian.PutUint32(msg[20:], 40)
	binary.LittleEndian.PutUint32(msg[28:], 40)
	// Version annoncée par le client : 10.0 build 19041, révision NTLM 15.
	msg[32], msg[33] = 10, 0
	binary.LittleEndian.PutUint16(msg[34:], 19041)
	msg[39] = 15
	return msg
}

// spnegoInit enveloppe un jeton NTLMSSP dans un NegTokenInit SPNEGO.
func spnegoInit(token []byte) []byte {
	ntlmOID := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	spnegoOID := []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	mechTypes := der(0xa0, der(0x30, ntlmOID))
	mechToken := der(0xa2, der(0x04, token))
	negTokenInit := der(0xa0, der(0x30, append(mechTypes, mechToken...)))
	return der(0x60, append(spnegoOID, negTokenInit...))
}

// der encode un élément ASN.1 DER (étiquette, longueur, contenu).
func der(tag byte, content []byte) []byte {
	out := []byte{tag}
	n := len(content)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, content...)
}

// ntlmInfo est le contenu utile d'un défi NTLMSSP.
type ntlmInfo struct {
	target      string
	nbComputer  string
	nbDomain    string
	dnsComputer string
	dnsDomain   string
	dnsTree     string
	hasVersion  bool
	major       uint8
	minor       uint8
	build       uint16
}

// parseNTLMChallenge cherche un message NTLMSSP de type 2 dans buf (il peut
// être enveloppé dans du SPNEGO) et en extrait les informations.
func parseNTLMChallenge(buf []byte) (*ntlmInfo, bool) {
	i := bytes.Index(buf, ntlmSignature)
	if i < 0 {
		return nil, false
	}
	m := buf[i:]
	if len(m) < 32 || binary.LittleEndian.Uint32(m[8:]) != 2 {
		return nil, false
	}
	flags := binary.LittleEndian.Uint32(m[20:])
	info := &ntlmInfo{}

	decode := func(b []byte) string {
		if flags&ntlmUnicode != 0 {
			return utf16le(b)
		}
		return string(b)
	}
	if b := ntlmField(m, 12); b != nil {
		info.target = decode(b)
	}
	if len(m) >= 48 {
		if ti := ntlmField(m, 40); ti != nil {
			parseAVPairs(ti, info)
		}
	}
	if flags&ntlmVersion != 0 && len(m) >= 56 {
		info.hasVersion = true
		info.major, info.minor = m[48], m[49]
		info.build = binary.LittleEndian.Uint16(m[50:])
	}
	return info, true
}

// ntlmField lit un champ (longueur sur 2 octets, longueur max sur 2, décalage
// sur 4) situé à off et retourne les octets désignés, ou nil s'ils débordent.
func ntlmField(m []byte, off int) []byte {
	if off+8 > len(m) {
		return nil
	}
	n := int(binary.LittleEndian.Uint16(m[off:]))
	start := int(binary.LittleEndian.Uint32(m[off+4:]))
	if n == 0 || start < 0 || start > len(m) || start+n > len(m) {
		return nil
	}
	return m[start : start+n]
}

// parseAVPairs lit la liste de paires attribut-valeur de TargetInfo.
func parseAVPairs(b []byte, info *ntlmInfo) {
	for len(b) >= 4 {
		id := binary.LittleEndian.Uint16(b)
		n := int(binary.LittleEndian.Uint16(b[2:]))
		b = b[4:]
		if id == 0 || n > len(b) {
			return
		}
		v := utf16le(b[:n])
		switch id {
		case 1:
			info.nbComputer = v
		case 2:
			info.nbDomain = v
		case 3:
			info.dnsComputer = v
		case 4:
			info.dnsDomain = v
		case 5:
			info.dnsTree = v
		}
		b = b[n:]
	}
}

// applyNTLM reporte le défi NTLM dans Extra et les indices de classement.
func (pr *prober) applyNTLM(info *ntlmInfo) {
	if info == nil {
		return
	}
	pr.set("ntlm.computer", info.nbComputer)
	pr.set("ntlm.domain", info.nbDomain)
	pr.set("ntlm.dnsComputer", info.dnsComputer)
	pr.set("ntlm.dnsDomain", info.dnsDomain)
	pr.set("ntlm.dnsTree", info.dnsTree)
	if info.nbComputer == "" && info.nbDomain == "" {
		pr.set("ntlm.target", info.target)
	}
	if info.hasVersion && (info.major != 0 || info.build != 0) {
		pr.set("ntlm.osBuild", fmt.Sprintf("%d.%d.%d", info.major, info.minor, info.build))
		if name := windowsName(info.major, info.minor, info.build); name != "" {
			pr.set("ntlm.osName", name)
			pr.hint(HintOS, "Windows")
		}
	}
}

// windowsName traduit une version NT en nom commercial. Les éditions poste et
// serveur partagent leurs numéros de build : les deux sont donc citées.
// Retourne "" quand la version n'est pas celle d'un vrai Windows (Samba
// annonce 6.1 build 0).
func windowsName(major, minor uint8, build uint16) string {
	if build == 0 {
		return ""
	}
	switch {
	case major == 10 && minor == 0:
		switch {
		case build >= 26100:
			return "Windows 11 24H2 / Server 2025"
		case build >= 22000:
			return "Windows 11"
		case build == 20348:
			return "Windows Server 2022"
		case build >= 19041:
			return "Windows 10"
		case build == 17763:
			return "Windows 10 1809 / Server 2019"
		case build == 14393:
			return "Windows 10 1607 / Server 2016"
		default:
			return "Windows 10"
		}
	case major == 6 && minor == 3:
		return "Windows 8.1 / Server 2012 R2"
	case major == 6 && minor == 2:
		return "Windows 8 / Server 2012"
	case major == 6 && minor == 1:
		return "Windows 7 / Server 2008 R2"
	case major == 6 && minor == 0:
		return "Windows Vista / Server 2008"
	case major == 5 && minor == 2:
		return "Windows Server 2003 / XP x64"
	case major == 5 && minor == 1:
		return "Windows XP"
	case major == 5 && minor == 0:
		return "Windows 2000"
	}
	return ""
}
