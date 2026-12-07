package snmp

import (
	"encoding/hex"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"
)

// maxTextLen borne la longueur des chaînes issues d'un agent.
const maxTextLen = 1024

// trimOID retire le point initial qu'ajoute gosnmp aux OID.
func trimOID(s string) string { return strings.TrimPrefix(s, ".") }

// hasOIDPrefix indique si oid est strictement sous root (root.x...).
func hasOIDPrefix(oid, root string) bool {
	return len(oid) > len(root)+1 && oid[len(root)] == '.' && strings.HasPrefix(oid, root)
}

// compareOID compare deux OID en notation pointée, composant par composant.
func compareOID(a, b string) int {
	for {
		if a == "" || b == "" {
			switch {
			case a == "" && b == "":
				return 0
			case a == "":
				return -1
			default:
				return 1
			}
		}
		var na, nb uint64
		na, a = nextSubID(a)
		nb, b = nextSubID(b)
		if na != nb {
			if na < nb {
				return -1
			}
			return 1
		}
	}
}

// nextSubID extrait le premier composant numérique d'un OID et retourne le
// reste (sans le point séparateur).
func nextSubID(s string) (uint64, string) {
	var n uint64
	i := 0
	for i < len(s) && s[i] != '.' {
		c := s[i]
		if c >= '0' && c <= '9' {
			n = n*10 + uint64(c-'0')
		}
		i++
	}
	if i < len(s) {
		return n, s[i+1:]
	}
	return n, ""
}

// splitIndex convertit un index d'instance "3.10.0.0.1" en entiers.
// Retourne nil si un composant n'est pas numérique.
func splitIndex(idx string) []int {
	if idx == "" {
		return nil
	}
	parts := strings.Split(idx, ".")
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil
		}
		out[i] = int(n)
	}
	return out
}

// lastSubID retourne le dernier composant d'un OID ou d'un index.
func lastSubID(oid string) (int, bool) {
	i := strings.LastIndexByte(oid, '.')
	n, err := strconv.ParseUint(oid[i+1:], 10, 32)
	if err != nil {
		return 0, false
	}
	return int(n), true
}

// isMissing indique qu'un varbind ne porte pas de valeur exploitable.
func isMissing(p gosnmp.SnmpPDU) bool {
	switch p.Type {
	case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView, gosnmp.Null, gosnmp.UnknownType:
		return true
	}
	return p.Value == nil
}

// pduBytes retourne la valeur brute d'un varbind de type chaîne.
func pduBytes(p gosnmp.SnmpPDU) []byte {
	switch v := p.Value.(type) {
	case []byte:
		return v
	case string:
		return []byte(v)
	}
	return nil
}

// pduText retourne la valeur d'un varbind sous forme de texte nettoyé.
func pduText(p gosnmp.SnmpPDU) string {
	switch v := p.Value.(type) {
	case nil:
		return ""
	case []byte:
		return cleanText(v)
	case string:
		if p.Type == gosnmp.ObjectIdentifier {
			return trimOID(v)
		}
		return cleanText([]byte(v))
	}
	if n, ok := pduInt(p); ok {
		return strconv.FormatInt(n, 10)
	}
	return ""
}

// pduInt convertit un varbind numérique en entier signé. Les chaînes
// purement décimales sont acceptées (certains agents renvoient du texte).
func pduInt(p gosnmp.SnmpPDU) (int64, bool) {
	switch v := p.Value.(type) {
	case int:
		return int64(v), true
	case int8:
		return int64(v), true
	case int16:
		return int64(v), true
	case int32:
		return int64(v), true
	case int64:
		return v, true
	case uint:
		return int64(v), true //nolint:gosec
	case uint8:
		return int64(v), true
	case uint16:
		return int64(v), true
	case uint32:
		return int64(v), true
	case uint64:
		if v > 1<<63-1 {
			return 1<<63 - 1, true
		}
		return int64(v), true
	case []byte:
		return parseDecimal(string(v))
	case string:
		if p.Type == gosnmp.ObjectIdentifier || p.Type == gosnmp.IPAddress {
			return 0, false
		}
		return parseDecimal(v)
	}
	return 0, false
}

// pduUint convertit un varbind numérique en entier non signé (compteurs).
func pduUint(p gosnmp.SnmpPDU) (uint64, bool) {
	if v, ok := p.Value.(uint64); ok {
		return v, true
	}
	n, ok := pduInt(p)
	if !ok || n < 0 {
		return 0, false
	}
	return uint64(n), true
}

func parseDecimal(s string) (int64, bool) {
	s = strings.TrimSpace(strings.TrimRight(s, "\x00"))
	if s == "" || len(s) > 19 {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// pduOID retourne la valeur d'un varbind de type OID, sans point initial.
func pduOID(p gosnmp.SnmpPDU) string {
	if s, ok := p.Value.(string); ok && p.Type == gosnmp.ObjectIdentifier {
		return trimOID(s)
	}
	return ""
}

// pduIP retourne une adresse IP portée par un varbind (type IpAddress ou
// chaîne de 4/16 octets).
func pduIP(p gosnmp.SnmpPDU) string {
	switch v := p.Value.(type) {
	case string:
		if ip := net.ParseIP(strings.TrimSpace(v)); ip != nil {
			return ip.String()
		}
	case []byte:
		if len(v) == 4 || len(v) == 16 {
			return net.IP(v).String()
		}
		if ip := net.ParseIP(strings.TrimSpace(string(v))); ip != nil {
			return ip.String()
		}
	}
	return ""
}

// cleanText transforme des octets renvoyés par un agent en texte affichable :
// décodage UTF-8 (ou Latin-1 à défaut), suppression des NUL et des caractères
// de contrôle, espaces compactés, longueur bornée.
func cleanText(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > 4*maxTextLen {
		b = b[:4*maxTextLen]
	}
	var sb strings.Builder
	sb.Grow(len(b))
	space := false
	write := func(r rune) {
		switch {
		case r == 0 || r == utf8.RuneError || r == 0x7f || (r >= 0x80 && r < 0xa0):
			// supprimé
		case r < 0x20 || r == ' ' || r == 0xa0:
			space = true
		default:
			if space && sb.Len() > 0 {
				sb.WriteByte(' ')
			}
			space = false
			sb.WriteRune(r)
		}
	}
	if utf8.Valid(b) {
		for _, r := range string(b) {
			write(r)
		}
	} else {
		for _, c := range b {
			write(rune(c)) // Latin-1
		}
	}
	s := sb.String()
	if len(s) > maxTextLen {
		s = s[:maxTextLen]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

// isPrintable indique si des octets ressemblent à du texte lisible.
func isPrintable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	trimmed := b
	for len(trimmed) > 0 && trimmed[len(trimmed)-1] == 0 {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if len(trimmed) == 0 {
		return false
	}
	if utf8.Valid(trimmed) {
		for _, r := range string(trimmed) {
			if r < 0x20 && r != '\t' && r != '\n' && r != '\r' || r == 0x7f {
				return false
			}
		}
		return true
	}
	for _, c := range trimmed {
		if c < 0x20 || c == 0x7f || (c >= 0x80 && c < 0xa0) {
			return false
		}
	}
	return true
}

// textOrHex retourne le texte s'il est lisible, sinon une forme hexadécimale.
func textOrHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if isPrintable(b) {
		return cleanText(b)
	}
	if len(b) > 64 {
		b = b[:64]
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

const hexDigits = "0123456789ABCDEF"

// formatMAC met 6 octets au format AA:BB:CC:DD:EE:FF. Retourne "" si la
// longueur est incorrecte ou si l'adresse est nulle.
func formatMAC(b []byte) string {
	if len(b) != 6 {
		return ""
	}
	zero := true
	for _, c := range b {
		if c != 0 {
			zero = false
			break
		}
	}
	if zero {
		return ""
	}
	out := make([]byte, 17)
	for i, c := range b {
		out[i*3] = hexDigits[c>>4]
		out[i*3+1] = hexDigits[c&0x0f]
		if i < 5 {
			out[i*3+2] = ':'
		}
	}
	return string(out)
}

// macFromBytes accepte une MAC binaire (6 octets) ou textuelle
// ("aa:bb:cc:dd:ee:ff", "aabb.ccdd.eeff", "AA-BB-..."), et la normalise.
func macFromBytes(b []byte) string {
	if len(b) == 6 {
		return formatMAC(b)
	}
	return parseMACText(string(b))
}

// parseMACText normalise une MAC écrite en texte ; "" si ce n'en est pas une.
func parseMACText(s string) string {
	s = strings.TrimSpace(strings.TrimRight(s, "\x00"))
	if len(s) < 12 || len(s) > 17 {
		return ""
	}
	raw := make([]byte, 0, 12)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
			raw = append(raw, c)
		case c == ':' || c == '-' || c == '.' || c == ' ':
		default:
			return ""
		}
	}
	if len(raw) != 12 {
		return ""
	}
	b, err := hex.DecodeString(string(raw))
	if err != nil {
		return ""
	}
	return formatMAC(b)
}

// macFromIndex construit une MAC à partir de 6 composants d'index.
func macFromIndex(parts []int) string {
	if len(parts) != 6 {
		return ""
	}
	b := make([]byte, 6)
	for i, p := range parts {
		if p < 0 || p > 255 {
			return ""
		}
		b[i] = byte(p)
	}
	return formatMAC(b)
}

// ipFromIndex construit une adresse IP à partir de 4 ou 16 composants d'index.
func ipFromIndex(parts []int) string {
	if len(parts) != 4 && len(parts) != 16 {
		return ""
	}
	b := make([]byte, len(parts))
	for i, p := range parts {
		if p < 0 || p > 255 {
			return ""
		}
		b[i] = byte(p)
	}
	return net.IP(b).String()
}

// junkValues regroupe les valeurs de remplissage que renvoient certains
// agents à la place d'un modèle ou d'un numéro de série.
var junkValues = map[string]bool{
	"": true, "n/a": true, "na": true, "none": true, "null": true, "unknown": true,
	"not specified": true, "not available": true, "not applicable": true,
	"default string": true, "to be filled by o.e.m.": true, "system serial number": true,
	"system product name": true, "0": true, "00000000": true, "0000000000": true,
	"123456789": true, "0123456789": true, "xxxxxxxxxx": true, "unspecified": true,
	"-": true, "--": true, "?": true, "empty": true, "undefined": true,
}

// meaningful retourne s s'il porte une information, sinon "".
func meaningful(s string) string {
	s = strings.TrimSpace(s)
	if junkValues[strings.ToLower(s)] {
		return ""
	}
	return s
}
