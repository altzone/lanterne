package services

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// parseHeaders lit les en-têtes d'une réponse de type HTTP (RTSP, SIP) ; les
// noms sont mis en minuscules.
func parseHeaders(data []byte) map[string]string {
	out := make(map[string]string)
	lines := strings.Split(string(data), "\n")
	for _, l := range lines[1:] {
		l = strings.TrimRight(l, "\r")
		if l == "" {
			break
		}
		name, value, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
	}
	return out
}

// ---- RTSP ---------------------------------------------------------------------

var rtspRules = []rule{
	rx(`Hikvision|HiIpcam|App-webs`, "Hikvision RTSP", "", model.TypeCamera, "Hikvision", ""),
	rx(`Dahua`, "Dahua RTSP", "", model.TypeCamera, "Dahua", ""),
	rx(`H264DVR`, "Xiongmai DVR RTSP", "", model.TypeCamera, "Xiongmai", ""),
	rx(`Reolink`, "Reolink RTSP", "", model.TypeCamera, "Reolink", ""),
	rx(`Uniview`, "Uniview RTSP", "", model.TypeCamera, "Uniview", ""),
	rx(`Amcrest`, "Amcrest RTSP", "", model.TypeCamera, "Amcrest", ""),
	rx(`Foscam`, "Foscam RTSP", "", model.TypeCamera, "Foscam", ""),
	rx(`VIVOTEK`, "Vivotek RTSP", "", model.TypeCamera, "Vivotek", ""),
	rx(`AXIS`, "Axis RTSP", "", model.TypeCamera, "Axis", ""),
	rx(`UniFi|Ubiquiti`, "UniFi Protect RTSP", "", model.TypeCamera, "Ubiquiti", ""),
	rx(`TP-LINK|Tapo`, "TP-Link RTSP", "", model.TypeCamera, "TP-Link", ""),
	rx(`AirTunes/([\d.]+)`, "Apple AirPlay", "$1", "", "Apple", ""),
	rx(`MediaMTX|rtsp-simple-server`, "MediaMTX", "", "", "", ""),
	rx(`LIVE555`, "LIVE555", "", "", "", ""),
	rx(`GStreamer`, "GStreamer RTSP", "", "", "", ""),
	rx(`VLC`, "VLC", "", "", "", ""),
	rx(`Wowza`, "Wowza", "", "", "", ""),
}

func (pr *prober) rtsp() bool {
	conn, err := pr.dial()
	if err != nil {
		return false
	}
	defer conn.Close()
	req := "OPTIONS rtsp://" + pr.addr() + "/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: Lanterne\r\n\r\n"
	if send(conn, []byte(req), pr.opts.Timeout) != nil {
		return false
	}
	data := readSome(conn, pr.opts.Timeout, maxRead)
	if !bytes.HasPrefix(data, []byte("RTSP/")) {
		return false
	}
	pr.p.Service = "rtsp"
	pr.p.Banner = firstLine(data)
	hdr := parseHeaders(data)
	pr.set("rtsp.methods", hdr["public"])
	if server := hdr["server"]; server != "" {
		pr.set("rtsp.server", server)
		if !pr.match(rtspRules, server) {
			pr.p.Product = server
		}
	}
	return true
}

// ---- impression brute (JetDirect / PJL) ------------------------------------------

var pjlRe = regexp.MustCompile(`(?s)@PJL INFO ID\s*\r?\n\s*"?([^"\r\n\x0c]+)"?`)

// printerVendors : marques reconnues en tête d'un nom de modèle.
var printerVendors = []struct{ prefix, vendor string }{
	{"hp ", "HP"}, {"hewlett", "HP"}, {"brother", "Brother"}, {"canon", "Canon"},
	{"epson", "Epson"}, {"lexmark", "Lexmark"}, {"kyocera", "Kyocera"},
	{"ricoh", "Ricoh"}, {"xerox", "Xerox"}, {"samsung", "Samsung"},
	{"oki", "OKI"}, {"sharp", "Sharp"}, {"konica", "Konica Minolta"},
	{"zebra", "Zebra"}, {"toshiba", "Toshiba"}, {"dell", "Dell"}, {"pantum", "Pantum"},
}

func printerVendor(model string) string {
	lower := strings.ToLower(model)
	for _, v := range printerVendors {
		if strings.HasPrefix(lower, v.prefix) {
			return v.vendor
		}
	}
	return ""
}

// pjl interroge une imprimante en PJL (« INFO ID ») : la requête, encadrée
// par la séquence UEL, ne lance aucune impression sur une imprimante
// PJL/PCL/PostScript.
func (pr *prober) pjl() bool {
	if pr.opts.SkipPJL {
		pr.p.Service = "jetdirect"
		return true
	}
	conn, err := pr.dial()
	if err != nil {
		return false
	}
	defer conn.Close()
	const uel = "\x1b%-12345X"
	if send(conn, []byte(uel+"@PJL INFO ID\r\n"+uel), pr.opts.Timeout) != nil {
		return false
	}
	wait := pr.opts.Timeout
	if wait > 2*time.Second {
		wait = 2 * time.Second
	}
	data := readSome(conn, wait, 2048)
	if bytes.HasPrefix(data, []byte("HTTP/")) {
		// Ce n'est pas une imprimante mais un service web (exportateur de
		// métriques, par exemple).
		conn.Close()
		return pr.http(false)
	}
	pr.p.Service = "jetdirect"
	pr.hint(HintType, model.TypePrinter)
	if m := pjlRe.FindSubmatch(data); m != nil {
		id := clean(string(m[1]), 120)
		pr.p.Product = id
		pr.set("pjl.id", id)
		pr.hint(HintModel, id)
		pr.hint(HintVendor, printerVendor(id))
	}
	return true
}

// ---- IPP ------------------------------------------------------------------------

// ippRequest construit une requête Get-Printer-Attributes (lecture seule).
func ippRequest(printerURI string) []byte {
	var b []byte
	attr := func(tag byte, name, value string) {
		b = append(b, tag)
		b = binary.BigEndian.AppendUint16(b, uint16(len(name)))
		b = append(b, name...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(value)))
		b = append(b, value...)
	}
	b = append(b, 0x02, 0x00) // IPP 2.0
	b = append(b, 0x00, 0x0b) // Get-Printer-Attributes
	b = append(b, 0, 0, 0, 1) // request-id
	b = append(b, 0x01)       // operation-attributes-tag
	attr(0x47, "attributes-charset", "utf-8")
	attr(0x48, "attributes-natural-language", "en")
	attr(0x45, "printer-uri", printerURI)
	attr(0x44, "requested-attributes", "printer-make-and-model")
	for _, name := range []string{"printer-name", "printer-info", "printer-location", "printer-device-id", "printer-state"} {
		attr(0x44, "", name)
	}
	return append(b, 0x03) // end-of-attributes-tag
}

// parseIPP extrait la première valeur textuelle de chaque attribut.
func parseIPP(b []byte) map[string]string {
	out := make(map[string]string)
	if len(b) < 9 {
		return out
	}
	b = b[8:]
	for len(b) > 0 {
		tag := b[0]
		b = b[1:]
		if tag == 0x03 {
			break
		}
		if tag < 0x10 {
			continue // délimiteur de groupe
		}
		if len(b) < 2 {
			break
		}
		nameLen := int(binary.BigEndian.Uint16(b))
		b = b[2:]
		if nameLen > len(b) {
			break
		}
		name := string(b[:nameLen])
		b = b[nameLen:]
		if len(b) < 2 {
			break
		}
		valLen := int(binary.BigEndian.Uint16(b))
		b = b[2:]
		if valLen > len(b) {
			break
		}
		value := b[:valLen]
		b = b[valLen:]
		// Seuls les types texte (0x41-0x49) nous intéressent ; un nom vide
		// signale une valeur supplémentaire de l'attribut précédent.
		if name != "" && tag >= 0x41 && tag <= 0x49 {
			if _, dup := out[name]; !dup {
				out[name] = string(value)
			}
		}
	}
	return out
}

func (pr *prober) ipp() bool {
	useTLS := false
	if !pr.http(false) {
		if !pr.http(true) {
			return false
		}
		useTLS = true
	} else if pr.p.TLS {
		useTLS = true
	}
	pr.p.Service = "ipp"

	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	client := pr.newHTTPClient()
	defer client.CloseIdleConnections()
	body := ippRequest("ipp://" + pr.addr() + "/ipp/print")
	resp, data, err := pr.httpDo(client, http.MethodPost, scheme+"://"+pr.addr()+"/ipp/print", body,
		map[string]string{"Content-Type": "application/ipp"})
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "application/ipp") {
		return true
	}
	attrs := parseIPP(data)
	pr.set("ipp.makeModel", attrs["printer-make-and-model"])
	pr.set("ipp.name", attrs["printer-name"])
	pr.set("ipp.info", attrs["printer-info"])
	pr.set("ipp.location", attrs["printer-location"])
	pr.set("ipp.deviceId", attrs["printer-device-id"])
	if mm := clean(attrs["printer-make-and-model"], 120); mm != "" {
		pr.p.Product = mm
		pr.p.Version = ""
		// L'information IPP prime sur ce que la page web a laissé deviner.
		pr.set(HintType, model.TypePrinter)
		pr.set(HintModel, mm)
		pr.set(HintVendor, printerVendor(mm))
	}
	return true
}

// ---- LDAP -----------------------------------------------------------------------

// ldapRootDSE construit une recherche anonyme de la racine de l'annuaire
// (base vide, portée « base », filtre objectClass=*).
func ldapRootDSE() []byte {
	attrs := []string{
		"defaultNamingContext", "rootDomainNamingContext", "dnsHostName",
		"serverName", "domainFunctionality", "forestFunctionality",
		"namingContexts", "supportedExtension", "vendorName", "vendorVersion",
		"objectClass",
	}
	var attrSeq []byte
	for _, a := range attrs {
		attrSeq = append(attrSeq, der(0x04, []byte(a))...)
	}
	var search []byte
	search = append(search, der(0x04, nil)...)                   // baseObject
	search = append(search, 0x0a, 0x01, 0x00)                    // scope : base
	search = append(search, 0x0a, 0x01, 0x00)                    // derefAliases : jamais
	search = append(search, 0x02, 0x01, 0x00)                    // sizeLimit
	search = append(search, 0x02, 0x01, 0x05)                    // timeLimit : 5 s
	search = append(search, 0x01, 0x01, 0x00)                    // typesOnly : faux
	search = append(search, der(0x87, []byte("objectClass"))...) // filtre : présent
	search = append(search, der(0x30, attrSeq)...)
	return der(0x30, append([]byte{0x02, 0x01, 0x01}, der(0x63, search)...))
}

// berNext lit un élément BER en tête de b et retourne son étiquette, son
// contenu et le reste.
func berNext(b []byte) (tag byte, content, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	tag = b[0]
	n := int(b[1])
	off := 2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 3 || len(b) < 2+k {
			return 0, nil, nil, false
		}
		n = 0
		for i := 0; i < k; i++ {
			n = n<<8 | int(b[2+i])
		}
		off = 2 + k
	}
	if off+n > len(b) {
		return 0, nil, nil, false
	}
	return tag, b[off : off+n], b[off+n:], true
}

// readLDAPMessage lit un LDAPMessage complet (borné à 256 Kio).
func (pr *prober) readLDAPMessage(conn net.Conn) ([]byte, error) {
	hdr, err := readN(conn, 2, pr.opts.Timeout)
	if err != nil {
		return nil, err
	}
	n := int(hdr[1])
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 3 {
			return nil, errTooLarge
		}
		lb, err := readN(conn, k, pr.opts.Timeout)
		if err != nil {
			return nil, err
		}
		n = 0
		for _, c := range lb {
			n = n<<8 | int(c)
		}
	}
	if n > 256<<10 {
		return nil, errTooLarge
	}
	return readN(conn, n, pr.opts.Timeout)
}

// parseLDAPEntry extrait les attributs d'un SearchResultEntry.
func parseLDAPEntry(msg []byte) (map[string][]string, byte) {
	// messageID
	_, _, rest, ok := berNext(msg)
	if !ok {
		return nil, 0
	}
	opTag, op, _, ok := berNext(rest)
	if !ok {
		return nil, 0
	}
	if opTag != 0x64 {
		return nil, opTag
	}
	_, _, rest, ok = berNext(op) // objectName
	if !ok {
		return nil, opTag
	}
	_, attrs, _, ok := berNext(rest)
	if !ok {
		return nil, opTag
	}
	out := make(map[string][]string)
	for len(attrs) > 0 {
		var attr []byte
		_, attr, attrs, ok = berNext(attrs)
		if !ok {
			break
		}
		_, name, valSet, ok := berNext(attr)
		if !ok {
			continue
		}
		_, vals, _, ok := berNext(valSet)
		if !ok {
			continue
		}
		key := strings.ToLower(string(name))
		for len(vals) > 0 && len(out[key]) < 64 {
			var v []byte
			_, v, vals, ok = berNext(vals)
			if !ok {
				break
			}
			out[key] = append(out[key], string(v))
		}
	}
	return out, opTag
}

// adLevels : niveaux fonctionnels Active Directory.
var adLevels = map[string]string{
	"0": "2000", "1": "2003 interim", "2": "2003", "3": "2008", "4": "2008 R2",
	"5": "2012", "6": "2012 R2", "7": "2016", "10": "2025",
}

func (pr *prober) ldap(useTLS bool) bool {
	var conn net.Conn
	var err error
	if useTLS {
		conn, err = pr.dialTLS()
	} else {
		conn, err = pr.dial()
	}
	if err != nil {
		return false
	}
	defer conn.Close()
	if send(conn, ldapRootDSE(), pr.opts.Timeout) != nil {
		return false
	}
	var attrs map[string][]string
	valid := false
	for i := 0; i < 4; i++ {
		msg, err := pr.readLDAPMessage(conn)
		if err != nil {
			break
		}
		entry, op := parseLDAPEntry(msg)
		if op == 0x64 || op == 0x65 {
			valid = true
		}
		if entry != nil {
			attrs = entry
		}
		if op != 0x64 {
			break // SearchResultDone ou autre : fin
		}
	}
	if !valid {
		return false
	}
	pr.p.Service = "ldap"
	if useTLS {
		pr.p.Service = "ldaps"
	}
	first := func(name string) string {
		if v := attrs[strings.ToLower(name)]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	nc := first("defaultNamingContext")
	pr.set("ldap.defaultNamingContext", nc)
	pr.set("ldap.domain", dnToDomain(nc))
	pr.set("ldap.forest", dnToDomain(first("rootDomainNamingContext")))
	pr.set("ldap.dnsHostName", first("dnsHostName"))
	pr.set("ldap.vendor", first("vendorName"))
	level := first("domainFunctionality")
	pr.set("ldap.domainFunctionality", level)

	for _, oid := range attrs["supportedextension"] {
		if oid == "1.3.6.1.4.1.1466.20037" && !useTLS {
			pr.set("starttls", "true")
			pr.p.TLS = true
		}
	}
	switch {
	case nc != "" && first("dnsHostName") != "" && level != "":
		// Ces trois attributs réunis signent un contrôleur de domaine.
		pr.set("ldap.dc", "true")
		pr.p.Product = "Microsoft Active Directory"
		if name, ok := adLevels[level]; ok {
			pr.p.Version = "level " + name
		}
		pr.hints(model.TypeServer, "Microsoft", "Windows")
	case first("vendorName") != "":
		pr.p.Product = first("vendorName")
		pr.p.Version = first("vendorVersion")
	default:
		for _, oc := range attrs["objectclass"] {
			if strings.EqualFold(oc, "OpenLDAProotDSE") {
				pr.p.Product = "OpenLDAP"
			}
		}
		if pr.p.Product == "" {
			pr.p.Product = "LDAP"
		}
	}
	return true
}

// dnToDomain convertit « DC=corp,DC=example,DC=com » en « corp.example.com ».
func dnToDomain(dn string) string {
	var parts []string
	for _, rdn := range strings.Split(dn, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(rdn), "=")
		if ok && strings.EqualFold(k, "DC") {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, ".")
}

// ---- Microsoft SQL Server ---------------------------------------------------------

// mssqlPrelogin construit le paquet TDS PRELOGIN.
func mssqlPrelogin() []byte {
	payload := []byte{
		0x00, 0x00, 0x1a, 0x00, 0x06, // VERSION    : décalage 26, longueur 6
		0x01, 0x00, 0x20, 0x00, 0x01, // ENCRYPTION : décalage 32, longueur 1
		0x02, 0x00, 0x21, 0x00, 0x01, // INSTOPT    : décalage 33, longueur 1
		0x03, 0x00, 0x22, 0x00, 0x04, // THREADID   : décalage 34, longueur 4
		0x04, 0x00, 0x26, 0x00, 0x01, // MARS       : décalage 38, longueur 1
		0xff,
		0x10, 0x00, 0x00, 0x00, 0x00, 0x00, // version du client
		0x02,                   // chiffrement non pris en charge par le client
		0x00,                   // instance
		0x00, 0x00, 0x00, 0x00, // identifiant de fil
		0x00, // MARS
	}
	hdr := []byte{0x12, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00}
	binary.BigEndian.PutUint16(hdr[2:], uint16(len(hdr)+len(payload)))
	return append(hdr, payload...)
}

var mssqlNames = map[byte]string{8: "2000", 9: "2005", 11: "2012", 12: "2014", 13: "2016", 14: "2017", 15: "2019", 16: "2022", 17: "2025"}

func (pr *prober) mssql() bool {
	conn, err := pr.dial()
	if err != nil {
		return false
	}
	defer conn.Close()
	if send(conn, mssqlPrelogin(), pr.opts.Timeout) != nil {
		return false
	}
	hdr, err := readN(conn, 8, pr.opts.Timeout)
	if err != nil || hdr[0] != 0x04 {
		return false
	}
	n := int(binary.BigEndian.Uint16(hdr[2:])) - 8
	if n < 6 || n > 4096 {
		return false
	}
	payload, err := readN(conn, n, pr.opts.Timeout)
	if err != nil {
		return false
	}
	pr.p.Service = "mssql"
	pr.p.Product = "Microsoft SQL Server"
	for i := 0; i+5 <= len(payload) && payload[i] != 0xff; i += 5 {
		off := int(binary.BigEndian.Uint16(payload[i+1:]))
		length := int(binary.BigEndian.Uint16(payload[i+3:]))
		if off+length > len(payload) {
			break
		}
		switch payload[i] {
		case 0x00: // VERSION
			if length >= 4 {
				v := payload[off:]
				major, minor := v[0], v[1]
				build := binary.BigEndian.Uint16(v[2:])
				pr.p.Version = fmt.Sprintf("%d.%d.%d", major, minor, build)
				name := mssqlNames[major]
				if major == 10 {
					name = "2008"
					if minor >= 50 {
						name = "2008 R2"
					}
				}
				if name != "" {
					pr.p.Product = "Microsoft SQL Server " + name
				}
			}
		case 0x01: // ENCRYPTION
			if length >= 1 {
				switch payload[off] {
				case 0x00:
					pr.set("mssql.encryption", "off")
				case 0x01:
					pr.set("mssql.encryption", "on")
				case 0x02:
					pr.set("mssql.encryption", "unsupported")
				case 0x03:
					pr.set("mssql.encryption", "required")
				}
			}
		}
	}
	return true
}

// ---- MQTT -----------------------------------------------------------------------

func (pr *prober) mqtt(useTLS bool) bool {
	var conn net.Conn
	var err error
	if useTLS {
		conn, err = pr.dialTLS()
	} else {
		conn, err = pr.dial()
	}
	if err != nil {
		return false
	}
	defer conn.Close()

	// CONNECT MQTT 3.1.1, session propre, sans identifiants. Aucun abonnement
	// ni publication n'est fait.
	clientID := "lanterne-prb"
	pkt := []byte{0x10, byte(10 + 2 + len(clientID)), 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02, 0x00, 0x1e, 0x00, byte(len(clientID))}
	pkt = append(pkt, clientID...)
	if send(conn, pkt, pr.opts.Timeout) != nil {
		return false
	}
	resp, err := readN(conn, 4, pr.opts.Timeout)
	if err != nil || resp[0] != 0x20 || resp[1] != 0x02 {
		return false
	}
	pr.p.Service = "mqtt"
	if useTLS {
		pr.p.Service = "mqtts"
	}
	pr.p.Product = "MQTT broker"
	switch resp[3] {
	case 0:
		pr.set("mqtt.auth", "none")
		_ = send(conn, []byte{0xe0, 0x00}, time.Second) // DISCONNECT
	case 4, 5:
		pr.set("mqtt.auth", "required")
	default:
		pr.set("mqtt.returnCode", strconv.Itoa(int(resp[3])))
	}
	return true
}

// ---- API MikroTik -----------------------------------------------------------------

func (pr *prober) mikrotikAPI(useTLS bool) bool {
	var conn net.Conn
	var err error
	if useTLS {
		conn, err = pr.dialTLS()
	} else {
		conn, err = pr.dial()
	}
	if err != nil {
		return false
	}
	defer conn.Close()
	// Phrase « /login » sans paramètres : un routeur RouterOS répond toujours
	// par une phrase !done, !trap ou !fatal.
	if send(conn, []byte("\x06/login\x00"), pr.opts.Timeout) != nil {
		return false
	}
	data := readSome(conn, pr.opts.Timeout, 512)
	if !bytes.Contains(data, []byte("!done")) && !bytes.Contains(data, []byte("!trap")) && !bytes.Contains(data, []byte("!fatal")) {
		return false
	}
	pr.p.Service = "mikrotik-api"
	if useTLS {
		pr.p.Service = "mikrotik-api-ssl"
	}
	pr.p.Product = "MikroTik RouterOS API"
	pr.hints(model.TypeRouter, "MikroTik", "RouterOS")
	return true
}

// ---- DNS ------------------------------------------------------------------------

var dnsRules = []rule{
	rx(`pi-hole`, "Pi-hole", "", "", "", "Linux"),
	rx(`dnsmasq-([\w.]+)`, "dnsmasq", "$1", "", "", ""),
	rx(`unbound ([\d.]+)`, "Unbound", "$1", "", "", ""),
	rx(`PowerDNS.* ([\d.]+)`, "PowerDNS", "$1", "", "", ""),
	rx(`Microsoft`, "Microsoft DNS", "", "", "", "Windows"),
	rx(`Knot`, "Knot DNS", "", "", "", ""),
	rx(`AdGuard`, "AdGuard Home", "", "", "", ""),
	rx(`^(9\.[\d.]+\S*)|BIND ([\d.]+)`, "BIND", "$1$2", "", "", ""),
}

// dnsVersion envoie la requête « version.bind » (classe CHAOS, type TXT) sur
// TCP : la plupart des résolveurs y répondent par leur nom et leur version.
func (pr *prober) dnsVersion() bool {
	conn, err := pr.dial()
	if err != nil {
		return false
	}
	defer conn.Close()
	query := []byte{
		0x4c, 0x4e, // identifiant
		0x00, 0x00, // requête standard
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		7, 'v', 'e', 'r', 's', 'i', 'o', 'n', 4, 'b', 'i', 'n', 'd', 0,
		0x00, 0x10, // TXT
		0x00, 0x03, // CHAOS
	}
	msg := append([]byte{byte(len(query) >> 8), byte(len(query))}, query...)
	if send(conn, msg, pr.opts.Timeout) != nil {
		return false
	}
	hdr, err := readN(conn, 2, pr.opts.Timeout)
	if err != nil {
		return false
	}
	n := int(binary.BigEndian.Uint16(hdr))
	if n < 12 || n > 4096 {
		return false
	}
	resp, err := readN(conn, n, pr.opts.Timeout)
	if err != nil || resp[0] != 0x4c || resp[1] != 0x4e || resp[2]&0x80 == 0 {
		return false
	}
	pr.p.Service = "dns"
	if txt := dnsFirstTXT(resp); txt != "" {
		pr.set("dns.version", txt)
		if !pr.match(dnsRules, txt) {
			pr.p.Product = clean(txt, 80)
		}
	}
	return true
}

// dnsFirstTXT retourne le premier enregistrement TXT de la section réponse.
func dnsFirstTXT(msg []byte) string {
	if len(msg) < 12 {
		return ""
	}
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	skipName := func() bool {
		for off < len(msg) {
			l := int(msg[off])
			switch {
			case l == 0:
				off++
				return true
			case l&0xC0 == 0xC0:
				off += 2
				return off <= len(msg)
			default:
				off += 1 + l
			}
		}
		return false
	}
	for i := 0; i < qd; i++ {
		if !skipName() || off+4 > len(msg) {
			return ""
		}
		off += 4
	}
	for i := 0; i < an; i++ {
		if !skipName() || off+10 > len(msg) {
			return ""
		}
		typ := binary.BigEndian.Uint16(msg[off:])
		rdLen := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+rdLen > len(msg) {
			return ""
		}
		if typ == 16 && rdLen > 1 {
			l := int(msg[off])
			if 1+l <= rdLen {
				return string(msg[off+1 : off+1+l])
			}
		}
		off += rdLen
	}
	return ""
}

// ---- AFP (partage de fichiers Apple) ------------------------------------------------

func (pr *prober) afp() bool {
	conn, err := pr.dial()
	if err != nil {
		return false
	}
	defer conn.Close()
	// DSIGetStatus : informations publiques du serveur, sans session.
	req := make([]byte, 16)
	req[1] = 0x03
	req[3] = 0x01
	if send(conn, req, pr.opts.Timeout) != nil {
		return false
	}
	hdr, err := readN(conn, 16, pr.opts.Timeout)
	if err != nil || hdr[0] != 0x01 || hdr[1] != 0x03 {
		return false
	}
	n := int(binary.BigEndian.Uint32(hdr[8:]))
	if n < 11 || n > 16<<10 {
		return false
	}
	payload, err := readN(conn, n, pr.opts.Timeout)
	if err != nil {
		return false
	}
	pascal := func(off int) string {
		if off < 0 || off >= len(payload) {
			return ""
		}
		l := int(payload[off])
		if off+1+l > len(payload) {
			return ""
		}
		return string(payload[off+1 : off+1+l])
	}
	pr.p.Service = "afp"
	pr.p.Product = "Apple Filing Protocol"
	machine := pascal(int(binary.BigEndian.Uint16(payload)))
	pr.set("afp.server", pascal(10))
	pr.set("afp.machine", machine)
	lower := strings.ToLower(machine)
	switch {
	case strings.HasPrefix(lower, "netatalk"):
		pr.p.Product = "Netatalk"
		pr.p.Version = strings.TrimPrefix(lower, "netatalk")
	case strings.HasPrefix(lower, "timecapsule"), strings.HasPrefix(lower, "airport"):
		pr.hints(model.TypeNAS, "Apple", "")
		pr.hint(HintModel, machine)
	case strings.HasPrefix(lower, "mac"), strings.HasPrefix(lower, "imac"), strings.HasPrefix(lower, "xserve"), strings.HasPrefix(lower, "powermac"):
		pr.hints(model.TypeComputer, "Apple", "macOS")
		pr.hint(HintModel, machine)
	}
	return true
}

// ---- SIP ------------------------------------------------------------------------

var sipRules = []rule{
	rx(`FRITZ!OS|FRITZ!Box`, "AVM FRITZ!Box SIP", "", model.TypeRouter, "AVM", "FRITZ!OS"),
	rx(`(Yealink) ?(SIP-[\w]+)?`, "Yealink $2", "", model.TypeVoIP, "Yealink", ""),
	rx(`(Grandstream) ?([\w\-]+)?`, "Grandstream $2", "", model.TypeVoIP, "Grandstream", ""),
	rx(`snom ?([\w]+)?`, "Snom $1", "", model.TypeVoIP, "Snom", ""),
	rx(`Polycom|PolycomVVX|Poly\b`, "Polycom", "", model.TypeVoIP, "Poly", ""),
	rx(`Cisco|Linksys/SPA`, "Cisco SIP", "", model.TypeVoIP, "Cisco", ""),
	rx(`Gigaset`, "Gigaset", "", model.TypeVoIP, "Gigaset", ""),
	rx(`Fanvil`, "Fanvil", "", model.TypeVoIP, "Fanvil", ""),
	rx(`Aastra|Mitel`, "Mitel", "", model.TypeVoIP, "Mitel", ""),
	rx(`Avaya`, "Avaya", "", model.TypeVoIP, "Avaya", ""),
	rx(`Panasonic`, "Panasonic SIP", "", model.TypeVoIP, "Panasonic", ""),
	rx(`Akuvox|2N |Htek|Alcatel|Unify|OpenScape|Auerswald|Wildix`, "SIP phone", "", model.TypeVoIP, "", ""),
	rx(`Asterisk(?: PBX)? ?([\d.]+)?`, "Asterisk", "$1", model.TypeVoIP, "", ""),
	rx(`FPBX-([\d.]+)`, "FreePBX", "$1", model.TypeVoIP, "", ""),
	rx(`FreeSWITCH`, "FreeSWITCH", "", model.TypeVoIP, "", ""),
	rx(`3CX`, "3CX", "", model.TypeVoIP, "3CX", ""),
	rx(`kamailio|OpenSIPS`, "SIP proxy", "", model.TypeVoIP, "", ""),
	rx(`Wazo|XiVO`, "Wazo", "", model.TypeVoIP, "", ""),
}

// sip envoie une requête OPTIONS (ne fait sonner aucun poste) et lit
// l'en-tête Server ou User-Agent de la réponse.
func (pr *prober) sip(useTLS bool) bool {
	var conn net.Conn
	var err error
	transport := "TCP"
	if useTLS {
		conn, err = pr.dialTLS()
		transport = "TLS"
	} else {
		conn, err = pr.dial()
	}
	if err != nil {
		return false
	}
	defer conn.Close()
	tag := make([]byte, 6)
	_, _ = rand.Read(tag)
	id := hex.EncodeToString(tag)
	local := "lanterne.invalid"
	req := "OPTIONS sip:" + pr.ip + " SIP/2.0\r\n" +
		"Via: SIP/2.0/" + transport + " " + local + ";branch=z9hG4bK" + id + "\r\n" +
		"Max-Forwards: 70\r\n" +
		"From: <sip:lanterne@" + local + ">;tag=" + id + "\r\n" +
		"To: <sip:" + pr.ip + ">\r\n" +
		"Call-ID: " + id + "@" + local + "\r\n" +
		"CSeq: 1 OPTIONS\r\n" +
		"Contact: <sip:lanterne@" + local + ">\r\n" +
		"Accept: application/sdp\r\n" +
		"Content-Length: 0\r\n\r\n"
	if send(conn, []byte(req), pr.opts.Timeout) != nil {
		return false
	}
	data := readSome(conn, pr.opts.Timeout, maxRead)
	if !bytes.HasPrefix(data, []byte("SIP/2.0")) {
		return false
	}
	pr.p.Service = "sip"
	if useTLS {
		pr.p.Service = "sips"
	}
	pr.p.Banner = firstLine(data)
	hdr := parseHeaders(data)
	agent := hdr["server"]
	if agent == "" {
		agent = hdr["user-agent"]
	}
	if agent != "" {
		pr.set("sip.agent", agent)
		if !pr.match(sipRules, agent) {
			pr.p.Product = agent
		}
	}
	// À défaut d'indice plus précis (une box répond aussi en SIP), tout ce
	// qui parle SIP relève de la téléphonie.
	pr.hint(HintType, model.TypeVoIP)
	return true
}

// ---- Redis ----------------------------------------------------------------------

func (pr *prober) redis() bool {
	conn, err := pr.dial()
	if err != nil {
		return false
	}
	defer conn.Close()
	if send(conn, []byte("PING\r\n"), pr.opts.Timeout) != nil {
		return false
	}
	data := readSome(conn, pr.opts.Timeout, 512)
	switch {
	case bytes.HasPrefix(data, []byte("+PONG")):
		pr.set("redis.auth", "none")
	case bytes.HasPrefix(data, []byte("-NOAUTH")):
		pr.set("redis.auth", "required")
	case bytes.HasPrefix(data, []byte("-DENIED")):
		pr.set("redis.auth", "protected")
	default:
		return false
	}
	pr.p.Service = "redis"
	pr.p.Product = "Redis"
	return true
}
