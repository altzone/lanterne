// Package services identifie le service derrière un port ouvert (bannière,
// HTTP, SSH, SMB, RDP...). Toutes les sondes sont inoffensives : aucune
// authentification n'est tentée, aucune donnée n'est modifiée.
package services

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/model"
)

// Options règle l'identification.
type Options struct {
	Timeout  time.Duration // délai par opération réseau (3 s par défaut)
	Hostname string        // nom connu de l'hôte (SNI), facultatif
	// SkipPJL désactive la requête PJL sur les ports d'impression brute
	// (9100-9107). La requête n'imprime rien sur une imprimante PJL/PCL/
	// PostScript, mais une imprimante de tickets ESC/POS pourrait l'imprimer
	// telle quelle.
	SkipPJL bool
}

// Clés de Port.Extra servant d'indices au classement des équipements.
const (
	HintType   = "hint.type"   // code model.Type*
	HintVendor = "hint.vendor" // constructeur
	HintOS     = "hint.os"     // système d'exploitation
	HintModel  = "hint.model"  // modèle
)

const (
	maxBanner = 200  // longueur maximale de Port.Banner
	maxRead   = 8192 // lecture maximale d'une bannière brute
)

// Identify interroge un port TCP ouvert et décrit le service. Le résultat
// porte toujours Number et Proto ; le reste dépend de ce que le service a
// bien voulu révéler.
func Identify(ctx context.Context, ip string, port int, opts Options) model.Port {
	return identify(ctx, ip, port, opts, "")
}

// swallowPanics : en production, une réponse malformée ne doit jamais faire
// tomber le scan. Les tests le désactivent pour voir les défauts.
var swallowPanics = true

// identify réalise l'identification. target, s'il est renseigné, remplace
// l'adresse de connexion (tests : le port logique reste celui demandé).
func identify(ctx context.Context, ip string, port int, opts Options, target string) (p model.Port) {
	p = model.Port{Number: port, Proto: "tcp", Service: ServiceName(port)}
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	overall := 5 * opts.Timeout
	if overall < 6*time.Second {
		overall = 6 * time.Second
	}
	if overall > 30*time.Second {
		overall = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, overall)
	defer cancel()

	pr := &prober{ctx: ctx, ip: ip, port: port, opts: opts, p: &p, target: target}
	defer func() {
		if swallowPanics {
			// On garde ce qui a été collecté jusque-là.
			if r := recover(); r != nil {
				crashlog.Report("identification d'un service", fmt.Sprintf("panique : %v", r), string(debug.Stack()))
			}
		}
		pr.finish()
	}()
	pr.run()
	return p
}

// prober porte l'état d'une identification.
type prober struct {
	ctx    context.Context
	ip     string
	port   int
	opts   Options
	p      *model.Port
	target string // adresse de connexion de substitution (tests)
}

// addr est l'adresse logique du service (celle qui figure dans les requêtes).
func (pr *prober) addr() string { return net.JoinHostPort(pr.ip, strconv.Itoa(pr.port)) }

// dialAddr est l'adresse réellement contactée.
func (pr *prober) dialAddr() string {
	if pr.target != "" {
		return pr.target
	}
	return pr.addr()
}

// dial ouvre une connexion TCP vers le port. La connexion porte l'échéance
// globale de l'identification et se ferme d'elle-même si ctx est annulé :
// aucune lecture ne peut donc bloquer au-delà.
func (pr *prober) dial() (net.Conn, error) {
	d := net.Dialer{Timeout: pr.opts.Timeout}
	conn, err := d.DialContext(pr.ctx, "tcp", pr.dialAddr())
	if err != nil {
		return nil, err
	}
	if dl, ok := pr.ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	cc := &ctxConn{Conn: conn}
	cc.stop = context.AfterFunc(pr.ctx, func() { _ = conn.Close() })
	return cc, nil
}

// ctxConn lie la durée de vie d'une connexion à un contexte.
type ctxConn struct {
	net.Conn
	stop func() bool
}

func (c *ctxConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

// dialTLS ouvre une connexion TLS (sans vérification du certificat : on
// identifie, on n'authentifie pas).
func (pr *prober) dialTLS() (*tls.Conn, error) {
	conn, err := pr.dial()
	if err != nil {
		return nil, err
	}
	tc, err := pr.handshake(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return tc, nil
}

// handshake négocie TLS sur une connexion existante.
func (pr *prober) handshake(conn net.Conn) (*tls.Conn, error) {
	tc := tls.Client(conn, pr.tlsConfig())
	_ = conn.SetDeadline(time.Now().Add(pr.opts.Timeout))
	if err := tc.HandshakeContext(pr.ctx); err != nil {
		return nil, err
	}
	if dl, ok := pr.ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	pr.noteTLS(tc)
	return tc, nil
}

// tlsConfig accepte volontairement les anciennes versions et suites : les
// équipements embarqués ne proposent souvent rien d'autre.
func (pr *prober) tlsConfig() *tls.Config {
	cfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // identification, pas authentification
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       allCipherSuites(),
	}
	if h := pr.opts.Hostname; h != "" && net.ParseIP(h) == nil {
		cfg.ServerName = h
	}
	return cfg
}

// allCipherSuites retourne toutes les suites connues de crypto/tls, y compris
// celles qui sont désactivées par défaut.
func allCipherSuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

// noteTLS marque le port comme parlant TLS et retient le nom du certificat,
// souvent le meilleur indice du nom de l'équipement.
func (pr *prober) noteTLS(tc *tls.Conn) {
	pr.p.TLS = true
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return
	}
	if cn := certs[0].Subject.CommonName; cn != "" {
		pr.set("tls.cn", cn)
	}
}

// set renseigne une clé de Extra (les valeurs vides sont ignorées).
func (pr *prober) set(key, value string) {
	value = clean(value, 256)
	if value == "" {
		return
	}
	if pr.p.Extra == nil {
		pr.p.Extra = make(map[string]string)
	}
	pr.p.Extra[key] = value
}

// hint renseigne un indice de classement sans écraser un indice déjà posé.
func (pr *prober) hint(key, value string) {
	if value == "" {
		return
	}
	if _, ok := pr.p.Extra[key]; ok {
		return
	}
	pr.set(key, value)
}

func (pr *prober) hints(typ, vendor, os string) {
	pr.hint(HintType, typ)
	pr.hint(HintVendor, vendor)
	pr.hint(HintOS, os)
}

// finish normalise le résultat avant de le rendre.
func (pr *prober) finish() {
	p := pr.p
	p.Banner = clean(p.Banner, maxBanner)
	p.Product = clean(p.Product, 120)
	p.Version = clean(p.Version, 60)
	p.Service = strings.TrimSpace(p.Service)
	if p.HTTP != nil {
		p.HTTP.Title = clean(p.HTTP.Title, 160)
		p.HTTP.Server = clean(p.HTTP.Server, 120)
		p.HTTP.PoweredBy = clean(p.HTTP.PoweredBy, 120)
		p.HTTP.Location = clean(p.HTTP.Location, 300)
		p.HTTP.AuthRealm = clean(p.HTTP.AuthRealm, 120)
		p.HTTP.Generator = clean(p.HTTP.Generator, 120)
	}
	if len(p.Extra) == 0 {
		p.Extra = nil
	}
}

// run choisit la sonde selon le port, puis retombe sur la sonde générique.
func (pr *prober) run() {
	port := pr.port
	if st, ok := passivePorts[port]; ok {
		// Ports reconnus sans rien envoyer.
		pr.p.Service = st.service
		pr.p.Product = st.product
		pr.hints(st.typ, st.vendor, st.os)
		return
	}

	var done bool
	switch {
	case port == 445:
		done = pr.smb(false)
	case port == 139:
		done = pr.smb(true)
	case port == 3389:
		done = pr.rdp()
	case port == 554 || port == 8554 || port == 10554:
		done = pr.rtsp()
	case port >= 9100 && port <= 9107:
		done = pr.pjl()
	case port == 631:
		done = pr.ipp()
	case port == 389 || port == 3268:
		done = pr.ldap(false)
	case port == 636 || port == 3269:
		done = pr.ldap(true)
	case port == 1433:
		done = pr.mssql()
	case port == 1883:
		done = pr.mqtt(false)
	case port == 8883:
		done = pr.mqtt(true)
	case port == 8728:
		done = pr.mikrotikAPI(false)
	case port == 8729:
		done = pr.mikrotikAPI(true)
	case port == 53:
		done = pr.dnsVersion()
	case port == 548:
		done = pr.afp()
	case port == 5060:
		done = pr.sip(false)
	case port == 5061:
		done = pr.sip(true)
	case port == 6379:
		done = pr.redis()
	case tlsFirstPorts[port]:
		done = pr.tlsThenInner()
		if !done {
			done = pr.http(false)
		}
	case httpFirstPorts[port]:
		done = pr.http(false)
	}
	if !done {
		pr.generic()
	}
}

// generic : attend une bannière spontanée ; à défaut, tente HTTP puis TLS.
func (pr *prober) generic() {
	conn, err := pr.dial()
	if err != nil {
		return
	}
	wait := pr.opts.Timeout
	if wait > 2*time.Second {
		wait = 2 * time.Second
	}
	data := readSome(conn, wait, maxRead)
	if len(data) > 0 {
		if looksLikeTLS(data) {
			conn.Close()
			pr.tlsThenInner()
			return
		}
		if !pr.classifyBanner(conn, data, false) {
			pr.p.Banner = firstLine(data)
		}
		conn.Close()
		return
	}

	// Le serveur attend que le client parle : requête HTTP minimale.
	_ = conn.SetWriteDeadline(time.Now().Add(pr.opts.Timeout))
	_, werr := conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	if werr == nil {
		data = readSome(conn, pr.opts.Timeout, maxRead)
	}
	conn.Close()

	switch {
	case bytes.HasPrefix(data, []byte("HTTP/")):
		if !pr.http(false) {
			pr.httpFromRaw(data)
		}
	case len(data) == 0 || looksLikeTLS(data):
		pr.tlsThenInner()
	default:
		if !pr.classifyBanner(nil, data, false) {
			pr.p.Banner = firstLine(data)
		}
	}
}

// tlsThenInner négocie TLS puis identifie le protocole transporté. Retourne
// false si le port ne parle pas TLS.
func (pr *prober) tlsThenInner() bool {
	// Une seule poignée de main décide si le port parle TLS : sur un port
	// muet, on n'attend ainsi qu'un seul délai.
	tc, err := pr.dialTLS()
	if err != nil {
		return false
	}
	defer func() { tc.Close() }()

	// HTTPS est de loin le cas le plus fréquent : hors des ports où le serveur
	// parle en premier (IMAPS, POP3S...), on commence par là.
	if !bannerOverTLSPorts[pr.port] {
		tc.Close()
		if pr.http(true) {
			return true
		}
		if tc, err = pr.dialTLS(); err != nil {
			pr.nameTLSFallback()
			return true
		}
	}

	wait := pr.opts.Timeout
	if wait > 1500*time.Millisecond {
		wait = 1500 * time.Millisecond
	}
	data := readSome(tc, wait, maxRead)
	if len(data) > 0 {
		if !pr.classifyBanner(tc, data, true) {
			pr.p.Banner = firstLine(data)
			pr.nameTLSFallback()
		}
		return true
	}
	if bannerOverTLSPorts[pr.port] {
		// Pas de bannière là où on en attendait une : peut-être du HTTPS.
		tc.Close()
		if pr.http(true) {
			return true
		}
	}
	pr.nameTLSFallback()
	return true
}

// nameTLSFallback nomme un service TLS dont le contenu reste inconnu.
func (pr *prober) nameTLSFallback() {
	if pr.p.Service == "" {
		pr.p.Service = "tls"
	}
}

// classifyBanner reconnaît un protocole à sa bannière. conn, s'il est non
// nil, permet de poursuivre le dialogue (EHLO, CAPA, négociation Telnet...).
// overTLS indique que la bannière a été lue dans un tunnel TLS.
func (pr *prober) classifyBanner(conn net.Conn, data []byte, overTLS bool) bool {
	line := firstLine(data)
	suffix := func(name string) string {
		if overTLS {
			if s, ok := tlsServiceNames[name]; ok {
				return s
			}
		}
		return name
	}
	switch {
	case bytes.HasPrefix(data, []byte("SSH-")):
		pr.sshBanner(line)
	case bytes.HasPrefix(data, []byte("RFB ")):
		pr.vncBanner(line)
	case bytes.HasPrefix(data, []byte("+OK")):
		pr.p.Service = suffix("pop3")
		pr.pop3Banner(conn, line, overTLS)
	case bytes.HasPrefix(data, []byte("* OK")), bytes.HasPrefix(data, []byte("* PREAUTH")), bytes.HasPrefix(data, []byte("* BYE")):
		pr.p.Service = suffix("imap")
		pr.imapBanner(conn, line, overTLS)
	case isReply220(data):
		if pr.looksSMTP(data) {
			pr.p.Service = suffix("smtp")
			pr.smtpBanner(conn, data, overTLS)
		} else {
			pr.p.Service = suffix("ftp")
			pr.ftpBanner(conn, data, overTLS)
		}
	case len(data) >= 3 && data[0] == 0xFF:
		pr.telnet(conn, data)
	case isMySQLGreeting(data):
		pr.mysqlGreeting(data)
	case bytes.HasPrefix(data, []byte("HTTP/")):
		pr.httpFromRaw(data)
	case bytes.HasPrefix(data, []byte("RTSP/")):
		pr.p.Service = "rtsp"
		pr.p.Banner = line
	case bytes.HasPrefix(data, []byte("SIP/2.0")):
		pr.p.Service = "sip"
		pr.p.Banner = line
	case bytes.HasPrefix(data, []byte("AMQP")):
		pr.p.Service = "amqp"
		pr.p.Banner = line
	case bytes.Equal(data, []byte{0x01, 0x00, 0x00, 0x00}):
		// Serveur de test de débit MikroTik (btest) : salue par 01 00 00 00.
		pr.p.Service = "bandwidth-test"
		pr.p.Product = "MikroTik bandwidth-test"
		pr.hints(model.TypeRouter, "MikroTik", "RouterOS")
	case telnetLike(data) && (pr.port == 23 || pr.port == 2323 || pr.port == 992):
		// Telnet sans négociation (équipements embarqués).
		pr.p.Service = suffix("telnet")
		pr.telnetText(string(data))
	default:
		return pr.textBanner(line)
	}
	return true
}

// textBanner applique la table de motifs aux bannières textuelles restantes.
func (pr *prober) textBanner(line string) bool {
	for i := range bannerRules {
		r := &bannerRules[i]
		m := r.re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		pr.p.Service = r.service
		pr.p.Banner = line
		pr.applyProduct(r.product, r.version, r.re, line)
		pr.hints(r.typ, r.vendor, r.os)
		return true
	}
	return false
}

// applyProduct renseigne Product/Version à partir de gabarits ($1, $2...)
// appliqués à la première correspondance de re dans src.
func (pr *prober) applyProduct(product, version string, re *regexp.Regexp, src string) {
	idx := re.FindStringSubmatchIndex(src)
	if idx == nil {
		return
	}
	if product != "" {
		if v := strings.TrimSpace(string(re.ExpandString(nil, product, src, idx))); v != "" {
			pr.p.Product = v
		}
	}
	if version != "" {
		if v := strings.TrimSpace(string(re.ExpandString(nil, version, src, idx))); v != "" {
			pr.p.Version = v
		}
	}
}

// ---- lecture et nettoyage ---------------------------------------------------

// readSome attend jusqu'à wait le premier octet, puis accumule ce qui suit
// tant que des données arrivent à moins de 250 ms d'intervalle, dans la limite
// de max octets. L'échéance globale de la connexion est rétablie ensuite.
func readSome(conn net.Conn, wait time.Duration, max int) []byte {
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 2048)
	deadline := time.Now().Add(wait)
	hard := time.Now().Add(wait + 2*time.Second)
	for len(buf) < max {
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			deadline = time.Now().Add(250 * time.Millisecond)
			if deadline.After(hard) {
				deadline = hard
			}
		}
		if err != nil || time.Now().After(hard) {
			break
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	if len(buf) > max {
		buf = buf[:max]
	}
	return buf
}

// readN lit exactement n octets (borné) avant l'échéance.
func readN(conn net.Conn, n int, wait time.Duration) ([]byte, error) {
	if n < 0 || n > 1<<20 {
		return nil, errTooLarge
	}
	buf := make([]byte, n)
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	defer conn.SetReadDeadline(time.Time{})
	read := 0
	for read < n {
		k, err := conn.Read(buf[read:])
		read += k
		if err != nil {
			return buf[:read], err
		}
	}
	return buf, nil
}

type probeError string

func (e probeError) Error() string { return string(e) }

const errTooLarge = probeError("réponse trop volumineuse")

// send écrit avec une échéance.
func send(conn net.Conn, data []byte, wait time.Duration) error {
	_ = conn.SetWriteDeadline(time.Now().Add(wait))
	_, err := conn.Write(data)
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

// looksLikeTLS reconnaît un enregistrement TLS (alerte ou poignée de main)
// renvoyé en réponse à du texte clair.
func looksLikeTLS(data []byte) bool {
	return len(data) >= 3 && (data[0] == 0x15 || data[0] == 0x16) && data[1] == 0x03 && data[2] <= 0x04
}

// firstLine retourne la première ligne non vide, nettoyée.
func firstLine(data []byte) string {
	for _, l := range bytes.Split(data, []byte("\n")) {
		if s := clean(string(l), maxBanner); s != "" {
			return s
		}
	}
	return ""
}

// clean rend une chaîne affichable : UTF-8 valide (Latin-1 converti), sans
// caractères de contrôle, espaces compactés, tronquée à max caractères.
func clean(s string, max int) string {
	if s == "" {
		return ""
	}
	if !utf8.ValidString(s) {
		s = latin1(s)
	}
	var b strings.Builder
	space := false
	count := 0
	for _, r := range s {
		if r == '\t' || r == '\n' || r == '\r' || r == ' ' || r == 0xA0 {
			space = b.Len() > 0
			continue
		}
		if r < 0x20 || r == 0x7F || r == utf8.RuneError || (r >= 0x80 && r < 0xA0) {
			continue
		}
		if space {
			b.WriteByte(' ')
			count++
			space = false
		}
		if count >= max {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

// latin1 interprète chaque octet comme un point de code ISO-8859-1.
func latin1(s string) string {
	r := make([]rune, len(s))
	for i := 0; i < len(s); i++ {
		r[i] = rune(s[i])
	}
	return string(r)
}

// utf16le décode une chaîne UTF-16 petit-boutiste (sans dépendance externe).
func utf16le(b []byte) string {
	var sb strings.Builder
	for i := 0; i+1 < len(b); i += 2 {
		u := rune(b[i]) | rune(b[i+1])<<8
		if u == 0 {
			break
		}
		if u >= 0xD800 && u < 0xDC00 && i+3 < len(b) {
			lo := rune(b[i+2]) | rune(b[i+3])<<8
			if lo >= 0xDC00 && lo < 0xE000 {
				u = 0x10000 + (u-0xD800)<<10 + (lo - 0xDC00)
				i += 2
			}
		}
		sb.WriteRune(u)
	}
	return sb.String()
}
