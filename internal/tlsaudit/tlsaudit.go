// Package tlsaudit audite un service SSL/TLS : versions, suites, certificat.
//
// L'audit ne fait qu'ouvrir des poignées de main : aucune donnée applicative
// n'est échangée. Les versions et suites que crypto/tls ne sait plus négocier
// (SSL 2.0, SSL 3.0, suites EXPORT, NULL, anonymes, DHE...) sont testées par
// des ClientHello construits à la main, en ne lisant que la réponse du
// serveur.
package tlsaudit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/model"
)

// Options règle l'audit.
type Options struct {
	ServerName string   // SNI ; vide = aucun
	Names      []string // noms connus de l'hôte à confronter au certificat (l'IP est toujours testée)
	StartTLS   string   // "", "smtp", "imap", "pop3", "ftp", "rdp", "ldap", "postgres" ou "auto" (déduit du port)
	Deep       bool     // teste chaque version et les suites faibles une à une
	Timeout    time.Duration
}

// Codes d'erreur placés en tête de TLSReport.Error, sous la forme
// « code: détail ». Le code est stable et peut être traduit par l'interface.
const (
	ErrConnect   = "connect_failed"   // connexion TCP impossible
	ErrStartTLS  = "starttls_failed"  // le serveur refuse ou ignore STARTTLS
	ErrHandshake = "handshake_failed" // aucune poignée de main n'a abouti
	ErrNoCert    = "no_certificate"   // poignée de main sans certificat (suite anonyme)
	ErrBadCert   = "bad_certificate"  // certificat présenté mais illisible
)

// DefaultTimeout est le délai par opération réseau quand Options.Timeout est nul.
const DefaultTimeout = 4 * time.Second

// rootsOverride remplace le magasin de racines du système (tests).
var rootsOverride *x509.CertPool

// swallowPanics : en production, une réponse malformée ne doit jamais faire
// tomber le scan. Les tests le désactivent.
var swallowPanics = true

// Audit ne retourne jamais nil : en cas d'échec, Error est renseigné.
func Audit(ctx context.Context, ip string, port int, opts Options) (rep *model.TLSReport) {
	rep = &model.TLSReport{Port: port, CheckedAt: time.Now()}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	startTLS := strings.ToLower(strings.TrimSpace(opts.StartTLS))
	if startTLS == "auto" {
		startTLS = StartTLSFor(port)
	}
	rep.StartTLS = startTLS
	if opts.ServerName != "" && net.ParseIP(opts.ServerName) == nil {
		rep.ServerName = opts.ServerName
	}

	// Borne globale : l'audit approfondi ouvre une vingtaine de connexions.
	overall := 4 * opts.Timeout
	if opts.Deep {
		overall = 20 * opts.Timeout
		if overall > 90*time.Second {
			overall = 90 * time.Second
		}
	}
	ctx, cancel := context.WithTimeout(ctx, overall)
	defer cancel()

	a := &auditor{
		ctx:      ctx,
		addr:     net.JoinHostPort(ip, strconv.Itoa(port)),
		ip:       ip,
		opts:     opts,
		startTLS: startTLS,
		sni:      rep.ServerName,
		now:      rep.CheckedAt,
	}
	defer func() {
		if swallowPanics {
			if r := recover(); r != nil {
				crashlog.Report("audit TLS", fmt.Sprintf("panique : %v", r), string(debug.Stack()))
				if rep.Error == "" && rep.Cert == nil {
					rep.Error = ErrHandshake + ": réponse inexploitable"
				}
			}
		}
	}()
	a.run(rep)
	return rep
}

// auditor porte l'état d'un audit.
type auditor struct {
	ctx      context.Context
	addr     string
	ip       string
	opts     Options
	startTLS string
	sni      string
	now      time.Time
}

func (a *auditor) run(rep *model.TLSReport) {
	// 1. Poignée de main principale : meilleure version et suite communes,
	// puis certificat.
	state, err := a.bestHandshake()
	var certs []*x509.Certificate
	switch {
	case err == nil:
		rep.NegotiatedVersion = versionName(state.Version)
		rep.NegotiatedCipher = suiteName(state.CipherSuite)
		rep.ALPN = state.NegotiatedProtocol
		certs = state.PeerCertificates
	default:
		var de *dialError
		if errors.As(err, &de) {
			// Pas de connexion ou pas de STARTTLS : inutile d'insister.
			rep.Error = de.Error()
			return
		}
		// crypto/tls n'a pas pu conclure (serveur limité à SSL 3.0, à des
		// suites DHE ou EXPORT...) : on relit la réponse à la main.
		res := a.legacyHello()
		if !res.ok {
			rep.Error = ErrHandshake + ": " + shortError(err)
			if !a.opts.Deep || !res.connected || res.timedOut {
				// Serveur muet ou injoignable : tester chaque version une à
				// une ne ferait qu'attendre autant de délais.
				return
			}
		} else {
			rep.NegotiatedVersion = versionName(res.version)
			rep.NegotiatedCipher = suiteName(res.suite)
			var perr error
			if certs, perr = parseCerts(res.certs); perr != nil {
				rep.Error = ErrBadCert + ": " + shortError(perr)
			}
		}
	}

	if len(certs) > 0 {
		a.certificates(rep, certs)
	} else if rep.Error == "" {
		rep.Error = ErrNoCert + ": le serveur n'a présenté aucun certificat"
	}

	// 2. Audit approfondi : chaque version, puis les suites faibles.
	if a.opts.Deep {
		a.deep(rep)
		if rep.Error != "" && anySupported(rep.Versions) && rep.Cert == nil && strings.HasPrefix(rep.Error, ErrHandshake) {
			// Une version ancienne répond tout de même : l'échec initial
			// n'est plus une erreur mais un constat.
			rep.Error = ErrNoCert + ": certificat illisible, seul un protocole obsolète répond"
		}
	}

	// 3. Constats et note.
	assess(rep)
}

func anySupported(versions []model.TLSVersion) bool {
	for _, v := range versions {
		if v.Supported {
			return true
		}
	}
	return false
}

// bestHandshake négocie avec tout ce que crypto/tls sait faire, de TLS 1.0 à
// TLS 1.3, toutes suites confondues.
func (a *auditor) bestHandshake() (*tls.ConnectionState, error) {
	cfg := a.config(tls.VersionTLS10, 0)
	if a.startTLS == "" {
		// ALPN n'a de sens que pour TLS direct (HTTPS le plus souvent).
		cfg.NextProtos = []string{"h2", "http/1.1"}
		state, err := a.handshake(cfg)
		if err == nil {
			return state, nil
		}
		var de *dialError
		if errors.As(err, &de) || isTimeout(err) || a.ctx.Err() != nil {
			return nil, err
		}
		// Certains serveurs non HTTP rompent si aucun protocole ALPN ne leur
		// convient : nouvel essai sans.
		cfg = a.config(tls.VersionTLS10, 0)
	}
	return a.handshake(cfg)
}

// config construit une configuration cliente bornée aux versions données
// (max = 0 : pas de plafond). La vérification du certificat est désactivée :
// elle est faite à part, pour distinguer chaque défaut.
func (a *auditor) config(min, max uint16) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // l'audit valide la chaîne lui-même
		ServerName:         a.sni,
		MinVersion:         min,
		MaxVersion:         max,
		CipherSuites:       goSuites,
	}
}

// goSuites : toutes les suites TLS 1.0-1.2 implémentées par crypto/tls, y
// compris celles qui sont désactivées par défaut.
var goSuites = func() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}()

// handshake ouvre une connexion (STARTTLS compris) et négocie TLS.
func (a *auditor) handshake(cfg *tls.Config) (*tls.ConnectionState, error) {
	conn, err := a.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(a.opts.Timeout))
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(a.ctx); err != nil {
		return nil, err
	}
	state := tc.ConnectionState()
	return &state, nil
}

// shortError réduit une erreur à une ligne courte.
func shortError(err error) string {
	msg := err.Error()
	msg = strings.TrimPrefix(msg, "remote error: ")
	if len(msg) > 160 {
		msg = msg[:160]
	}
	return msg
}

// ---- ports ------------------------------------------------------------------

// startTLSPorts : protocole STARTTLS usuel par port.
var startTLSPorts = map[int]string{
	21: "ftp", 25: "smtp", 110: "pop3", 143: "imap", 389: "ldap", 587: "smtp",
	2525: "smtp", 3268: "ldap", 3389: "rdp", 5432: "postgres",
}

// StartTLSFor retourne le protocole STARTTLS usuel d'un port ("" si TLS direct
// ou port non TLS).
func StartTLSFor(port int) string { return startTLSPorts[port] }

// directTLSPorts : ports qui parlent habituellement TLS dès la connexion.
var directTLSPorts = map[int]bool{
	443: true, 444: true, 465: true, 563: true, 636: true, 853: true, 990: true,
	992: true, 993: true, 995: true, 2083: true, 2087: true, 2376: true,
	3269: true, 4343: true, 4443: true, 5001: true, 5061: true, 5986: true,
	6443: true, 7443: true, 8006: true, 8043: true, 8443: true, 8729: true,
	8834: true, 8883: true, 9443: true, 10250: true, 10443: true, 16993: true,
	55443: true,
}

// usualStartTLSPorts : ports où STARTTLS est quasi systématique. Ceux où il
// n'est qu'une possibilité (FTP, LDAP, PostgreSQL) n'y figurent pas.
var usualStartTLSPorts = map[int]bool{25: true, 110: true, 143: true, 587: true, 3389: true}

// LikelyTLS indique si un port parle habituellement TLS (direct ou STARTTLS).
func LikelyTLS(port int) bool { return directTLSPorts[port] || usualStartTLSPorts[port] }

// startTLSServices : protocole STARTTLS d'un service identifié (nom de
// model.Port.Service).
var startTLSServices = map[string]string{
	"smtp": "smtp", "imap": "imap", "pop3": "pop3", "ftp": "ftp",
	"ldap": "ldap", "rdp": "rdp", "postgresql": "postgres",
}

// ForPort indique si un port identifié par le paquet services mérite un audit
// TLS et, si oui, la valeur d'Options.StartTLS à employer ("" : TLS direct).
// Contrairement à « auto », le choix repose sur le service reconnu et vaut
// donc aussi sur un port inhabituel.
func ForPort(p model.Port) (startTLS string, ok bool) {
	if p.Proto != "" && p.Proto != "tcp" {
		return "", false
	}
	// TLS négocié après un préambule en clair : STARTTLS annoncé par le
	// service, ou RDP en sécurité TLS ou NLA.
	if proto := startTLSServices[p.Service]; proto != "" && (p.Extra["starttls"] == "true" || p.Service == "rdp" && p.TLS) {
		return proto, true
	}
	if p.TLS {
		return "", true
	}
	// Port TLS usuel où l'identification n'a rien pu lire : l'audit sait
	// relire à la main ce que crypto/tls refuse (SSL 3.0, suites DHE ou
	// EXPORT, clés trop courtes).
	if directTLSPorts[p.Number] && p.HTTP == nil && p.Banner == "" {
		return "", true
	}
	return "", false
}
