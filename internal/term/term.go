// Package term ouvre des sessions de terminal vers un appareil : SSH, Telnet,
// ou une session fictive pour la démonstration. Il ne décide de rien : une
// session n'existe que parce que l'utilisateur l'a demandée, et rien n'y est
// tapé à sa place.
package term

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Protocoles pris en charge.
const (
	SSH    = "ssh"
	Telnet = "telnet"
)

// dialTimeout borne l'ouverture d'une connexion, poignée de main comprise.
const dialTimeout = 12 * time.Second

// Options décrit la session demandée.
type Options struct {
	Protocol string
	Host     string
	Port     int
	User     string
	Password string
	// Key est une clé privée au format OpenSSH ou PEM ; KeyPass sa phrase
	// secrète, si elle en a une.
	Key     []byte
	KeyPass string
	Cols    int
	Rows    int
	// Legacy admet les algorithmes retirés des réglages par défaut, que
	// seul du matériel ancien demande encore.
	Legacy bool
}

// Sink reçoit ce que la session produit. Data et Closed sont appelés depuis
// des goroutines de la session ; Closed l'est une seule fois.
type Sink struct {
	Data   func(p []byte)
	Closed func(err error)
}

// Session est une session ouverte.
type Session interface {
	// Write envoie ce que l'utilisateur a tapé.
	Write(p []byte) error
	// Resize annonce la nouvelle taille de la fenêtre.
	Resize(cols, rows int) error
	// Close ferme la session ; Sink.Closed est appelé ensuite.
	Close() error
}

// Erreurs que l'interface sait présenter.
var (
	// ErrAuth : l'appareil a refusé l'identification.
	ErrAuth = errors.New("identification refusée")
	// ErrLegacy : l'appareil ne propose que des algorithmes anciens.
	ErrLegacy = errors.New("l'appareil ne propose que des algorithmes anciens")
	// ErrPassphrase : la clé privée est chiffrée et sa phrase secrète manque
	// ou est fausse.
	ErrPassphrase = errors.New("phrase secrète de la clé absente ou incorrecte")
	// ErrLost : la session s'est interrompue sans que personne la ferme.
	ErrLost = errors.New("connexion perdue")
	// ErrKey : la clé privée est illisible.
	ErrKey = errors.New("clé privée illisible")
)

// HostKeyError signale une clé d'hôte que l'utilisateur n'a pas approuvée.
type HostKeyError struct {
	Host string `json:"host"` // « hôte:port »
	Type string `json:"type"` // ssh-ed25519, ecdsa-sha2-nistp256, ssh-rsa...
	// Fingerprint est l'empreinte SHA-256, telle qu'OpenSSH l'affiche.
	Fingerprint string `json:"fingerprint"`
	// Key est la clé elle-même, à renvoyer à HostKeys.Trust.
	Key string `json:"key"`
	// Changed : une autre clé était connue pour cet hôte.
	Changed bool `json:"changed"`
	// Known : empreintes déjà approuvées pour cet hôte.
	Known []string `json:"known,omitempty"`
}

func (e *HostKeyError) Error() string {
	if e.Changed {
		return "la clé de l'hôte " + e.Host + " a changé"
	}
	return "clé de l'hôte " + e.Host + " inconnue"
}

// Open ouvre une session. hosts garde les clés d'hôte approuvées (SSH).
func Open(ctx context.Context, o Options, hosts *Book, sink Sink) (Session, error) {
	o.Host = strings.TrimSpace(o.Host)
	if !ValidHost(o.Host) {
		return nil, errors.New("adresse invalide")
	}
	if o.Cols <= 0 || o.Cols > 1000 {
		o.Cols = 80
	}
	if o.Rows <= 0 || o.Rows > 1000 {
		o.Rows = 24
	}
	switch o.Protocol {
	case SSH:
		if o.Port == 0 {
			o.Port = 22
		}
	case Telnet:
		if o.Port == 0 {
			o.Port = 23
		}
	default:
		return nil, fmt.Errorf("protocole inconnu : %q", o.Protocol)
	}
	if o.Port < 1 || o.Port > 65535 {
		return nil, errors.New("port invalide")
	}
	if o.Protocol == SSH {
		return openSSH(ctx, o, hosts, sink)
	}
	return openTelnet(ctx, o, sink)
}

// ValidHost dit si host est une adresse IP ou un nom d'hôte plausible. Le
// nom finit dans une connexion réseau et, pour un terminal externe, sur une
// ligne de commande : rien d'autre que des lettres, des chiffres, des points
// et des tirets, et jamais de tiret en tête.
func ValidHost(host string) bool {
	if host == "" || len(host) > 253 || strings.HasPrefix(host, "-") || strings.HasPrefix(host, ".") {
		return false
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '-' || r == '_':
		case r == ':' || r == '%': // IPv6, avec zone
		default:
			return false
		}
	}
	return true
}

// closer garantit un seul appel de Sink.Closed.
type closer struct {
	once sync.Once
	done chan struct{}
	sink Sink
}

func newCloser(sink Sink) *closer { return &closer{done: make(chan struct{}), sink: sink} }

// finish prévient l'interface ; seul le premier appel compte.
func (c *closer) finish(err error) {
	c.once.Do(func() {
		close(c.done)
		if c.sink.Closed != nil {
			c.sink.Closed(err)
		}
	})
}
