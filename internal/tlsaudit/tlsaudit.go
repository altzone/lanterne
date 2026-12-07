// Package tlsaudit audite un service SSL/TLS : versions, suites, certificat.
package tlsaudit

import (
	"context"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// Options règle l'audit.
type Options struct {
	ServerName string   // SNI ; vide = aucun
	Names      []string // noms connus de l'hôte à confronter au certificat (l'IP est toujours testée)
	StartTLS   string   // "", "smtp", "imap", "pop3", "ftp", "rdp" ou "auto" (déduit du port)
	Deep       bool     // teste chaque version et les suites faibles une à une
	Timeout    time.Duration
}

// Audit ne retourne jamais nil : en cas d'échec, Error est renseigné.
func Audit(ctx context.Context, ip string, port int, opts Options) *model.TLSReport {
	return &model.TLSReport{Port: port, CheckedAt: time.Now(), Error: "not implemented"}
}

// StartTLSFor retourne le protocole STARTTLS usuel d'un port ("" si TLS direct
// ou port non TLS).
func StartTLSFor(port int) string { return "" }

// LikelyTLS indique si un port parle habituellement TLS (direct ou STARTTLS).
func LikelyTLS(port int) bool { return false }
