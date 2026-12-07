// Package discovery regroupe les protocoles de découverte réseau :
// multicast/broadcast (mDNS, SSDP/UPnP, WS-Discovery, MNDP, Ubiquiti...),
// sondes unicast (NetBIOS) et, si un pilote de capture est présent, écoute
// de niveau 2 (LLDP, CDP).
package discovery

import (
	"context"
	"net"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// Finding est un fait observé par un protocole de découverte à propos d'un
// hôte. IP et/ou MAC identifient l'hôte ; Apply fusionne l'information dans
// sa fiche.
type Finding struct {
	Protocol string // "mdns","ssdp","wsd","netbios","mndp","ubnt","lldp","cdp"...
	IP       string // peut être vide pour une observation purement L2
	MAC      string // AA:BB:CC:DD:EE:FF, peut être vide
	Time     time.Time
	Summary  string // une ligne lisible pour le flux en direct
	Detail   map[string]string

	apply func(d *model.Device)
}

// Apply fusionne l'observation dans la fiche de l'appareil (idempotent).
func (f Finding) Apply(d *model.Device) {
	if f.apply != nil {
		f.apply(d)
	}
}

// Feed convertit l'observation en ligne du flux de découverte.
func (f Finding) Feed() model.FeedItem {
	return model.FeedItem{Time: f.Time, Protocol: f.Protocol, IP: f.IP, MAC: f.MAC, Summary: f.Summary, Detail: f.Detail}
}

// Options paramètre une session de découverte.
type Options struct {
	Interface *net.Interface // interface à utiliser (nil = choix du système)
	LocalIP   net.IP         // IPv4 locale sur cette interface
	Subnet    *net.IPNet     // sous-réseau local (pour l'adresse de broadcast)
	Duration  time.Duration  // fenêtre d'écoute pour Run
	Protocols []string       // identifiants à activer ; vide = tous
	Logf      func(format string, args ...any)
}

// ProtocolInfo décrit un protocole pris en charge.
type ProtocolInfo struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Transport    string `json:"transport"`    // "multicast","broadcast","unicast","l2"
	NeedsCapture bool   `json:"needsCapture"` // nécessite Npcap
}

// Protocols liste les protocoles pris en charge.
func Protocols() []ProtocolInfo { return nil }

// Run lance la découverte active (requêtes + écoute) pendant opts.Duration ou
// jusqu'à l'annulation de ctx. emit peut être appelé depuis plusieurs
// goroutines.
func Run(ctx context.Context, opts Options, emit func(Finding)) error { return nil }

// Listen écoute passivement les annonces jusqu'à l'annulation de ctx (mode
// surveillance / flux en direct), avec une relance périodique des requêtes.
func Listen(ctx context.Context, opts Options, emit func(Finding)) error { return nil }

// ProbeHost lance les sondes unicast sur un hôte (NetBIOS NBSTAT, etc.).
func ProbeHost(ctx context.Context, ip string, opts Options) []Finding { return nil }

// CaptureAvailable indique si l'écoute de niveau 2 est possible (Npcap
// installé) et décrit la situation.
func CaptureAvailable() (ok bool, detail string) { return false, "" }
