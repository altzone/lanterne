package discovery

import (
	"context"
	"strings"
)

// Écoute de niveau 2 (LLDP, CDP, ARP). Elle exige un pilote de capture :
// sous Windows, Npcap s'il est déjà installé (chargé à la demande, voir
// capture_windows.go). Sans pilote, ces protocoles sont simplement inactifs ;
// LLDP et CDP restent accessibles par SNMP sur les commutateurs.

// l2Protocols : identifiants servis par la capture.
var l2Protocols = []string{"lldp", "cdp", "arp"}

func init() {
	register(&protocol{info: ProtocolInfo{ID: "lldp", Name: "LLDP (écoute directe)", Transport: "l2", NeedsCapture: true}, order: 200})
	register(&protocol{info: ProtocolInfo{ID: "cdp", Name: "CDP (écoute directe)", Transport: "l2", NeedsCapture: true}, order: 210})
	register(&protocol{info: ProtocolInfo{ID: "arp", Name: "ARP (écoute passive)", Transport: "l2", NeedsCapture: true}, order: 220})
	register(&protocol{
		info:     ProtocolInfo{ID: "capture", Name: "Capture de niveau 2", Transport: "l2", NeedsCapture: true},
		order:    230,
		hidden:   true,
		runsFor:  l2Protocols,
		discover: captureDiscover,
	})
}

// CaptureAvailable indique si l'écoute de niveau 2 est possible (Npcap
// installé) et décrit la situation : version du pilote, ou raison de
// l'indisponibilité.
func CaptureAvailable() (ok bool, detail string) { return captureAvailable() }

// captureDiscover capte les trames jusqu'à la fin de ctx et émet les
// observations des protocoles activés.
func captureDiscover(ctx context.Context, s *session) error {
	if ok, detail := captureAvailable(); !ok {
		if s.enable != nil {
			// L'utilisateur a demandé explicitement un protocole de niveau 2.
			s.logf("écoute de niveau 2 indisponible : %s", detail)
		}
		return nil
	}
	want := map[string]bool{}
	for _, id := range l2Protocols {
		if s.enabled(id) {
			want[id] = true
		}
	}
	dd := s.newDedup()
	port := s.localPortName()
	return captureFrames(ctx, s, captureFilter(want), func(frame []byte) {
		for _, f := range parseL2Frame(frame, port) {
			if want[f.Protocol] && dd.fresh(f.Protocol+"|"+f.IP+"|"+f.MAC+"|"+f.Summary) {
				s.emit(f)
			}
		}
	})
}

// captureFilter construit le filtre BPF limitant la capture aux trames utiles.
func captureFilter(want map[string]bool) string {
	var parts []string
	if want["lldp"] {
		parts = append(parts, "ether proto 0x88cc")
	}
	if want["cdp"] {
		parts = append(parts, "ether dst 01:00:0c:cc:cc:cc")
	}
	if want["arp"] {
		parts = append(parts, "arp")
	}
	return strings.Join(parts, " or ")
}
