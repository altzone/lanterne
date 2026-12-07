package discovery

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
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

// États de l'écoute de niveau 2, pour que l'interface dise précisément ce
// qu'il en est (Capabilities.CaptureState).
const (
	CaptureOK        = "ok"
	CaptureMissing   = "missing"   // Npcap absent, ou autre système que Windows
	CaptureAdminOnly = "adminonly" // Npcap réservé aux administrateurs, Lanterne ne l'est pas
	CaptureBroken    = "broken"    // Npcap installé, mais il ne se charge pas
	CaptureFailing   = "failing"   // Npcap chargé, mais la dernière écoute a échoué
)

// CaptureState résume l'état de l'écoute de niveau 2 par un des codes
// Capture* ; CaptureAvailable en donne le détail.
func CaptureState() string {
	state := captureState()
	if state == CaptureOK && CaptureFailure() != "" {
		return CaptureFailing
	}
	return state
}

// CaptureAvailable indique si l'écoute de niveau 2 est possible (Npcap
// installé) et décrit la situation : version du pilote, ou raison de
// l'indisponibilité. Si la dernière écoute a échoué, le détail le dit : le
// pilote peut être présent et la carte refuser de s'ouvrir.
func CaptureAvailable() (ok bool, detail string) {
	ok, detail = captureAvailable()
	if failure := CaptureFailure(); ok && failure != "" {
		detail += " — dernière écoute en échec : " + failure
	}
	return ok, detail
}

// Dernier échec d'une écoute, vide si la dernière a fonctionné.
var (
	captureFailMu sync.Mutex
	captureFail   string
)

// CaptureFailure donne la raison du dernier échec d'une écoute de niveau 2
// (vide si la dernière a fonctionné, ou si aucune n'a eu lieu).
func CaptureFailure() string {
	captureFailMu.Lock()
	defer captureFailMu.Unlock()
	return captureFail
}

func noteCapture(err error) {
	captureFailMu.Lock()
	defer captureFailMu.Unlock()
	if err == nil {
		captureFail = ""
		return
	}
	captureFail = cleanCaptureError(err)
}

// cleanCaptureError rend une erreur du pilote présentable : une ligne, sans
// caractère de contrôle, de longueur bornée.
func cleanCaptureError(err error) string {
	text := strings.Join(strings.FieldsFunc(err.Error(), func(r rune) bool { return r < 0x20 || r == 0x7f }), " ")
	if r := []rune(text); len(r) > 200 {
		text = string(r[:200]) + "…"
	}
	return text
}

// CaptureProbe ouvre puis referme la capture sur l'interface qui porte local
// (la première si local est nil), pour vérifier qu'une écoute fonctionnerait.
func CaptureProbe(ctx context.Context, local net.IP) error {
	if ok, detail := captureAvailable(); !ok {
		return errorString(detail)
	}
	ctx, cancel := context.WithTimeout(ctx, captureProbeTime)
	defer cancel()
	err := captureFrames(ctx, local, "arp", func([]byte) {})
	if err != nil {
		noteCapture(err)
	}
	return err
}

type errorString string

func (e errorString) Error() string { return string(e) }

const (
	// captureProbeTime : durée d'une ouverture d'essai.
	captureProbeTime = 300 * time.Millisecond
	// captureRetry : attente avant de rouvrir, en mode écoute, une capture
	// que le pilote a fermée.
	captureRetry = 8 * time.Second
)

// captureFunc est captureFrames, remplaçable dans les essais.
var captureFunc = captureFrames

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
	handle := func(frame []byte) {
		for _, f := range parseL2Frame(frame, port) {
			if want[f.Protocol] && dd.fresh(f.Protocol+"|"+f.IP+"|"+f.MAC+"|"+f.Summary) {
				s.emit(f)
			}
		}
	}
	return captureRun(ctx, s.passive, captureRetry, func() error {
		return captureFunc(ctx, s.opts.LocalIP, captureFilter(want), handle)
	})
}

// captureRun mène une capture et retient son issue. En mode écoute, une
// capture que le pilote ferme — mise en veille du poste, carte débranchée
// puis rebranchée, pilote redémarré — est rouverte après retry, jusqu'à la
// fin de ctx : sans cela l'écoute resterait affichée active sans plus rien
// entendre.
func captureRun(ctx context.Context, passive bool, retry time.Duration, capture func() error) error {
	for {
		err := capture()
		if ctx.Err() != nil {
			// Arrêt demandé : une erreur née de l'interruption ne dit rien du pilote.
			return nil
		}
		if err != nil {
			// Le succès, lui, est noté dès que la carte est ouverte.
			noteCapture(err)
		}
		if !passive {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(retry):
		}
	}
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
