package engine

import (
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/netinfo"
	"github.com/altzone/lanterne/internal/store"
)

type nopEmitter struct{}

func (nopEmitter) Emit(string, any) {}

// TestScanSelf lance un vrai scan, de bout en bout, sur la seule adresse du
// poste : détection, protocoles d'annonce, ports, services, classification,
// enregistrement dans l'historique. Aucune autre machine n'est sondée.
//
// C'est le test qui tourne sur de vrais Windows dans l'intégration continue :
// il traverse les appels au système que les tests unitaires ne touchent pas.
func TestScanSelf(t *testing.T) {
	if testing.Short() {
		t.Skip("scan réel : ignoré avec -short")
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	settings := st.Settings()
	settings.Discovery.DurationSec = 3
	settings.Discovery.Gateway = false // n'interroge pas le routeur
	settings.Shares.UseSession = false // ne présente la session à personne
	settings.Nmap.Enabled = false
	if _, err := st.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}

	nets, _ := netinfo.Networks()
	def := netinfo.Default(nets)
	if def == nil || def.IP == "" {
		t.Skip("aucune interface réseau utilisable")
	}

	e := New(nopEmitter{}, st)
	finished := make(chan model.ScanState, 1)
	e.OnFinish = func(state model.ScanState, _ []model.Device) { finished <- state }
	if _, err := e.Start(model.ScanRequest{Targets: def.IP, Interface: def.Name, Profile: model.ProfileQuick}, StartOptions{}); err != nil {
		t.Fatalf("démarrage du scan de %s : %v", def.IP, err)
	}
	done := make(chan struct{})
	go func() { e.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Minute):
		e.Stop()
		t.Fatalf("le scan de %s ne se termine pas (phase %s)", def.IP, e.State().Phase)
	}

	state := e.State()
	if state.Running || state.Phase != model.PhaseDone {
		t.Fatalf("état final inattendu : %+v", state)
	}
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Error("OnFinish n'a pas été appelé")
	}
	var self *model.Device
	devices := e.Devices()
	for i := range devices {
		if devices[i].IP == def.IP {
			self = &devices[i]
		}
	}
	if self == nil {
		t.Fatalf("le poste (%s) est absent des %d appareil(s) trouvés", def.IP, len(devices))
	}
	if !self.IsSelf {
		t.Errorf("le poste n'est pas marqué comme tel : %+v", self)
	}
	t.Logf("poste : %s, type %s (%d %%), système %q, %d port(s), détecté par %v, en %s",
		self.Name, self.Type, self.TypeConfidence, self.OS, len(self.Ports), self.Sources, time.Since(state.StartedAt).Round(time.Millisecond))
	if len(st.Scans()) == 0 {
		t.Error("le scan n'a pas été enregistré dans l'historique")
	}
}
