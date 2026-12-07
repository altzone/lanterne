//go:build windows

package discovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestLoadError(t *testing.T) {
	present := filepath.Join(t.TempDir(), "wpcap.dll")
	if err := os.WriteFile(present, []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(t.TempDir(), "wpcap.dll")
	cases := []struct {
		name string
		path string
		err  error
		want string // fragment attendu ; vide : pas une panne
	}{
		{"fichier absent", absent, windows.ERROR_FILE_NOT_FOUND, ""},
		{"dossier absent", absent, windows.ERROR_PATH_NOT_FOUND, ""},
		{"module absent, DLL absente", absent, windows.ERROR_MOD_NOT_FOUND, ""},
		{"module absent, DLL présente", present, windows.ERROR_MOD_NOT_FOUND, "Packet.dll"},
		{"autre architecture", present, windows.ERROR_BAD_EXE_FORMAT, "ARM64"},
		{"refus", present, windows.ERROR_ACCESS_DENIED, "ne se charge pas"},
	}
	for _, c := range cases {
		got := loadError(c.path, c.err)
		switch {
		case c.want == "" && got != nil:
			t.Errorf("%s : %v, attendu aucune panne", c.name, got)
		case c.want != "" && (got == nil || !strings.Contains(got.Error(), c.want)):
			t.Errorf("%s : %v, attendu un message contenant %q", c.name, got, c.want)
		}
	}
}

// Npcap réservé aux administrateurs : la capture n'est refusée qu'à un
// Lanterne lancé sans élévation.
func TestAdminOnly(t *testing.T) {
	for _, c := range []struct{ adminOnly, elevated, blocked bool }{
		{false, false, false}, {false, true, false}, {true, true, false}, {true, false, true},
	} {
		if got := adminOnlyReason(c.adminOnly, c.elevated); (got != "") != c.blocked {
			t.Errorf("option=%v, élevé=%v : %q", c.adminOnly, c.elevated, got)
		}
	}
	// LANTERNE_TEST_ADMINONLY : valeur que l'essai a rangée dans le registre.
	got := npcapAdminOnly()
	if want := os.Getenv("LANTERNE_TEST_ADMINONLY"); want != "" && got != (want == "1") {
		t.Errorf("option lue : %v, registre préparé à %s", got, want)
	}
	t.Logf("Npcap réservé aux administrateurs : %v ; blocage : %q", got, adminOnlyBlocked())
}

// Une capture réelle s'ouvre, s'interrompt à la fin du contexte et rend la
// main à temps. Sans bibliothèque de capture, l'essai est sauté.
func TestCaptureFramesStops(t *testing.T) {
	if ok, detail := captureAvailable(); !ok {
		t.Skipf("capture indisponible : %s", detail)
	}
	defer noteCapture(nil)
	for _, d := range []time.Duration{0, 300 * time.Millisecond} {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		start := time.Now()
		done := make(chan error, 1)
		go func() { done <- captureFrames(ctx, nil, "arp", func([]byte) {}) }()
		select {
		case err := <-done:
			t.Logf("contexte de %v : rendu en %v, erreur : %v", d, time.Since(start).Round(time.Millisecond), err)
		case <-time.After(d + captureGrace + 2*time.Second):
			t.Fatalf("contexte de %v : la capture ne rend pas la main", d)
		}
		cancel()
	}
	// Adresse que ne porte aucune carte : erreur claire, sans blocage.
	err := captureFrames(context.Background(), []byte{203, 0, 113, 77}, "arp", func([]byte) {})
	if err == nil {
		t.Error("capture ouverte sur une adresse que ne porte aucune carte")
	} else {
		t.Logf("adresse inconnue : %v", err)
	}
	if errors.Is(err, context.Canceled) {
		t.Error("erreur d'annulation inattendue")
	}
}

func TestStateOf(t *testing.T) {
	blocked := adminOnlyReason(true, false)
	cases := []struct {
		name    string
		loadErr error
		blocked string
		want    string
	}{
		{"absent", errNpcapMissing, "", CaptureMissing},
		{"absent, et l'option ne compte pas", errNpcapMissing, blocked, CaptureMissing},
		{"installé pour un autre processeur", loadError(`C:\Windows\System32\Npcap\wpcap.dll`, windows.ERROR_BAD_EXE_FORMAT), "", CaptureBroken},
		{"réservé aux administrateurs", nil, blocked, CaptureAdminOnly},
		{"utilisable", nil, "", CaptureOK},
		{"utilisable en administrateur", nil, adminOnlyReason(true, true), CaptureOK},
	}
	for _, c := range cases {
		if got := stateOf(c.loadErr, c.blocked); got != c.want {
			t.Errorf("%s : %q, attendu %q", c.name, got, c.want)
		}
	}
}
