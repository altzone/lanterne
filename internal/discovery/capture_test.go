package discovery

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Pendant un scan, la capture n'est tentée qu'une fois et son échec est retenu.
func TestCaptureRunOnce(t *testing.T) {
	defer noteCapture(nil)
	noteCapture(nil)
	calls := 0
	err := captureRun(context.Background(), false, time.Millisecond, func() error {
		calls++
		return errors.New("pcap_open_live : carte refusée")
	})
	if err == nil || calls != 1 {
		t.Fatalf("err = %v, %d appel(s)", err, calls)
	}
	if got := CaptureFailure(); got != "pcap_open_live : carte refusée" {
		t.Errorf("échec retenu : %q", got)
	}
	if ok, detail := CaptureAvailable(); ok && !strings.Contains(detail, "carte refusée") {
		t.Errorf("le détail ne dit pas l'échec : %q", detail)
	}

	// Une capture qui se termine sans erreur ne retient rien, et n'efface
	// rien non plus : c'est l'ouverture réussie de la carte qui efface.
	if err := captureRun(context.Background(), false, time.Millisecond, func() error { return nil }); err != nil {
		t.Errorf("capture sans erreur : %v", err)
	}
	if CaptureFailure() == "" {
		t.Error("l'échec a été effacé sans ouverture réussie")
	}
}

// En mode écoute, une capture fermée par le pilote est rouverte jusqu'à
// l'arrêt de l'écoute.
func TestCaptureRunReopensWhileListening(t *testing.T) {
	defer noteCapture(nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- captureRun(ctx, true, 5*time.Millisecond, func() error {
			switch calls.Add(1) {
			case 1:
				return errors.New("pcap_next_ex : The interface disappeared")
			case 2:
				return errors.New("aucune interface Npcap ne porte l'adresse 192.168.1.50")
			case 3:
				noteCapture(nil) // la carte est revenue
				<-ctx.Done()
				return nil
			}
			t.Error("capture relancée après l'arrêt")
			return nil
		})
	}()
	deadline := time.Now().Add(3 * time.Second)
	for calls.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("%d ouverture(s) seulement", calls.Load())
		}
		time.Sleep(2 * time.Millisecond)
	}
	if got := CaptureFailure(); got != "" {
		t.Errorf("échec resté affiché alors que l'écoute a repris : %q", got)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("arrêt de l'écoute : %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("l'écoute ne s'arrête pas")
	}
	if calls.Load() != 3 {
		t.Errorf("%d ouvertures", calls.Load())
	}
}

// Une erreur née de l'arrêt n'est ni rendue ni retenue, et l'attente avant
// réouverture s'interrompt avec l'écoute.
func TestCaptureRunStops(t *testing.T) {
	defer noteCapture(nil)
	noteCapture(nil)
	ctx, cancel := context.WithCancel(context.Background())
	err := captureRun(ctx, false, time.Millisecond, func() error {
		cancel()
		return errors.New("lecture interrompue")
	})
	if err != nil || CaptureFailure() != "" {
		t.Errorf("err = %v, échec retenu = %q", err, CaptureFailure())
	}

	ctx, cancel = context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		captureRun(ctx, true, time.Hour, func() error { return errors.New("carte absente") })
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("l'attente avant réouverture ne s'interrompt pas")
	}
}

func TestCleanCaptureError(t *testing.T) {
	got := cleanCaptureError(errors.New("pcap_open_live : erreur\r\nsur deux lignes\x00\x07 !"))
	if got != "pcap_open_live : erreur sur deux lignes  !" && got != "pcap_open_live : erreur sur deux lignes !" {
		t.Errorf("%q", got)
	}
	long := cleanCaptureError(errors.New(strings.Repeat("é", 500)))
	if n := len([]rune(long)); n != 201 {
		t.Errorf("%d caractères", n)
	}
}
