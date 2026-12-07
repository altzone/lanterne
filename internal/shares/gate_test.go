package shares

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

func TestLockoutRisk(t *testing.T) {
	cases := []struct {
		name   string
		o      Options
		joined bool
		want   bool
	}{
		{"compte local, poste hors domaine", Options{User: "jeanne"}, false, false},
		{"compte local, poste du domaine", Options{User: "jeanne"}, true, true},
		{"domaine donné à part", Options{Domain: "SOCIETE", User: "jeanne"}, false, true},
		{"domaine dans le nom", Options{User: `SOCIETE\jeanne`}, false, true},
		{"domaine dans le nom, barre oblique", Options{User: "SOCIETE/jeanne"}, false, true},
		{"compte en ligne", Options{User: "jeanne@exemple.fr"}, false, true},
		{"domaine vide", Options{Domain: "  ", User: "jeanne"}, false, false},
	}
	for _, c := range cases {
		if got := lockoutRisk(c.o, c.joined); got != c.want {
			t.Errorf("%s : %v, attendu %v", c.name, got, c.want)
		}
	}
	if NewAccountGate(Options{}) != nil || NewAccountGate(Options{Domain: "SOCIETE", User: " "}) != nil {
		t.Error("une garde sans compte à protéger")
	}
	if NewAccountGate(Options{Domain: "SOCIETE", User: "jeanne"}) == nil {
		t.Error("pas de garde pour un compte de domaine")
	}
}

// Sans garde, rien n'est limité et rendre un verdict ne fait rien.
func TestNilGate(t *testing.T) {
	var g *AccountGate
	pass, ok := g.enter(context.Background())
	if !ok || pass != nil {
		t.Fatalf("enter = %v, %v", pass, ok)
	}
	pass.verdict(logonRefused)
	if g.Closed() {
		t.Error("garde absente annoncée fermée")
	}
}

// Trois refus sans acceptation : le compte n'est plus présenté.
func TestGateClosesAfterRefusals(t *testing.T) {
	g := newAccountGate()
	for i := 0; i < accountRefusals; i++ {
		if g.Closed() {
			t.Fatalf("fermée après %d refus", i)
		}
		pass, ok := g.enter(context.Background())
		if !ok {
			t.Fatalf("essai %d écarté", i+1)
		}
		pass.verdict(logonRefused)
		pass.verdict(logonRefused) // un second verdict ne compte pas
	}
	if !g.Closed() {
		t.Fatal("toujours ouverte après les refus")
	}
	if _, ok := g.enter(context.Background()); ok {
		t.Error("compte présenté après la fermeture")
	}
}

// Une panne ou une session d'invité n'apprend rien : ni refus, ni acceptation.
func TestGateIgnoresUnknown(t *testing.T) {
	g := newAccountGate()
	for i := 0; i < 3*accountRefusals; i++ {
		pass, ok := g.enter(context.Background())
		if !ok {
			t.Fatalf("essai %d écarté", i+1)
		}
		if !pass.held {
			t.Fatalf("essai %d : le compte n'est toujours pas reconnu, le jeton devrait être tenu", i+1)
		}
		pass.verdict(logonUnknown)
	}
	if g.Closed() {
		t.Error("fermée sans aucun refus")
	}
}

// Une acceptation lève toute limite : les refus qui suivent tiennent à l'hôte.
func TestGateOpensOnAcceptance(t *testing.T) {
	g := newAccountGate()
	pass, _ := g.enter(context.Background())
	pass.verdict(logonRefused)
	pass, _ = g.enter(context.Background())
	pass.verdict(logonAccepted)
	for i := 0; i < 3*accountRefusals; i++ {
		pass, ok := g.enter(context.Background())
		if !ok || pass.held {
			t.Fatalf("essai %d : ok=%v, jeton tenu=%v", i+1, ok, pass != nil && pass.held)
		}
		pass.verdict(logonRefused)
	}
	if g.Closed() {
		t.Error("fermée alors que le compte a été accepté")
	}
}

// Tant qu'aucun hôte n'a accepté le compte, un seul essai a lieu à la fois ;
// vingt hôtes qui refusent ne voient passer que trois essais.
func TestGateOneAtATime(t *testing.T) {
	g := newAccountGate()
	var running, peak, tried, skipped atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pass, ok := g.enter(context.Background())
			if !ok {
				skipped.Add(1)
				return
			}
			n := running.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			tried.Add(1)
			time.Sleep(5 * time.Millisecond)
			running.Add(-1)
			pass.verdict(logonRefused)
		}()
	}
	wg.Wait()
	if peak.Load() != 1 {
		t.Errorf("%d essais simultanés", peak.Load())
	}
	if tried.Load() != accountRefusals || skipped.Load() != 20-accountRefusals {
		t.Errorf("%d essais, %d hôtes écartés", tried.Load(), skipped.Load())
	}
}

// Les hôtes qui attendaient passent tous dès la première acceptation.
func TestGateReleasesWaiters(t *testing.T) {
	g := newAccountGate()
	first, ok := g.enter(context.Background())
	if !ok {
		t.Fatal("premier essai écarté")
	}
	const waiters = 8
	entered := make(chan bool, waiters)
	for i := 0; i < waiters; i++ {
		go func() {
			pass, ok := g.enter(context.Background())
			entered <- ok && !pass.held
			// Aucun verdict n'est rendu : s'ils tenaient le jeton, les
			// suivants resteraient bloqués.
		}()
	}
	select {
	case <-entered:
		t.Fatal("un hôte est passé avant le verdict du premier")
	case <-time.After(50 * time.Millisecond):
	}
	first.verdict(logonAccepted)
	for i := 0; i < waiters; i++ {
		select {
		case ok := <-entered:
			if !ok {
				t.Error("un hôte en attente a été écarté ou tient le jeton")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("des hôtes sont restés bloqués après l'acceptation")
		}
	}
}

// L'attente est bornée, et s'arrête avec le scan.
func TestGateWait(t *testing.T) {
	g := newAccountGate()
	g.wait = 30 * time.Millisecond
	held, _ := g.enter(context.Background())
	start := time.Now()
	if _, ok := g.enter(context.Background()); ok {
		t.Error("passé alors que le jeton est tenu")
	}
	if d := time.Since(start); d < 20*time.Millisecond || d > time.Second {
		t.Errorf("attente de %v", d)
	}

	g.wait = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start = time.Now()
	if _, ok := g.enter(ctx); ok {
		t.Error("passé alors que le scan est arrêté")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("l'arrêt du scan a attendu %v", d)
	}

	// Le jeton rendu, le suivant passe.
	held.verdict(logonUnknown)
	if pass, ok := g.enter(context.Background()); !ok || !pass.held {
		t.Error("le jeton n'a pas été rendu")
	}
}

func TestMarkGuest(t *testing.T) {
	share := func(name, kind, access string) model.Share {
		return model.Share{Protocol: model.ShareSMB, Name: name, Kind: kind, Access: access}
	}
	list := []model.Share{
		share("Public", model.ShareKindDisk, model.ShareAccessRead),
		share("Compta", model.ShareKindDisk, model.ShareAccessRead),
		share("Photos", model.ShareKindDisk, model.ShareAccessRead),
		share("IPC$", model.ShareKindIPC, ""),
	}
	markGuest(list, []model.Share{
		share("public", model.ShareKindDisk, model.ShareAccessRead), // la casse ne compte pas
		share("Compta", model.ShareKindDisk, model.ShareAccessDenied),
		share("Photos", model.ShareKindDisk, ""), // non testé : rien ne dit qu'il se lit
		share("IPC$", model.ShareKindIPC, model.ShareAccessRead),
		share("Ailleurs", model.ShareKindDisk, model.ShareAccessRead),
	})
	for i, want := range []bool{true, false, false, false} {
		if list[i].Guest != want {
			t.Errorf("%s : marque %v, attendu %v", list[i].Name, list[i].Guest, want)
		}
	}
}

// La réponse qui ouvre la session dit si le serveur l'a rabattue en invité.
func TestNoteSession(t *testing.T) {
	reply := func(command uint16, status uint32, flags uint16) []byte {
		b := make([]byte, smb2HeaderLen+8)
		copy(b, "\xfeSMB")
		le.PutUint16(b[4:], smb2HeaderLen)
		le.PutUint32(b[8:], status)
		le.PutUint16(b[12:], command)
		le.PutUint16(b[smb2HeaderLen:], 9)
		le.PutUint16(b[smb2HeaderLen+2:], flags)
		return b
	}
	cases := []struct {
		name string
		msg  []byte
		want bool
	}{
		{"session du compte", reply(smb2SessionSetup, 0, 0), false},
		{"session d'invité", reply(smb2SessionSetup, 0, smb2SessionFlagGuest), true},
		{"session anonyme", reply(smb2SessionSetup, 0, smb2SessionFlagNull), true},
		{"session chiffrée du compte", reply(smb2SessionSetup, 0, 0x0004), false},
		{"échange en cours", reply(smb2SessionSetup, statusMoreProcessing, smb2SessionFlagGuest), false},
		{"refus", reply(smb2SessionSetup, 0xC000006D, smb2SessionFlagGuest), false},
		{"autre commande", reply(smb2TreeConnect, 0, smb2SessionFlagGuest), false},
		{"message tronqué", reply(smb2SessionSetup, 0, smb2SessionFlagGuest)[:smb2HeaderLen+2], false},
		{"message chiffré", append([]byte("\xfdSMB"), make([]byte, 120)...), false},
	}
	for _, c := range cases {
		conn := &guardedConn{}
		conn.noteSession(c.msg)
		if got := conn.guest.Load(); got != c.want {
			t.Errorf("%s : %v, attendu %v", c.name, got, c.want)
		}
	}
}
