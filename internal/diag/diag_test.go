package diag

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestMaskMAC(t *testing.T) {
	if got := maskMAC("3C:5A:B4:12:34:56"); got != "3C:5A:B4:xx:xx:xx" {
		t.Errorf("maskMAC = %q", got)
	}
	if got := maskMAC("n'importe quoi"); strings.Contains(got, "importe") {
		t.Errorf("une valeur inattendue ne doit pas ressortir : %q", got)
	}
}

func TestCountsOf(t *testing.T) {
	got := countsOf(map[string]int{"ssdp": 5, "mdns": 12, "wsd": 5})
	if got != "mdns 12, ssdp 5, wsd 5" {
		t.Errorf("countsOf = %q", got)
	}
	if countsOf(nil) != "aucun" {
		t.Errorf("countsOf(nil) = %q", countsOf(nil))
	}
}

func TestLastPart(t *testing.T) {
	err := &testErr{"dial tcp 127.0.0.1:1: connect: connection refused"}
	if got := lastPart(err); got != "connection refused" {
		t.Errorf("lastPart = %q", got)
	}
}

type testErr struct{ s string }

func (e *testErr) Error() string { return e.s }

// Une vérification qui panique ou qui ne rend pas la main est notée en échec
// sans arrêter le diagnostic.
func TestRunStepContainsFailures(t *testing.T) {
	c := runStep(context.Background(), step{"boum", time.Second, func(context.Context, *state) (string, string) {
		panic("oups")
	}}, &state{})
	if c.Status != Fail || !strings.Contains(c.Detail, "oups") {
		t.Errorf("panique : %+v", c)
	}

	start := time.Now()
	c = runStep(context.Background(), step{"bloque", 50 * time.Millisecond, func(context.Context, *state) (string, string) {
		select {} // n'écoute même pas le contexte
	}}, &state{})
	if c.Status != Fail || !strings.Contains(c.Detail, "bloqué") {
		t.Errorf("blocage : %+v", c)
	}
	if el := time.Since(start); el > 5*time.Second {
		t.Errorf("blocage rendu après %v", el)
	}
}

func TestReportText(t *testing.T) {
	r := Report{
		Version: "1.2.3", OS: "windows", Arch: "arm64", System: "Windows 11 (build 26100)",
		Time: time.Date(2026, 12, 7, 18, 3, 11, 0, time.UTC), DurationMs: 14200,
		Checks: []Check{
			{ID: "arp", Status: OK, Detail: "passerelle 192.168.1.1 → 3C:5A:B4:xx:xx:xx en 2 ms", Ms: 2},
			{ID: "announce", Status: Warn, Detail: "aucune annonce reçue", Ms: 4012},
			{ID: "sweep", Status: Fail, Detail: "0 hôte", Ms: 12000},
			{ID: "nmap", Status: Info, Detail: "Nmap absent (facultatif)", Ms: 0},
		},
	}
	text := r.text()
	for _, want := range []string{
		"Lanterne 1.2.3 — diagnostic du 2026-12-07 18:03:11",
		"windows/arm64 — Windows 11 (build 26100)",
		"[OK       ] ARP",
		"[ATTENTION] Protocoles d'annonce",
		"[ÉCHEC    ] Détection des hôtes",
		"(12,0 s)",
		"1 OK, 1 attention, 1 échec, 1 info — 14,2 s",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("texte sans %q :\n%s", want, text)
		}
	}
}

func TestEveryStepHasALabel(t *testing.T) {
	seen := map[string]bool{}
	for _, id := range IDs() {
		if seen[id] {
			t.Errorf("vérification en double : %s", id)
		}
		seen[id] = true
		if Label(id) == id {
			t.Errorf("vérification sans libellé : %s", id)
		}
	}
}

// Diagnostic complet sur la machine de test : aucune vérification ne doit
// paniquer ni rester sans verdict, et rien d'identifiant ne doit sortir.
func TestRunSmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("balayage du réseau local")
	}
	var started, finished []string
	rep := Run(context.Background(), Options{
		Version: "test", DataDir: t.TempDir(),
		OnStart: func(id string) { started = append(started, id) },
		OnCheck: func(c Check) { finished = append(finished, c.ID) },
	})
	if len(rep.Checks) != len(steps) || len(started) != len(steps) || len(finished) != len(steps) {
		t.Fatalf("%d vérifications sur %d (%d commencées, %d finies)", len(rep.Checks), len(steps), len(started), len(finished))
	}
	for _, c := range rep.Checks {
		if c.Status != OK && c.Status != Warn && c.Status != Fail && c.Status != Info {
			t.Errorf("%s : état %q", c.ID, c.Status)
		}
		if c.Detail == "" || strings.Contains(c.Detail, "panique") || strings.Contains(c.Detail, "bloqué") {
			t.Errorf("%s : %q", c.ID, c.Detail)
		}
	}
	t.Log("\n" + rep.Text)
}
