package app

import (
	"os"
	"strings"
	"testing"

	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/term"
)

// Les essais décrivent le comportement de Windows, sur tous les systèmes ;
// ceux du Mac rétablissent onMac eux-mêmes.
func TestMain(m *testing.M) {
	onMac = false
	os.Exit(m.Run())
}

func macMode(t *testing.T) {
	t.Helper()
	onMac = true
	t.Cleanup(func() { onMac = false })
}

func TestMacLaunchers(t *testing.T) {
	macMode(t)
	a, p := newApp(t)
	last := func() string { return strings.Join(p.launches[len(p.launches)-1], " ") }

	if err := a.OpenRDP("192.168.1.7"); err != nil {
		t.Fatal(err)
	}
	if got := last(); got != "open rdp://full%20address=s:192.168.1.7:3389" {
		t.Errorf("RDP : %q", got)
	}
	if err := a.OpenRDP("fd00::7"); err != nil {
		t.Fatal(err)
	}
	if got := last(); got != "open rdp://full%20address=s:[fd00::7]:3389" {
		t.Errorf("RDP IPv6 : %q", got)
	}
	if err := a.OpenRDP("pc; rm -rf"); err == nil {
		t.Error("adresse invalide acceptée")
	}

	seenLive(a, model.Device{IP: "192.168.1.5", Shares: nasShares()}, model.Device{IP: "fd00::5", Shares: nasShares()})
	shares := map[[2]string]string{
		{"192.168.1.5", "Dossier public de Claire"}: "open smb://192.168.1.5/Dossier%20public%20de%20Claire",
		{"192.168.1.5", "Photos, vacances=2024"}:    "open smb://192.168.1.5/Photos,%20vacances=2024",
		{"fd00::5", "Sauvegardes"}:                  "open smb://[fd00::5]/Sauvegardes",
	}
	for in, want := range shares {
		if err := a.OpenShare(in[0], in[1]); err != nil {
			t.Fatalf("OpenShare %v : %v", in, err)
		}
		if got := last(); got != want {
			t.Errorf("OpenShare %v : %q, attendu %q", in, got, want)
		}
	}

	terms := []struct {
		user, host string
		port       int
		want       string
	}{
		{"admin", "192.168.1.8", 0, "open ssh://admin@192.168.1.8"},
		{"", "192.168.1.8", 2222, "open ssh://192.168.1.8:2222"},
		{`BUREAU\j.martin`, "sw-core.lan", 22, "open ssh://BUREAU%5Cj.martin@sw-core.lan"},
		{"", "fd00::8", 0, "open ssh://[fd00::8]"},
		{"", "fd00::8", 2222, "open ssh://[fd00::8]:2222"},
	}
	for _, c := range terms {
		if err := a.OpenExternalTerminal(term.SSH, c.host, c.port, c.user); err != nil {
			t.Fatalf("%v : %v", c, err)
		}
		if got := last(); got != c.want {
			t.Errorf("SSH %v : %q, attendu %q", c, got, c.want)
		}
	}
	n := len(p.launches)
	if err := a.OpenExternalTerminal(term.Telnet, "sw-core.lan", 23, ""); err == nil || len(p.launches) != n {
		t.Errorf("Telnet sous macOS : %v", err)
	}
}
