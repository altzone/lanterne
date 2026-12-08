package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/altzone/lanterne/internal/term"
)

// termText attend qu'un texte apparaisse dans la sortie d'une session.
func termText(t *testing.T, p *fakePlatform, id, want string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var got string
	for time.Now().Before(deadline) {
		p.mu.Lock()
		got = string(p.termOut[id])
		p.mu.Unlock()
		if strings.Contains(got, want) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("session %s : %q attendu, sortie %q", id, want, got)
}

func waitEvent(t *testing.T, p *fakePlatform, event string, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if p.count(event) >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("événement %s attendu %d fois, reçu %d", event, n, p.count(event))
}

func openTerms(a *App) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.terms)
}

// En démonstration, le terminal répond sans ouvrir de connexion et ne laisse
// aucune trace dans les connexions récentes.
func TestTermDemo(t *testing.T) {
	a, p := newApp(t)
	if err := a.LoadDemo(); err != nil {
		t.Fatal(err)
	}
	ip := a.GetDevices()[0].IP
	res, err := a.TermOpen(TermRequest{ID: "t1", Protocol: term.SSH, Host: ip, User: "admin", Name: "Routeur"})
	if err != nil || res.Status != "ok" || !res.Demo {
		t.Fatalf("ouverture : %+v %v", res, err)
	}
	termText(t, p, "t1", "démonstration")
	if err := a.TermWrite("t1", "hostname\r"); err != nil {
		t.Fatal(err)
	}
	termText(t, p, "t1", "routeur\r\n")
	if err := a.TermResize("t1", 120, 40); err != nil {
		t.Error(err)
	}
	a.TermCloseAll()
	waitEvent(t, p, "term:closed", 1)
	if openTerms(a) != 0 {
		t.Error("la session fermée est restée dans la table")
	}
	if a.TermWrite("t1", "x") == nil {
		t.Error("écriture acceptée sur une session fermée")
	}
	if len(a.TermRecent()) != 0 {
		t.Error("la démonstration ne doit pas alimenter les connexions récentes")
	}
}

func TestTermValidation(t *testing.T) {
	a, _ := newApp(t)
	for _, req := range []TermRequest{
		{ID: "", Protocol: term.SSH, Host: "192.168.1.1", User: "a"},
		{ID: "T 1", Protocol: term.SSH, Host: "192.168.1.1", User: "a"},
		{ID: "t1", Protocol: term.SSH, Host: "192.168.1.1"},
		{ID: "t1", Protocol: term.SSH, Host: "a b", User: "a"},
		{ID: "t1", Protocol: term.SSH, Host: "192.168.1.1", User: "a\nb"},
		{ID: "t1", Protocol: "rlogin", Host: "192.168.1.1", User: "a"},
	} {
		if _, err := a.TermOpen(req); err == nil {
			t.Errorf("%+v aurait dû être refusé", req)
		}
	}
	if openTerms(a) != 0 {
		t.Error("une demande refusée a laissé une session")
	}
}

// Session Telnet réelle sur un serveur local : sortie, frappe, fermeture
// par l'appareil, connexion retenue dans les récentes.
func TestTermTelnet(t *testing.T) {
	a, p := newApp(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portText, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portText)
	got := make(chan string, 4)
	done := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = conn.Write([]byte("login: "))
		buf := make([]byte, 64)
		n, _ := conn.Read(buf)
		got <- string(buf[:n])
		<-done
		conn.Close()
	}()

	res, err := a.TermOpen(TermRequest{ID: "tel-1", Protocol: term.Telnet, Host: "127.0.0.1", Port: port, Name: "Switch"})
	if err != nil || res.Status != "ok" || res.Demo {
		t.Fatalf("ouverture : %+v %v", res, err)
	}
	if _, err := a.TermOpen(TermRequest{ID: "tel-1", Protocol: term.Telnet, Host: "127.0.0.1", Port: port}); err == nil {
		t.Error("un identifiant déjà pris a été accepté")
	}
	termText(t, p, "tel-1", "login: ")
	if err := a.TermWrite("tel-1", "admin\r"); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-got:
		if s != "admin\r\n" {
			t.Errorf("frappe reçue : %q", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("frappe non reçue")
	}
	close(done)
	waitEvent(t, p, "term:closed", 1)
	if openTerms(a) != 0 {
		t.Error("session restée ouverte")
	}

	recent := a.TermRecent()
	if len(recent) != 1 || recent[0].Protocol != term.Telnet || recent[0].Port != port || recent[0].Name != "Switch" {
		t.Fatalf("récentes : %+v", recent)
	}
	if err := a.TermForgetRecent(term.Telnet, "127.0.0.1", port, ""); err != nil || len(a.TermRecent()) != 0 {
		t.Errorf("oubli : %v %+v", err, a.TermRecent())
	}
}

// sshTestServer accepte le mot de passe « secret » et ouvre un interpréteur
// qui salue.
func sshTestServer(t *testing.T) (host string, port int) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		if string(pw) == "secret" {
			return nil, nil
		}
		return nil, errors.New("refusé")
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					ch, requests, err := newCh.Accept()
					if err != nil {
						return
					}
					go func() {
						for req := range requests {
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
						}
					}()
					_, _ = ch.Write([]byte("prompt> "))
					go func() {
						buf := make([]byte, 256)
						for {
							if _, err := ch.Read(buf); err != nil {
								return
							}
						}
					}()
				}
			}()
		}
	}()
	h, portText, _ := net.SplitHostPort(ln.Addr().String())
	port, _ = strconv.Atoi(portText)
	return h, port
}

// Le parcours d'une première connexion SSH : clé d'hôte à approuver, mot de
// passe refusé, puis session ouverte.
func TestTermSSHFlow(t *testing.T) {
	a, p := newApp(t)
	host, port := sshTestServer(t)
	req := TermRequest{ID: "s1", Protocol: term.SSH, Host: host, Port: port, User: "admin", Password: "faux"}

	res, err := a.TermOpen(req)
	if err != nil || res.Status != "hostkey" || res.HostKey == nil || res.HostKey.Changed {
		t.Fatalf("clé d'hôte : %+v %v", res, err)
	}
	if !strings.HasPrefix(res.HostKey.Fingerprint, "SHA256:") || res.HostKey.Type != "ssh-ed25519" {
		t.Errorf("empreinte : %+v", res.HostKey)
	}
	if openTerms(a) != 0 {
		t.Error("une ouverture en attente d'approbation a laissé une session")
	}
	if err := a.TermTrust("pas un hôte", res.HostKey.Key, false); err == nil {
		t.Error("hôte invalide accepté")
	}
	if err := a.TermTrust(res.HostKey.Host, res.HostKey.Key, false); err != nil {
		t.Fatal(err)
	}

	if res, err = a.TermOpen(req); err != nil || res.Status != "auth" {
		t.Fatalf("mot de passe faux : %+v %v", res, err)
	}
	req.Password = "secret"
	if res, err = a.TermOpen(req); err != nil || res.Status != "ok" {
		t.Fatalf("ouverture : %+v %v", res, err)
	}
	termText(t, p, "s1", "prompt> ")
	if recent := a.TermRecent(); len(recent) != 1 || recent[0].User != "admin" {
		t.Errorf("récentes : %+v", recent)
	}
	// Le fichier du carnet ne contient aucun mot de passe.
	raw, err := os.ReadFile(filepath.Join(a.store.Dir(), termBookFile))
	if err != nil || bytes.Contains(raw, []byte("secret")) {
		t.Errorf("carnet : %v, mot de passe présent : %v", err, bytes.Contains(raw, []byte("secret")))
	}

	// La remise à zéro ferme la session et efface le carnet.
	if err := a.ResetData(); err != nil {
		t.Fatal(err)
	}
	waitEvent(t, p, "term:closed", 1)
	if _, err := os.Stat(filepath.Join(a.store.Dir(), termBookFile)); !os.IsNotExist(err) {
		t.Errorf("le carnet aurait dû être effacé : %v", err)
	}
	req.ID = "s2"
	if res, _ = a.TermOpen(req); res.Status != "hostkey" {
		t.Errorf("après remise à zéro, la clé doit être redemandée : %+v", res)
	}
}

func TestTermKeyFile(t *testing.T) {
	a, p := newApp(t)
	dir := t.TempDir()
	ppk := filepath.Join(dir, "cle.ppk")
	_ = os.WriteFile(ppk, []byte("PuTTY-User-Key-File-3: ssh-ed25519\n"), 0o600)
	req := TermRequest{ID: "k1", Protocol: term.SSH, Host: "127.0.0.1", Port: 1, User: "admin", KeyPath: ppk}
	if _, err := a.TermOpen(req); !errors.Is(err, term.ErrPuTTYKey) {
		t.Errorf("clé PuTTY : %v", err)
	}
	req.KeyPath = filepath.Join(dir, "absente")
	if _, err := a.TermOpen(req); err == nil {
		t.Error("fichier absent accepté")
	}
	p.pick = ppk
	if got, _ := a.PickKeyFile(); got != ppk {
		t.Errorf("fichier choisi : %q", got)
	}
}

func TestOpenExternalTerminal(t *testing.T) {
	a, p := newApp(t)
	last := func() string { return strings.Join(p.launches[len(p.launches)-1], " ") }

	// PuTTY installé : c'est lui qui ouvre SSH et Telnet.
	if err := a.OpenExternalTerminal(term.SSH, "192.168.1.8", 0, ` BUREAU\j.martin `); err != nil {
		t.Fatal(err)
	}
	if got := last(); got != `putty -ssh BUREAU\j.martin@192.168.1.8 -P 22` {
		t.Errorf("PuTTY SSH : %q", got)
	}
	if err := a.OpenExternalTerminal(term.Telnet, "sw-core.lan", 2323, ""); err != nil {
		t.Fatal(err)
	}
	if got := last(); got != "putty -telnet sw-core.lan -P 2323" {
		t.Errorf("PuTTY Telnet : %q", got)
	}

	// Sans PuTTY : le client OpenSSH de Windows pour SSH, un message pour Telnet.
	p.missing = map[string]bool{"putty": true}
	if err := a.OpenExternalTerminal(term.SSH, "192.168.1.8", 0, "admin"); err != nil {
		t.Fatal(err)
	}
	if got := last(); got != "ssh admin@192.168.1.8" {
		t.Errorf("OpenSSH : %q", got)
	}
	if err := a.OpenExternalTerminal(term.SSH, "192.168.1.8", 2222, ""); err != nil {
		t.Fatal(err)
	}
	if got := last(); got != "ssh -p 2222 192.168.1.8" {
		t.Errorf("OpenSSH avec port : %q", got)
	}
	if err := a.OpenExternalTerminal(term.Telnet, "192.168.1.8", 0, ""); err == nil || !strings.Contains(err.Error(), "PuTTY") {
		t.Errorf("Telnet sans PuTTY : %v", err)
	}

	// Rien de ce qui pourrait devenir une option ou une commande ne passe.
	n := len(p.launches)
	for _, user := range []string{"-oProxyCommand=calc", "a b", "a&calc", "a|b", "root@autre", `a"b`, "a;b", "a%PATH%", "a^b", "a(b)", strings.Repeat("u", 65)} {
		if a.OpenExternalTerminal(term.SSH, "192.168.1.8", 22, user) == nil {
			t.Errorf("utilisateur %q accepté", user)
		}
	}
	for _, host := range []string{"", "-oProxyCommand=calc", "a b", "a&calc", "%PATH%", "fe80::1%eth0", `a"b`} {
		if a.OpenExternalTerminal(term.SSH, host, 22, "admin") == nil {
			t.Errorf("hôte %q accepté", host)
		}
	}
	if a.OpenExternalTerminal("rlogin", "192.168.1.8", 0, "") == nil || a.OpenExternalTerminal(term.SSH, "192.168.1.8", 70000, "") == nil {
		t.Error("protocole ou port invalide accepté")
	}
	if len(p.launches) != n {
		t.Error("une demande refusée a tout de même lancé un programme")
	}
}

func TestSaveTerminalLog(t *testing.T) {
	a, p := newApp(t)
	path, err := a.SaveTerminalLog("sw/core:22", "ligne 1\nligne 2\r\n")
	if err != nil || path == "" {
		t.Fatal(path, err)
	}
	for name, data := range p.saved {
		if !strings.HasPrefix(name, "terminal-sw-core-22-") || !strings.HasSuffix(name, ".txt") {
			t.Errorf("nom : %q", name)
		}
		if string(data) != "\ufeffligne 1\r\nligne 2\r\n" {
			t.Errorf("contenu : %q", data)
		}
	}
}

// La sortie d'un appareil bavard est regroupée, dans l'ordre et sans perte.
func TestTermRunBatches(t *testing.T) {
	p := &fakePlatform{}
	run := &termRun{id: "x", emit: p.Emit}
	var want bytes.Buffer
	for i := 0; i < 2000; i++ {
		chunk := []byte(strconv.Itoa(i) + "\r\n")
		want.Write(chunk)
		run.data(chunk)
	}
	run.flush()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !bytes.Equal(p.termOut["x"], want.Bytes()) {
		t.Error("sortie perdue ou désordonnée")
	}
	if n := p.events["term:data"]; n >= 2000 || n == 0 {
		t.Errorf("%d événements pour 2000 morceaux : pas de regroupement", n)
	}
}
