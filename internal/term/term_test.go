package term

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/altzone/lanterne/internal/safefile"
)

// capture rassemble ce qu'une session envoie à l'interface.
type capture struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	closed chan error
}

func newCapture() *capture { return &capture{closed: make(chan error, 1)} }

func (c *capture) sink() Sink {
	return Sink{
		Data: func(p []byte) {
			c.mu.Lock()
			c.buf.Write(p)
			c.mu.Unlock()
		},
		Closed: func(err error) { c.closed <- err },
	}
}

func (c *capture) text() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

// waitFor attend qu'un texte apparaisse dans la sortie.
func (c *capture) waitFor(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(c.text(), want) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%q attendu, sortie : %q", want, c.text())
}

func (c *capture) waitClosed(t *testing.T) error {
	t.Helper()
	select {
	case err := <-c.closed:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("la session ne s'est pas fermée")
		return nil
	}
}

// sshServer est un serveur SSH d'essai : il répète ce qu'il reçoit et note
// les tailles de fenêtre annoncées.
type sshServer struct {
	addr string
	host string
	port int
	key  ssh.Signer

	mu    sync.Mutex
	sizes []string
}

func (s *sshServer) lastSize() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sizes) == 0 {
		return ""
	}
	return s.sizes[len(s.sizes)-1]
}

func newSigner(t *testing.T) (ssh.Signer, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer, priv
}

func startSSH(t *testing.T, cfg *ssh.ServerConfig) *sshServer {
	t.Helper()
	signer, _ := newSigner(t)
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	host, portText, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portText)
	srv := &sshServer{addr: ln.Addr().String(), host: host, port: port, key: signer}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.serve(conn, cfg)
		}
	}()
	return srv
}

func (s *sshServer) serve(conn net.Conn, cfg *ssh.ServerConfig) {
	defer conn.Close()
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, requests, err := newCh.Accept()
		if err != nil {
			return
		}
		go func() {
			for req := range requests {
				switch req.Type {
				case "pty-req":
					// nom du terminal, puis colonnes et lignes
					n := int(req.Payload[3])
					p := req.Payload[4+n:]
					s.note(p)
				case "window-change":
					s.note(req.Payload)
				}
				if req.WantReply {
					_ = req.Reply(req.Type == "pty-req" || req.Type == "shell" || req.Type == "window-change", nil)
				}
			}
		}()
		go func() {
			defer ch.Close()
			_, _ = ch.Write([]byte("bienvenue\r\n"))
			buf := make([]byte, 1024)
			for {
				n, err := ch.Read(buf)
				if n > 0 {
					if strings.Contains(string(buf[:n]), "exit") {
						_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
						return
					}
					_, _ = ch.Write(append([]byte("echo:"), buf[:n]...))
				}
				if err != nil {
					return
				}
			}
		}()
	}
}

func (s *sshServer) note(p []byte) {
	if len(p) < 8 {
		return
	}
	cols := int(p[0])<<24 | int(p[1])<<16 | int(p[2])<<8 | int(p[3])
	rows := int(p[4])<<24 | int(p[5])<<16 | int(p[6])<<8 | int(p[7])
	s.mu.Lock()
	s.sizes = append(s.sizes, strconv.Itoa(cols)+"x"+strconv.Itoa(rows))
	s.mu.Unlock()
}

func passwordServer(password string) *ssh.ServerConfig {
	return &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, given []byte) (*ssh.Permissions, error) {
			if string(given) == password {
				return nil, nil
			}
			return nil, errors.New("refusé")
		},
		BannerCallback: func(ssh.ConnMetadata) string { return "Acces reserve\n" },
	}
}

func newBook(t *testing.T) *Book {
	t.Helper()
	b, _ := OpenBook(filepath.Join(t.TempDir(), "terminal.json"))
	return b
}

func TestSSHHostKeyThenSession(t *testing.T) {
	srv := startSSH(t, passwordServer("secret"))
	book := newBook(t)
	o := Options{Protocol: SSH, Host: srv.host, Port: srv.port, User: "admin", Password: "secret", Cols: 100, Rows: 30}

	// Première connexion : la clé est inconnue, rien n'est ouvert.
	_, err := Open(context.Background(), o, book, Sink{})
	var hk *HostKeyError
	if !errors.As(err, &hk) {
		t.Fatalf("clé inconnue attendue, reçu %v", err)
	}
	if hk.Changed || hk.Type != ssh.KeyAlgoED25519 || hk.Fingerprint != ssh.FingerprintSHA256(srv.key.PublicKey()) || hk.Host != srv.addr {
		t.Fatalf("clé présentée : %+v", hk)
	}
	if err := book.Trust(hk.Host, hk.Key, false); err != nil {
		t.Fatal(err)
	}

	// Clé approuvée : la session s'ouvre, avec la bannière puis l'accueil.
	c := newCapture()
	s, err := Open(context.Background(), o, book, c.sink())
	if err != nil {
		t.Fatal(err)
	}
	c.waitFor(t, "Acces reserve\r\n")
	c.waitFor(t, "bienvenue")
	if got := srv.lastSize(); got != "100x30" {
		t.Errorf("taille annoncée : %q", got)
	}
	if err := s.Write([]byte("salut")); err != nil {
		t.Fatal(err)
	}
	c.waitFor(t, "echo:salut")
	if err := s.Resize(132, 43); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for srv.lastSize() != "132x43" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := srv.lastSize(); got != "132x43" {
		t.Errorf("nouvelle taille : %q", got)
	}

	// L'interpréteur rend la main : fin normale, sans erreur.
	_ = s.Write([]byte("exit\r"))
	if err := c.waitClosed(t); err != nil {
		t.Errorf("fin normale attendue, reçu %v", err)
	}

	// Le carnet a été enregistré : un autre carnet du même fichier connaît la clé.
	again, outcome := OpenBook(book.path)
	if outcome != safefile.Loaded || again.check(srv.addr, srv.key.PublicKey()) != nil {
		t.Errorf("clé non retrouvée après relecture (%v)", outcome)
	}
}

func TestSSHCloseByUser(t *testing.T) {
	srv := startSSH(t, passwordServer("secret"))
	book := newBook(t)
	_ = book.Trust(srv.addr, wireKey(srv.key.PublicKey()), false)
	c := newCapture()
	s, err := Open(context.Background(), Options{Protocol: SSH, Host: srv.host, Port: srv.port, User: "a", Password: "secret"}, book, c.sink())
	if err != nil {
		t.Fatal(err)
	}
	c.waitFor(t, "bienvenue")
	_ = s.Close()
	if err := c.waitClosed(t); err != nil {
		t.Errorf("fermeture voulue : pas d'erreur attendue, reçu %v", err)
	}
}

func wireKey(k ssh.PublicKey) string {
	e := (&Book{}).check("x", k)
	return e.Key
}

func TestSSHChangedHostKey(t *testing.T) {
	srv := startSSH(t, passwordServer("secret"))
	book := newBook(t)
	other, _ := newSigner(t)
	if err := book.Trust(srv.addr, wireKey(other.PublicKey()), false); err != nil {
		t.Fatal(err)
	}
	o := Options{Protocol: SSH, Host: srv.host, Port: srv.port, User: "admin", Password: "secret"}
	_, err := Open(context.Background(), o, book, Sink{})
	var hk *HostKeyError
	if !errors.As(err, &hk) || !hk.Changed {
		t.Fatalf("clé changée attendue, reçu %v", err)
	}
	if len(hk.Known) != 1 || hk.Known[0] != ssh.FingerprintSHA256(other.PublicKey()) {
		t.Errorf("empreinte connue : %v", hk.Known)
	}
	// Remplacer : l'ancienne clé est oubliée, la connexion passe.
	if err := book.Trust(hk.Host, hk.Key, true); err != nil {
		t.Fatal(err)
	}
	c := newCapture()
	s, err := Open(context.Background(), o, book, c.sink())
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if book.check(srv.addr, other.PublicKey()) == nil {
		t.Error("l'ancienne clé aurait dû être oubliée")
	}
}

func TestSSHAuth(t *testing.T) {
	srv := startSSH(t, passwordServer("secret"))
	book := newBook(t)
	_ = book.Trust(srv.addr, wireKey(srv.key.PublicKey()), false)
	o := Options{Protocol: SSH, Host: srv.host, Port: srv.port, User: "admin"}

	for _, password := range []string{"", "faux"} {
		o.Password = password
		if _, err := Open(context.Background(), o, book, Sink{}); !errors.Is(err, ErrAuth) {
			t.Errorf("mot de passe %q : refus attendu, reçu %v", password, err)
		}
	}
}

func TestSSHKeyboardInteractive(t *testing.T) {
	cfg := &ssh.ServerConfig{
		KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := ask("", "", []string{"Password: "}, []bool{false})
			if err != nil || len(answers) != 1 || answers[0] != "secret" {
				return nil, errors.New("refusé")
			}
			return nil, nil
		},
	}
	srv := startSSH(t, cfg)
	book := newBook(t)
	_ = book.Trust(srv.addr, wireKey(srv.key.PublicKey()), false)
	c := newCapture()
	s, err := Open(context.Background(), Options{Protocol: SSH, Host: srv.host, Port: srv.port, User: "admin", Password: "secret"}, book, c.sink())
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}

func TestSSHKey(t *testing.T) {
	signer, priv := newSigner(t)
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), signer.PublicKey().Marshal()) {
				return nil, nil
			}
			return nil, errors.New("clé inconnue")
		},
	}
	srv := startSSH(t, cfg)
	book := newBook(t)
	_ = book.Trust(srv.addr, wireKey(srv.key.PublicKey()), false)

	plain, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("phrase"))
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Protocol: SSH, Host: srv.host, Port: srv.port, User: "admin", Key: pem.EncodeToMemory(plain)}
	s, err := Open(context.Background(), o, book, newCapture().sink())
	if err != nil {
		t.Fatalf("clé en clair : %v", err)
	}
	s.Close()

	o.Key = pem.EncodeToMemory(sealed)
	if _, err := Open(context.Background(), o, book, Sink{}); !errors.Is(err, ErrPassphrase) {
		t.Errorf("clé chiffrée sans phrase : %v", err)
	}
	o.KeyPass = "fausse"
	if _, err := Open(context.Background(), o, book, Sink{}); !errors.Is(err, ErrPassphrase) {
		t.Errorf("mauvaise phrase : %v", err)
	}
	o.KeyPass = "phrase"
	s, err = Open(context.Background(), o, book, newCapture().sink())
	if err != nil {
		t.Fatalf("clé chiffrée : %v", err)
	}
	s.Close()

	o.Key, o.KeyPass = []byte("PuTTY-User-Key-File-3: ssh-ed25519\n"), ""
	if _, err := Open(context.Background(), o, book, Sink{}); !errors.Is(err, ErrPuTTYKey) {
		t.Errorf("clé PuTTY : %v", err)
	}
	o.Key = []byte("pas une clé")
	if _, err := Open(context.Background(), o, book, Sink{}); !errors.Is(err, ErrKey) {
		t.Errorf("clé illisible : %v", err)
	}
}

func TestSSHLegacy(t *testing.T) {
	cfg := passwordServer("secret")
	cfg.KeyExchanges = []string{ssh.InsecureKeyExchangeDH1SHA1}
	cfg.Ciphers = []string{ssh.InsecureCipherAES128CBC}
	srv := startSSH(t, cfg)
	book := newBook(t)
	_ = book.Trust(srv.addr, wireKey(srv.key.PublicKey()), false)
	o := Options{Protocol: SSH, Host: srv.host, Port: srv.port, User: "admin", Password: "secret"}
	if _, err := Open(context.Background(), o, book, Sink{}); !errors.Is(err, ErrLegacy) {
		t.Fatalf("algorithmes anciens : %v", err)
	}
	o.Legacy = true
	c := newCapture()
	s, err := Open(context.Background(), o, book, c.sink())
	if err != nil {
		t.Fatalf("mode ancien matériel : %v", err)
	}
	c.waitFor(t, "bienvenue")
	s.Close()
}

func TestOrderHostKeyAlgos(t *testing.T) {
	all := []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	got := orderHostKeyAlgos(all, []string{ssh.KeyAlgoRSA})
	want := []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("ordre : %v", got)
	}
	if got := orderHostKeyAlgos(all, nil); strings.Join(got, ",") != strings.Join(all, ",") {
		t.Errorf("sans clé connue, l'ordre ne change pas : %v", got)
	}
}

func TestOpenRefusals(t *testing.T) {
	book := newBook(t)
	for _, o := range []Options{
		{Protocol: SSH, Host: ""},
		{Protocol: SSH, Host: "-oProxyCommand=calc"},
		{Protocol: SSH, Host: "a b"},
		{Protocol: "rlogin", Host: "192.168.1.1"},
		{Protocol: Telnet, Host: "192.168.1.1", Port: 70000},
	} {
		if _, err := Open(context.Background(), o, book, Sink{}); err == nil {
			t.Errorf("%+v aurait dû être refusé", o)
		}
	}
	for host, want := range map[string]bool{
		"192.168.1.1": true, "nas.local": true, "fe80::1%eth0": true, "sw_core-01": true,
		"": false, "-x": false, ".x": false, "a/b": false, "a;b": false, "a\"b": false, "a&b": false,
	} {
		if ValidHost(host) != want {
			t.Errorf("ValidHost(%q) = %v", host, !want)
		}
	}
}

// Un port fermé donne une erreur lisible, sans attendre le délai.
func TestDialRefused(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	_, portText, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portText)
	ln.Close()
	_, err := Open(context.Background(), Options{Protocol: Telnet, Host: "127.0.0.1", Port: port}, nil, Sink{})
	if err == nil || !strings.Contains(err.Error(), "refusée") {
		t.Errorf("port fermé : %v", err)
	}
}

func TestTelnet(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portText, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portText)

	got := make(chan []byte, 16)
	var server net.Conn
	ready := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		server = conn
		close(ready)
		buf := make([]byte, 1024)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				got <- append([]byte(nil), buf[:n]...)
			}
			if err != nil {
				close(got)
				return
			}
		}
	}()

	c := newCapture()
	s, err := Open(context.Background(), Options{Protocol: Telnet, Host: "127.0.0.1", Port: port, Cols: 120, Rows: 40}, nil, c.sink())
	if err != nil {
		t.Fatal(err)
	}
	<-ready
	// collect lit ce que le client envoie jusqu'à y trouver want.
	var all []byte
	collect := func(want []byte) {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for !bytes.Contains(all, want) {
			select {
			case p, ok := <-got:
				if !ok {
					t.Fatalf("connexion fermée ; attendu % x, reçu % x", want, all)
				}
				all = append(all, p...)
			case <-deadline:
				t.Fatalf("attendu % x, reçu % x", want, all)
			}
		}
	}

	// Négociation : type de terminal, taille, écho et « go-ahead » acceptés,
	// le reste refusé ; une demande répétée ne reçoit pas de seconde réponse.
	_, _ = server.Write([]byte{
		tnIAC, tnDO, optTType, tnIAC, tnDO, optNAWS, tnIAC, tnWILL, optEcho, tnIAC, tnWILL, optSGA,
		tnIAC, tnDO, 39, tnIAC, tnWILL, 5, tnIAC, tnDO, 39, tnIAC, tnWILL, optEcho,
	})
	collect([]byte{tnIAC, tnWILL, optTType})
	collect([]byte{tnIAC, tnWILL, optNAWS, tnIAC, tnSB, optNAWS, 0, 120, 0, 40, tnIAC, tnSE})
	collect([]byte{tnIAC, tnDO, optEcho})
	collect([]byte{tnIAC, tnDO, optSGA})
	collect([]byte{tnIAC, tnWONT, 39})
	collect([]byte{tnIAC, tnDONT, 5})
	_, _ = server.Write([]byte{tnIAC, tnSB, optTType, 1, tnIAC, tnSE})
	collect(append([]byte{tnIAC, tnSB, optTType, 0}, append([]byte("xterm"), tnIAC, tnSE)...))
	if n := bytes.Count(all, []byte{tnIAC, tnWONT, 39}); n != 1 {
		t.Errorf("refus répété %d fois", n)
	}
	if n := bytes.Count(all, []byte{tnIAC, tnDO, optEcho}); n != 1 {
		t.Errorf("accord répété %d fois", n)
	}

	// Le texte passe sans les octets de protocole ; 255 doublé vaut 255.
	_, _ = server.Write([]byte{'l', 'o', 'g', tnIAC, tnIAC, 'i', 'n', ':', tnIAC, 241, ' '})
	c.waitFor(t, "log\xffin: ")

	// Frappe : retour chariot → CR LF, 255 doublé.
	all = nil
	if err := s.Write([]byte{'a', 'b', '\r', 0xff, 'c', '\r', '\n'}); err != nil {
		t.Fatal(err)
	}
	collect([]byte{'a', 'b', '\r', '\n', 0xff, 0xff, 'c', '\r', '\n'})

	// Nouvelle taille, dont une valeur 255 qui doit être doublée.
	all = nil
	_ = s.Resize(255, 50)
	collect([]byte{tnIAC, tnSB, optNAWS, 0, 255, 255, 0, 50, tnIAC, tnSE})

	// L'appareil raccroche : fin normale.
	server.Close()
	if err := c.waitClosed(t); err != nil {
		t.Errorf("fin de session Telnet : %v", err)
	}
}

func TestDemo(t *testing.T) {
	c := newCapture()
	s := OpenDemo(DemoHost{Name: "NAS Synology", IP: "192.168.1.20", MAC: "00:11:32:AA:BB:CC"}, c.sink())
	c.waitFor(t, "démonstration")
	c.waitFor(t, "admin@nas")
	_ = s.Write([]byte("ip x\x7fa\r"))
	c.waitFor(t, "inet 192.168.1.20/24")
	c.waitFor(t, "00:11:32:aa:bb:cc")
	_ = s.Write([]byte("rm -rf /\r"))
	c.waitFor(t, "rm: command not found")
	_ = s.Write([]byte("exit\r"))
	if err := c.waitClosed(t); err != nil {
		t.Error(err)
	}
	if err := s.Write([]byte("x")); err == nil {
		t.Error("une session fermée ne doit plus accepter de frappe")
	}

	en := newCapture()
	OpenDemo(DemoHost{Name: " ", English: true}, en.sink())
	en.waitFor(t, "Demo session")
	en.waitFor(t, "admin@demo")
}

func TestBook(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terminal.json")
	b, outcome := OpenBook(path)
	if outcome != safefile.Missing {
		t.Fatalf("carnet neuf : %v", outcome)
	}
	for i := 0; i < maxRecent+3; i++ {
		if err := b.Remember(Recent{Protocol: SSH, Host: "192.168.1." + strconv.Itoa(i), Port: 22, User: "admin"}); err != nil {
			t.Fatal(err)
		}
	}
	// La même connexion remonte en tête sans faire doublon.
	_ = b.Remember(Recent{Protocol: SSH, Host: "192.168.1.5", Port: 22, User: "admin", Name: "switch"})
	list := b.Recent()
	if len(list) != maxRecent || list[0].Host != "192.168.1.5" || list[0].Name != "switch" {
		t.Fatalf("récentes : %d, tête %+v", len(list), list[0])
	}
	n := 0
	for _, r := range list {
		if r.Host == "192.168.1.5" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("doublon : %d", n)
	}
	_ = b.Forget(SSH, "192.168.1.5", 22, "admin")
	if got := b.Recent(); len(got) != maxRecent-1 || got[0].Host == "192.168.1.5" {
		t.Errorf("après oubli : %d", len(got))
	}

	again, outcome := OpenBook(path)
	if outcome != safefile.Loaded || len(again.Recent()) != maxRecent-1 {
		t.Errorf("relecture : %v, %d", outcome, len(again.Recent()))
	}
	if err := b.Trust("h:22", "pas du base64 !", false); err == nil {
		t.Error("clé invalide acceptée")
	}
	if err := b.Reset(); err != nil {
		t.Fatal(err)
	}
	if again, outcome := OpenBook(path); outcome != safefile.Missing || len(again.Recent()) != 0 {
		t.Errorf("après remise à zéro : %v", outcome)
	}
}
