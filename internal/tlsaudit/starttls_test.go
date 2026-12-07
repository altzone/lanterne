package tlsaudit

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/altzone/lanterne/internal/model"
)

// dialogue décrit le préambule en clair d'un faux serveur : ce qu'il envoie
// d'abord, puis, pour chaque ligne reçue, sa réponse.
type dialogue struct {
	greeting string
	replies  []string // une réponse par ligne reçue du client
}

// serveStartTLS joue le préambule puis passe en TLS sur la même connexion.
func serveStartTLS(t testing.TB, d dialogue, cfg *tls.Config) (string, int, *atomic.Int32) {
	var upgrades atomic.Int32
	ip, port := listen(t, func(conn net.Conn) {
		r := bufio.NewReader(conn)
		if _, err := io.WriteString(conn, d.greeting); err != nil {
			return
		}
		for _, reply := range d.replies {
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			if _, err := io.WriteString(conn, reply); err != nil {
				return
			}
		}
		if cfg == nil || r.Buffered() > 0 {
			return
		}
		upgrades.Add(1)
		serveConn(conn, cfg)
	})
	return ip, port, &upgrades
}

func TestStartTLSText(t *testing.T) {
	t.Parallel()
	cert := testCA.issue(t, spec{cn: "mail.lan", dns: []string{"mail.lan"}, ips: loopback})
	cases := map[string]dialogue{
		"smtp": {"220 mail.lan ESMTP Postfix\r\n", []string{"250-mail.lan\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 8BITMIME\r\n", "220 2.0.0 Ready to start TLS\r\n"}},
		"imap": {"* OK [CAPABILITY IMAP4rev1 STARTTLS] Dovecot ready.\r\n", []string{"a1 OK Begin TLS negotiation now.\r\n"}},
		"pop3": {"+OK Dovecot ready.\r\n", []string{"+OK Begin TLS negotiation now.\r\n"}},
		"ftp":  {"220-Bienvenue\r\n220 ProFTPD Server ready.\r\n", []string{"234 AUTH TLS successful\r\n"}},
	}
	for proto, d := range cases {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			ip, port, _ := serveStartTLS(t, d, modern(cert))
			rep := audit(t, ip, port, Options{StartTLS: " " + strings.ToUpper(proto) + " ", Names: []string{"mail.lan"}})
			if rep.Error != "" {
				t.Fatalf("erreur : %s", rep.Error)
			}
			if rep.StartTLS != proto || rep.NegotiatedVersion != "TLS 1.3" || rep.ALPN != "" {
				t.Errorf("rapport : %+v", rep)
			}
			if rep.Cert == nil || rep.Cert.CommonName != "mail.lan" || !rep.Trusted || !rep.HostnameOK {
				t.Errorf("certificat : %+v", rep.Cert)
			}
			wantCodes(t, rep)
			wantGrade(t, rep, "A")
		})
	}
}

func TestStartTLSRefused(t *testing.T) {
	t.Parallel()
	cases := map[string]dialogue{
		"smtp":  {"220 mail.lan ESMTP\r\n", []string{"250 mail.lan\r\n", "502 5.5.1 Command not implemented\r\n"}},
		"imap":  {"* OK ready\r\n", []string{"* BYE\r\na1 BAD Unknown command\r\n"}},
		"pop3":  {"+OK ready\r\n", []string{"-ERR Unknown command\r\n"}},
		"ftp":   {"220 FTP ready\r\n", []string{"500 AUTH not understood\r\n"}},
		"smtp2": {"554 No SMTP service here\r\n", nil},
		"imap2": {"SSH-2.0-OpenSSH_9.6\r\n", nil},
		"pop32": {"", nil},
		"ftp2":  {strings.Repeat("220-encore\r\n", 200), nil},
		"smtp3": {strings.Repeat("x", 5000), nil},
	}
	for name, d := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ip, port, upgrades := serveStartTLS(t, d, nil)
			proto := strings.TrimRight(name, "23")
			for _, deep := range []bool{false, true} {
				rep := audit(t, ip, port, Options{StartTLS: proto, Deep: deep})
				if !strings.HasPrefix(rep.Error, ErrStartTLS+": ") {
					t.Errorf("erreur : %q", rep.Error)
				}
				if rep.Cert != nil || rep.Grade != "" || len(rep.Issues) != 0 || len(rep.Versions) != 0 {
					t.Errorf("rapport vide attendu : %+v", rep)
				}
			}
			if upgrades.Load() != 0 {
				t.Error("le serveur n'aurait pas dû passer en TLS")
			}
		})
	}
	rep := audit(t, "127.0.0.1", 1, Options{StartTLS: "xmpp"})
	if rep.Error == "" || rep.StartTLS != "xmpp" {
		t.Errorf("protocole inconnu : %+v", rep)
	}
}

// binaryStartTLS : préambules binaires (lecture d'une requête de taille fixe,
// réponse, puis TLS).
func binaryStartTLS(t testing.TB, requestLen int, reply []byte, cfg *tls.Config) (string, int) {
	return listen(t, func(conn net.Conn) {
		if _, err := io.ReadFull(conn, make([]byte, requestLen)); err != nil {
			return
		}
		if _, err := conn.Write(reply); err != nil || cfg == nil {
			return
		}
		serveConn(conn, cfg)
	})
}

func TestStartTLSBinary(t *testing.T) {
	t.Parallel()
	cert := testCA.issue(t, spec{cn: "srv.lan", ips: loopback})
	cfg := modern(cert)
	rdpOK := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x1f, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00}
	rdpFail := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x03, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00}
	rdpLegacy := []byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00}
	ldapOK := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}
	ldapFail := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x02, 0x04, 0x00, 0x04, 0x00}
	// Active Directory : longueurs en forme longue et OID en retour.
	ldapAD := []byte{0x30, 0x84, 0x00, 0x00, 0x00, 0x28, 0x02, 0x01, 0x01, 0x78, 0x84, 0x00, 0x00, 0x00, 0x1f, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x8a, 0x16}
	ldapAD = append(ldapAD, "1.3.6.1.4.1.1466.20037"...)
	ldapReqLen := 2 + 3 + 2 + 2 + len("1.3.6.1.4.1.1466.20037")

	cases := []struct {
		name, proto string
		requestLen  int
		reply       []byte
		ok          bool
	}{
		{"rdp", "rdp", 19, rdpOK, true},
		{"rdp refusé", "rdp", 19, rdpFail, false},
		{"rdp historique", "rdp", 19, rdpLegacy, false},
		{"rdp tronqué", "rdp", 19, rdpOK[:9], false},
		{"rdp longueur absurde", "rdp", 19, []byte{0x03, 0x00, 0xff, 0xff, 0x0e, 0xd0}, false},
		{"ldap", "ldap", ldapReqLen, ldapOK, true},
		{"ldap Active Directory", "ldap", ldapReqLen, ldapAD, true},
		{"ldap refusé", "ldap", ldapReqLen, ldapFail, false},
		{"ldap sans code", "ldap", ldapReqLen, []byte{0x30, 0x07, 0x02, 0x01, 0x01, 0x78, 0x02, 0x0a, 0x00}, false},
		{"ldap autre réponse", "ldap", ldapReqLen, []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}, false},
		{"ldap longueurs fausses", "ldap", ldapReqLen, []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x78, 0x50, 0x0a}, false},
		{"ldap tronqué", "ldap", ldapReqLen, ldapOK[:5], false},
		{"ldap forme longue", "ldap", ldapReqLen, []byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff}, false},
		{"postgres", "postgres", 8, []byte("S"), true},
		{"postgres refusé", "postgres", 8, []byte("N"), false},
		{"postgres erreur", "postgres", 8, []byte("EFATAL"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var srvCfg *tls.Config
			if c.ok {
				srvCfg = cfg
			}
			ip, port := binaryStartTLS(t, c.requestLen, c.reply, srvCfg)
			rep := audit(t, ip, port, Options{StartTLS: c.proto})
			if c.ok {
				if rep.Error != "" || rep.Cert == nil || rep.Cert.CommonName != "srv.lan" || rep.StartTLS != c.proto {
					t.Errorf("rapport : erreur %q, certificat %+v", rep.Error, rep.Cert)
				}
				wantGrade(t, rep, "A")
				return
			}
			if !strings.HasPrefix(rep.Error, ErrStartTLS+": ") || rep.Cert != nil {
				t.Errorf("erreur : %q", rep.Error)
			}
		})
	}
}

func TestStartTLSDeep(t *testing.T) {
	t.Parallel()
	// Chaque connexion de l'audit approfondi rejoue le préambule, y compris
	// pour les sondes brutes.
	cert := selfSign(t, spec{cn: "mail.lan", ips: loopback, key: rsa2048()})
	d := dialogue{"220 mail.lan ESMTP\r\n", []string{"250-mail.lan\r\n250 STARTTLS\r\n", "220 Go ahead\r\n"}}
	ip, port, upgrades := serveStartTLS(t, d, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
	})
	rep := audit(t, ip, port, Options{StartTLS: "smtp", Deep: true})
	if rep.Error != "" {
		t.Fatalf("erreur : %s", rep.Error)
	}
	wantVersions(t, rep, "TLS 1.0", "TLS 1.1", "TLS 1.2")
	weak := wantIssue(t, rep, "weak_cipher", model.SeverityWarning)
	if weak.Detail != "TLS_RSA_WITH_3DES_EDE_CBC_SHA" {
		t.Errorf("weak_cipher : %q", weak.Detail)
	}
	wantCodes(t, rep, "self_signed", "tls10_enabled", "tls11_enabled", "no_tls13", "weak_cipher")
	wantGrade(t, rep, "E")
	if n := upgrades.Load(); n < 8 {
		t.Errorf("%d connexions passées en TLS, au moins 8 attendues", n)
	}
}

func TestStartTLSAuto(t *testing.T) {
	t.Parallel()
	// « auto » sur un port sans STARTTLS usuel : TLS direct.
	cert := testCA.issue(t, spec{cn: "device", ips: loopback})
	ip, port := serveTLS(t, modern(cert))
	rep := audit(t, ip, port, Options{StartTLS: "auto"})
	if rep.Error != "" || rep.StartTLS != "" || rep.Cert == nil {
		t.Errorf("rapport : %+v", rep)
	}
}

func TestReadReply(t *testing.T) {
	t.Parallel()
	cases := []struct {
		input, code, last string
		fail              bool
	}{
		{"220 ok\r\n", "220", "220 ok", false},
		{"220-a\r\n220-b\r\n220 c\r\n", "220", "220 c", false},
		{"250\n", "250", "250", false},
		{"\r\n\r\n421 bye\r\n", "421", "421 bye", false},
		{"220-sans fin\r\n", "", "", true},
		{"", "", "", true},
	}
	for _, c := range cases {
		client, server := net.Pipe()
		go func() {
			_, _ = io.WriteString(server, c.input)
			server.Close()
		}()
		code, last, err := readReply(client)
		client.Close()
		if (err != nil) != c.fail || (!c.fail && (code != c.code || last != c.last)) {
			t.Errorf("%q : code %q, ligne %q, erreur %v", c.input, code, last, err)
		}
	}
}
