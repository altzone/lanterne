package services

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/altzone/lanterne/internal/model"
)

func TestMain(m *testing.M) {
	swallowPanics = false // un défaut d'analyse doit faire échouer les tests
	os.Exit(m.Run())
}

var testOpts = Options{Timeout: 1500 * time.Millisecond}

// serve ouvre un écouteur local ; handler est appelé pour chaque connexion.
func serve(t *testing.T, handler func(c net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				handler(c)
			}()
		}
	}()
	return l.Addr().String()
}

// at identifie le service écouté sur addr comme s'il était sur le port
// logique donné.
func at(port int, addr string) model.Port {
	return identify(context.Background(), "127.0.0.1", port, testOpts, addr)
}

// script joue un dialogue en mode ligne : envoie greeting, puis répond à
// chaque ligne reçue selon son préfixe.
func script(greeting string, replies map[string]string) func(net.Conn) {
	return func(c net.Conn) {
		if greeting != "" {
			io.WriteString(c, greeting)
		}
		rd := bufio.NewReader(c)
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			for prefix, reply := range replies {
				if strings.HasPrefix(strings.ToUpper(line), prefix) {
					io.WriteString(c, reply)
				}
			}
		}
	}
}

func expect(t *testing.T, what, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %q, attendu %q", what, got, want)
	}
}

func expectExtra(t *testing.T, p model.Port, key, want string) {
	t.Helper()
	if got := p.Extra[key]; got != want {
		t.Errorf("Extra[%q] = %q, attendu %q (Extra = %v)", key, got, want, p.Extra)
	}
}

// ---- bannières ----------------------------------------------------------------

func TestSSH(t *testing.T) {
	cases := []struct {
		banner, product, version, os, typ string
	}{
		{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n", "OpenSSH", "8.9p1", "Linux", ""},
		{"SSH-2.0-OpenSSH_for_Windows_8.1\r\n", "OpenSSH", "8.1", "Windows", ""},
		{"SSH-2.0-dropbear_2020.81\r\n", "Dropbear", "2020.81", "Linux", ""},
		{"SSH-2.0-ROSSSH\r\n", "MikroTik RouterOS SSH", "", "RouterOS", model.TypeRouter},
		{"SSH-2.0-Cisco-1.25\r\n", "Cisco SSH", "1.25", "Cisco IOS", ""},
		{"SSH-2.0-TotallyUnknown_1.0\r\n", "TotallyUnknown_1.0", "", "", ""},
	}
	for _, c := range cases {
		addr := serve(t, script(c.banner, nil))
		p := at(22, addr)
		expect(t, "Service", p.Service, "ssh")
		expect(t, "Product", p.Product, c.product)
		expect(t, "Version", p.Version, c.version)
		expectExtra(t, p, HintOS, c.os)
		expectExtra(t, p, HintType, c.typ)
		expectExtra(t, p, "ssh.protocol", "2.0")
		expect(t, "Banner", p.Banner, strings.TrimSpace(c.banner))
	}
}

func TestSSHOnUnknownPort(t *testing.T) {
	addr := serve(t, script("SSH-2.0-OpenSSH_9.6\r\n", nil))
	p := at(40022, addr)
	expect(t, "Service", p.Service, "ssh")
	expect(t, "Version", p.Version, "9.6")
}

func TestFTP(t *testing.T) {
	addr := serve(t, script("220 (vsFTPd 3.0.5)\r\n", map[string]string{
		"FEAT": "211-Features:\r\n AUTH TLS\r\n PASV\r\n211 End\r\n",
		"QUIT": "221 Goodbye.\r\n",
	}))
	p := at(21, addr)
	expect(t, "Service", p.Service, "ftp")
	expect(t, "Product", p.Product, "vsftpd")
	expect(t, "Version", p.Version, "3.0.5")
	expectExtra(t, p, "starttls", "true")
	if !p.TLS {
		t.Error("TLS attendu (AUTH TLS annoncé)")
	}

	addr = serve(t, script("220 MikroTik FTP server (MikroTik 6.49.10) ready\r\n", nil))
	p = at(21, addr)
	expect(t, "Product", p.Product, "MikroTik FTP")
	expect(t, "Version", p.Version, "6.49.10")
	expectExtra(t, p, HintType, model.TypeRouter)
	if p.TLS {
		t.Error("TLS inattendu")
	}

	addr = serve(t, script("220 Brother MFC-L2710DW FTP server ready\r\n", nil))
	p = at(21, addr)
	expectExtra(t, p, HintType, model.TypePrinter)
	expectExtra(t, p, HintVendor, "Brother")

	addr = serve(t, script("220 VMware Authentication Daemon Version 1.10: SSL Required\r\n", nil))
	p = at(902, addr)
	expect(t, "Service", p.Service, "vmware-auth")
	expect(t, "Version", p.Version, "1.10")
	expectExtra(t, p, HintType, model.TypeHypervisor)
}

func TestSMTP(t *testing.T) {
	handler := script("220 mail.example.com ESMTP Postfix (Ubuntu)\r\n", map[string]string{
		"EHLO": "250-mail.example.com\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 8BITMIME\r\n",
		"QUIT": "221 Bye\r\n",
	})
	for _, port := range []int{25, 40025} { // port connu, puis reconnaissance au contenu
		p := at(port, serve(t, handler))
		expect(t, "Service", p.Service, "smtp")
		expect(t, "Product", p.Product, "Postfix")
		expectExtra(t, p, "smtp.host", "mail.example.com")
		expectExtra(t, p, "starttls", "true")
		if !p.TLS {
			t.Error("TLS attendu (STARTTLS annoncé)")
		}
	}
}

func TestPOP3AndIMAP(t *testing.T) {
	p := at(110, serve(t, script("+OK Dovecot ready.\r\n", map[string]string{
		"CAPA": "+OK\r\nUSER\r\nSTLS\r\n.\r\n",
	})))
	expect(t, "Service", p.Service, "pop3")
	expect(t, "Product", p.Product, "Dovecot")
	expectExtra(t, p, "starttls", "true")

	p = at(143, serve(t, script("* OK [CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN] Dovecot ready.\r\n", nil)))
	expect(t, "Service", p.Service, "imap")
	expect(t, "Product", p.Product, "Dovecot")
	expectExtra(t, p, "starttls", "true")

	// Capacités absentes de l'accueil : elles sont demandées.
	p = at(143, serve(t, script("* OK The Microsoft Exchange IMAP4 service is ready.\r\n", map[string]string{
		"A1 CAPABILITY": "* CAPABILITY IMAP4 IMAP4rev1 AUTH=NTLM\r\na1 OK\r\n",
	})))
	expect(t, "Product", p.Product, "Microsoft Exchange")
	expectExtra(t, p, "starttls", "")
	if p.TLS {
		t.Error("TLS inattendu")
	}
}

func TestTelnet(t *testing.T) {
	addr := serve(t, func(c net.Conn) {
		// IAC DO TERMINAL-TYPE, IAC WILL ECHO, puis l'accueil après les refus.
		c.Write([]byte{0xFF, 0xFD, 0x18, 0xFF, 0xFB, 0x01})
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		want := []byte{0xFF, 0xFC, 0x18, 0xFF, 0xFE, 0x01}
		if string(buf[:n]) != string(want) {
			io.WriteString(c, "negociation inattendue\r\n")
			return
		}
		io.WriteString(c, "\r\nMikroTik v6.49.10 (long-term)\r\nLogin: ")
		time.Sleep(300 * time.Millisecond)
	})
	p := at(23, addr)
	expect(t, "Service", p.Service, "telnet")
	expect(t, "Product", p.Product, "MikroTik RouterOS telnet")
	expect(t, "Version", p.Version, "6.49.10")
	expectExtra(t, p, HintType, model.TypeRouter)
	expect(t, "Banner", p.Banner, "MikroTik v6.49.10 (long-term)")

	// Telnet sans négociation.
	p = at(23, serve(t, script("BusyBox v1.31.1 built-in shell\r\nlogin: ", nil)))
	expect(t, "Service", p.Service, "telnet")
	expect(t, "Product", p.Product, "BusyBox telnetd")
}

func TestTelnetStrip(t *testing.T) {
	text, reply := telnetStrip([]byte{'a', 0xFF, 0xFD, 0x01, 'b', 0xFF, 0xFA, 0x18, 0x01, 0xFF, 0xF0, 'c', 0xFF, 0xFF, 0xFF})
	expect(t, "texte", string(text), "abc\xff")
	expect(t, "réponse", string(reply), "\xff\xfc\x01")
}

func TestMySQL(t *testing.T) {
	greeting := func(version string) []byte {
		payload := append([]byte{0x0a}, version...)
		payload = append(payload, 0)
		payload = append(payload, make([]byte, 40)...)
		return append([]byte{byte(len(payload)), 0, 0, 0}, payload...)
	}
	p := at(3306, serve(t, func(c net.Conn) { c.Write(greeting("5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1")) }))
	expect(t, "Service", p.Service, "mysql")
	expect(t, "Product", p.Product, "MariaDB")
	expect(t, "Version", p.Version, "10.6.12")

	p = at(3306, serve(t, func(c net.Conn) { c.Write(greeting("8.0.36")) }))
	expect(t, "Product", p.Product, "MySQL")
	expect(t, "Version", p.Version, "8.0.36")

	errPkt := append([]byte{0xff, 0x6a, 0x04}, "Host '10.0.0.5' is not allowed to connect to this MariaDB server"...)
	errPkt = append([]byte{byte(len(errPkt)), 0, 0, 0}, errPkt...)
	p = at(3306, serve(t, func(c net.Conn) { c.Write(errPkt) }))
	expect(t, "Product", p.Product, "MariaDB")
}

func TestVNC(t *testing.T) {
	p := at(5900, serve(t, script("RFB 003.889\n", nil)))
	expect(t, "Service", p.Service, "vnc")
	expect(t, "Product", p.Product, "Apple Remote Desktop")
	expectExtra(t, p, HintVendor, "Apple")
	p = at(5900, serve(t, script("RFB 003.008\n", nil)))
	expect(t, "Version", p.Version, "3.8")
}

func TestMiscBanners(t *testing.T) {
	p := at(873, serve(t, script("@RSYNCD: 31.0\n", nil)))
	expect(t, "Service", p.Service, "rsync")
	expect(t, "Version", p.Version, "31.0")

	p = at(2000, serve(t, func(c net.Conn) { c.Write([]byte{1, 0, 0, 0}); time.Sleep(200 * time.Millisecond) }))
	expect(t, "Service", p.Service, "bandwidth-test")
	expectExtra(t, p, HintVendor, "MikroTik")

	// Bannière inconnue : conservée telle quelle, service d'après le port.
	p = at(40999, serve(t, script("Bienvenue sur \x01l'automate\x02 XYZ\r\n", nil)))
	expect(t, "Banner", p.Banner, "Bienvenue sur l'automate XYZ")
	expect(t, "Service", p.Service, "")
}

func TestPassiveAndSilentPorts(t *testing.T) {
	// Port reconnu sans rien envoyer : aucune connexion n'est tentée.
	p := identify(context.Background(), "192.0.2.1", 62078, testOpts, "")
	expect(t, "Service", p.Service, "iphone-sync")
	expectExtra(t, p, HintVendor, "Apple")
	expectExtra(t, p, HintOS, "iOS")

	// Port muet : on rend le nom d'usage sans attendre le délai global.
	start := time.Now()
	p = identify(context.Background(), "127.0.0.1", 5432, Options{Timeout: 400 * time.Millisecond},
		serve(t, func(c net.Conn) { io.Copy(io.Discard, c) }))
	expect(t, "Service", p.Service, "postgresql")
	if p.Number != 5432 || p.Proto != "tcp" {
		t.Errorf("port mal renseigné : %+v", p)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("identification trop longue : %v", d)
	}
}

// ---- HTTP ---------------------------------------------------------------------

func httpAddr(srv *httptest.Server) string { return srv.Listener.Addr().String() }

func TestHTTPBasics(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Server", "nginx/1.24.0")
		http.Redirect(w, r, "/webui/", http.StatusFound)
	})
	mux.HandleFunc("/webui/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		w.Header().Set("X-Powered-By", "PHP/8.2.7")
		fmt.Fprint(w, `<html><head><meta name="generator" content="WordPress 6.4">
			<title>  Mon &eacute;quipement
			 de test </title></head><body>ok</body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p := at(80, httpAddr(srv))
	expect(t, "Service", p.Service, "http")
	if p.HTTP == nil {
		t.Fatal("HTTP attendu")
	}
	expect(t, "Title", p.HTTP.Title, "Mon équipement de test")
	expect(t, "Server", p.HTTP.Server, "nginx/1.24.0")
	expect(t, "PoweredBy", p.HTTP.PoweredBy, "PHP/8.2.7")
	expect(t, "Generator", p.HTTP.Generator, "WordPress 6.4")
	expect(t, "Location", p.HTTP.Location, "")
	if p.HTTP.Status != 200 {
		t.Errorf("Status = %d", p.HTTP.Status)
	}
	expect(t, "Product", p.Product, "nginx")
	expect(t, "Version", p.Version, "1.24.0")
	if p.TLS {
		t.Error("TLS inattendu")
	}
}

func TestHTTPExternalRedirectAndRealm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://192.0.2.10/login", http.StatusMovedPermanently)
	}))
	defer srv.Close()
	p := at(80, httpAddr(srv))
	if p.HTTP == nil || p.HTTP.Status != 301 {
		t.Fatalf("HTTP = %+v", p.HTTP)
	}
	expect(t, "Location", p.HTTP.Location, "https://192.0.2.10/login")

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="NETGEAR R7000"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv2.Close()
	p = at(8080, httpAddr(srv2))
	expect(t, "AuthRealm", p.HTTP.AuthRealm, "NETGEAR R7000")
	expect(t, "Product", p.Product, "Netgear R7000")
	expectExtra(t, p, HintType, model.TypeRouter)
}

func TestHTTPClientSideRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `<html><head><meta http-equiv="refresh" content="0; url=/login.html"></head></html>`)
	})
	mux.HandleFunc("/login.html", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<title>FRITZ!Box 7590</title>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := at(80, httpAddr(srv))
	expect(t, "Title", p.HTTP.Title, "FRITZ!Box 7590")
	expect(t, "Product", p.Product, "AVM FRITZ!Box")
	expectExtra(t, p, HintVendor, "AVM")
}

func TestHTTPProducts(t *testing.T) {
	cases := []struct {
		server, title, body string
		product, version    string
		typ, vendor, hintOS string
		service             string
	}{
		{"", "RouterOS router configuration page", `<h1>RouterOS v7.14.2</h1>`, "MikroTik RouterOS", "7.14.2", model.TypeRouter, "MikroTik", "RouterOS", "http"},
		{"nginx", "Synology&nbsp;DiskStation - NAS01", "", "Synology DSM", "", model.TypeNAS, "Synology", "DSM", "http"},
		{"pve-api-daemon/3.0", "pve1 - Proxmox Virtual Environment", "", "Proxmox VE", "", model.TypeHypervisor, "Proxmox", "Linux", "http"},
		{"", "", `<script>var x = "ID_EESX_Welcome";</script>`, "VMware ESXi", "", model.TypeHypervisor, "VMware", "ESXi", "http"},
		{"", "pfSense - Login", "", "pfSense", "", model.TypeFirewall, "Netgate", "FreeBSD", "http"},
		{"xxxxxxxx-xxxxx", "", "", "Fortinet FortiGate", "", model.TypeFirewall, "Fortinet", "FortiOS", "http"},
		{"", "UniFi Network", "", "Ubiquiti UniFi", "", "", "Ubiquiti", "", "http"},
		{"App-webs/", "", "", "Hikvision", "", model.TypeCamera, "Hikvision", "", "http"},
		{"", "WEB SERVICE", "", "Dahua", "", model.TypeCamera, "Dahua", "", "http"},
		{"HP HTTP Server; HP OfficeJet Pro 8710 - D9L18A; Serial Number: CN123; Built: x", "", "", "HP OfficeJet Pro 8710", "", model.TypePrinter, "HP", "", "http"},
		{"", "HP Color LaserJet MFP M477fdw 192.168.1.50", "", "HP Color LaserJet MFP M477fdw", "", model.TypePrinter, "HP", "", "http"},
		{"debut/1.20", "Brother MFC-L2710DW series", "", "Brother MFC-L2710DW", "", model.TypePrinter, "Brother", "", "http"},
		{"", "Home Assistant", "", "Home Assistant", "", model.TypeIoT, "", "", "http"},
		{"", "Livebox", "", "Orange Livebox", "", model.TypeRouter, "Orange", "", "http"},
		{"", "Freebox OS :: Identification", "", "Freebox", "", model.TypeRouter, "Free", "Freebox OS", "http"},
		{"AirTunes/377.40.00", "", "", "Apple AirPlay", "377.40.00", "", "Apple", "", "airplay"},
		{"Microsoft-IIS/10.0", "IIS Windows Server", "", "Microsoft IIS", "", "", "Microsoft", "Windows", "http"},
		{"Apache/2.4.58 (Ubuntu)", "It works", "", "Apache httpd", "2.4.58", "", "", "Linux", "http"},
		{"Apache/2.4.58 (Win64) OpenSSL/3.1.3", "", "", "Apache httpd", "2.4.58", "", "", "Windows", "http"},
		{"SomeRareServer/4.2 (embedded)", "Page", "", "SomeRareServer", "4.2", "", "", "", "http"},
		{"lighttpd/1.4.59", "Yealink T46S", "", "Yealink", "", model.TypeVoIP, "Yealink", "", "http"},
	}
	for _, c := range cases {
		c := c
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c.server != "" {
				w.Header().Set("Server", c.server)
			}
			fmt.Fprintf(w, "<html><head><title>%s</title></head><body>%s</body></html>", c.title, c.body)
		}))
		p := at(8000, httpAddr(srv))
		srv.Close()
		name := c.server + "|" + c.title
		expect(t, name+" Product", p.Product, c.product)
		expect(t, name+" Version", p.Version, c.version)
		expect(t, name+" Service", p.Service, c.service)
		expectExtra(t, p, HintType, c.typ)
		expectExtra(t, p, HintVendor, c.vendor)
		expectExtra(t, p, HintOS, c.hintOS)
	}
}

func TestHTTPSDetection(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<title>Proxmox Virtual Environment</title>")
	}))
	defer srv.Close()

	// Port TLS connu, port web « en clair » et port quelconque : dans les
	// trois cas HTTPS doit être reconnu.
	for _, port := range []int{8006, 8080, 45678} {
		p := at(port, httpAddr(srv))
		expect(t, fmt.Sprint(port, " Service"), p.Service, "https")
		if !p.TLS {
			t.Errorf("port %d : TLS attendu", port)
		}
		expect(t, "Product", p.Product, "Proxmox VE")
		if p.Extra["tls.cn"] != "" && p.HTTP == nil {
			t.Errorf("port %d : HTTP attendu", port)
		}
	}
}

func TestPlainHTTPOnTLSPort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<title>Grafana</title>")
	}))
	defer srv.Close()
	p := at(443, httpAddr(srv))
	expect(t, "Service", p.Service, "http")
	expect(t, "Product", p.Product, "Grafana")
	if p.TLS {
		t.Error("TLS inattendu")
	}
}

func TestHTTPRawFallback(t *testing.T) {
	// Réponse que net/http refuse (ligne de statut sans code numérique valide
	// après la version) mais qui reste lisible à la main.
	addr := serve(t, func(c net.Conn) {
		buf := make([]byte, 512)
		c.Read(buf)
		io.WriteString(c, "HTTP/1.0 2OO OK\r\nServer: GoAhead-Webs\r\n\r\n<title>IP Camera</title>")
	})
	p := at(40080, addr)
	expect(t, "Service", p.Service, "http")
	if p.HTTP == nil {
		t.Fatal("HTTP attendu")
	}
	expect(t, "Title", p.HTTP.Title, "IP Camera")
	expectExtra(t, p, HintType, model.TypeCamera)
}

func TestHTTPNTLM(t *testing.T) {
	challenge := testNTLMChallenge(10, 0, 20348)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		if strings.HasPrefix(r.Header.Get("Authorization"), "NTLM ") {
			w.Header().Set("WWW-Authenticate", "NTLM "+b64(challenge))
		} else {
			w.Header().Add("WWW-Authenticate", "Negotiate")
			w.Header().Add("WWW-Authenticate", "NTLM")
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	p := at(80, httpAddr(srv))
	expectExtra(t, p, "ntlm.computer", "PC-ACCUEIL")
	expectExtra(t, p, "ntlm.domain", "CORP")
	expectExtra(t, p, "ntlm.dnsComputer", "pc-accueil.corp.example.com")
	expectExtra(t, p, "ntlm.dnsDomain", "corp.example.com")
	expectExtra(t, p, "ntlm.osBuild", "10.0.20348")
	expectExtra(t, p, "ntlm.osName", "Windows Server 2022")
	expectExtra(t, p, HintOS, "Windows")
}

func TestWinRM(t *testing.T) {
	challenge := testNTLMChallenge(10, 0, 17763)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-HTTPAPI/2.0")
		if r.URL.Path != "/wsman" {
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(r.Header.Get("Authorization"), "Negotiate ") {
			w.Header().Set("WWW-Authenticate", "Negotiate "+b64(challenge))
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	p := at(5985, httpAddr(srv))
	expect(t, "Service", p.Service, "winrm")
	expect(t, "Product", p.Product, "Microsoft HTTPAPI")
	expectExtra(t, p, "ntlm.computer", "PC-ACCUEIL")
	expectExtra(t, p, "ntlm.osName", "Windows 10 1809 / Server 2019")
}

// ---- utilitaires de test ---------------------------------------------------------

func b64(b []byte) string {
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var sb strings.Builder
	for i := 0; i < len(b); i += 3 {
		var chunk [3]byte
		n := copy(chunk[:], b[i:])
		v := uint(chunk[0])<<16 | uint(chunk[1])<<8 | uint(chunk[2])
		sb.WriteByte(enc[v>>18&63])
		sb.WriteByte(enc[v>>12&63])
		if n > 1 {
			sb.WriteByte(enc[v>>6&63])
		} else {
			sb.WriteByte('=')
		}
		if n > 2 {
			sb.WriteByte(enc[v&63])
		} else {
			sb.WriteByte('=')
		}
	}
	return sb.String()
}

func utf16Bytes(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

// testNTLMChallenge fabrique un message NTLMSSP de type 2 réaliste.
func testNTLMChallenge(major, minor byte, build uint16) []byte {
	av := func(id uint16, s string) []byte {
		v := utf16Bytes(s)
		out := binary.LittleEndian.AppendUint16(nil, id)
		out = binary.LittleEndian.AppendUint16(out, uint16(len(v)))
		return append(out, v...)
	}
	target := utf16Bytes("CORP")
	var ti []byte
	ti = append(ti, av(2, "CORP")...)
	ti = append(ti, av(1, "PC-ACCUEIL")...)
	ti = append(ti, av(4, "corp.example.com")...)
	ti = append(ti, av(3, "pc-accueil.corp.example.com")...)
	ti = append(ti, av(5, "example.com")...)
	ti = append(ti, av(7, "12345678")[:12]...) // horodatage (8 octets)
	ti = append(ti, 0, 0, 0, 0)

	msg := make([]byte, 56)
	copy(msg, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:], 2)
	binary.LittleEndian.PutUint16(msg[12:], uint16(len(target)))
	binary.LittleEndian.PutUint16(msg[14:], uint16(len(target)))
	binary.LittleEndian.PutUint32(msg[16:], 56)
	binary.LittleEndian.PutUint32(msg[20:], ntlmUnicode|ntlmTargetInfo|ntlmVersion|ntlmNTLM)
	copy(msg[24:], "\x01\x02\x03\x04\x05\x06\x07\x08")
	binary.LittleEndian.PutUint16(msg[40:], uint16(len(ti)))
	binary.LittleEndian.PutUint16(msg[42:], uint16(len(ti)))
	binary.LittleEndian.PutUint32(msg[44:], uint32(56+len(target)))
	msg[48], msg[49] = major, minor
	binary.LittleEndian.PutUint16(msg[50:], build)
	msg[55] = 15
	msg = append(msg, target...)
	return append(msg, ti...)
}

// testCert fabrique un certificat auto-signé pour les serveurs TLS de test.
func testCert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestNTLMParsing(t *testing.T) {
	info, ok := parseNTLMChallenge(append([]byte("préfixe SPNEGO"), testNTLMChallenge(6, 1, 7601)...))
	if !ok {
		t.Fatal("défi non reconnu")
	}
	expect(t, "target", info.target, "CORP")
	expect(t, "nbComputer", info.nbComputer, "PC-ACCUEIL")
	expect(t, "dnsTree", info.dnsTree, "example.com")
	if info.major != 6 || info.minor != 1 || info.build != 7601 {
		t.Errorf("version %d.%d.%d", info.major, info.minor, info.build)
	}
	expect(t, "nom", windowsName(6, 1, 7601), "Windows 7 / Server 2008 R2")
	expect(t, "nom", windowsName(10, 0, 22631), "Windows 11")
	expect(t, "nom", windowsName(10, 0, 26100), "Windows 11 24H2 / Server 2025")
	expect(t, "nom", windowsName(10, 0, 19045), "Windows 10")
	expect(t, "nom Samba", windowsName(6, 1, 0), "")

	// Messages tronqués ou incohérents : jamais de panique.
	full := testNTLMChallenge(10, 0, 19045)
	for i := 0; i <= len(full); i++ {
		parseNTLMChallenge(full[:i])
	}
	bad := append([]byte{}, full...)
	binary.LittleEndian.PutUint32(bad[44:], 0xFFFFFFF0) // décalage hors limites
	binary.LittleEndian.PutUint32(bad[16:], 0x7FFFFFFF)
	if _, ok := parseNTLMChallenge(bad); !ok {
		t.Error("un décalage invalide ne doit pas rejeter tout le message")
	}
	if _, ok := parseNTLMChallenge(ntlmNegotiate()); ok {
		t.Error("un message de type 1 n'est pas un défi")
	}
}

func TestClean(t *testing.T) {
	expect(t, "clean", clean("  a\x00b\tc\r\n d\x1b[0m ", 100), "ab c d[0m")
	expect(t, "latin1", clean("caf\xe9", 100), "café")
	expect(t, "tronqué", clean("abcdefgh", 3), "abc")
	expect(t, "utf16le", utf16le([]byte{'A', 0, 0xE9, 0, 0x3D, 0xD8, 0x00, 0xDE, 0, 0, 'Z', 0}), "Aé😀")
}

func TestServiceName(t *testing.T) {
	for port, want := range map[int]string{22: "ssh", 443: "https", 445: "smb", 3389: "rdp", 8291: "winbox", 9100: "jetdirect", 62078: "iphone-sync", 1: ""} {
		expect(t, fmt.Sprint("ServiceName ", port), ServiceName(port), want)
	}
}
