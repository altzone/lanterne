package shares

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// fakeSMB2 imite le début d'un serveur SMB2 : il répond à la négociation,
// puis donne un défi NTLM ou se tait.
type fakeSMB2 struct {
	muteAtSessionSetup bool
	// sessionReply, s'il est défini, fabrique la réponse brute (cadre compris)
	// à toute demande d'ouverture de session.
	sessionReply func(req []byte) []byte

	mu       sync.Mutex
	conns    int
	commands []uint16
}

func (f *fakeSMB2) handle(c net.Conn) {
	f.mu.Lock()
	f.conns++
	f.mu.Unlock()
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		msg := make([]byte, int(hdr[1])<<16|int(hdr[2])<<8|int(hdr[3]))
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		if len(msg) < smb2HeaderLen || string(msg[:4]) != "\xfeSMB" {
			return
		}
		cmd := le.Uint16(msg[12:])
		f.mu.Lock()
		f.commands = append(f.commands, cmd)
		f.mu.Unlock()

		switch cmd {
		case smb2Negotiate:
			body := make([]byte, 65)
			le.PutUint16(body[0:], 65)
			le.PutUint16(body[2:], 1)
			le.PutUint16(body[4:], 0x0210)
			le.PutUint32(body[28:], 65536)
			le.PutUint32(body[32:], 65536)
			le.PutUint32(body[36:], 65536)
			le.PutUint16(body[56:], smb2HeaderLen+64)
			c.Write(fakeSMB2Reply(msg, 0, 0, body))
		case smb2SessionSetup:
			if f.muteAtSessionSetup {
				io.Copy(io.Discard, c)
				return
			}
			if f.sessionReply != nil {
				c.Write(f.sessionReply(msg))
				continue
			}
			token := append([]byte{0xa1, 0x82, 0x01, 0x00, 0x30}, fakeNTLMChallenge("FAUX", "FAUX-SERVEUR", "faux.exemple.lan")...)
			body := make([]byte, 8, 8+len(token))
			le.PutUint16(body[0:], 9)
			le.PutUint16(body[4:], smb2HeaderLen+8)
			le.PutUint16(body[6:], uint16(len(token)))
			c.Write(fakeSMB2Reply(msg, statusMoreProcessing, 0x1122334455, append(body, token...)))
		default:
			c.Write(fakeSMB2Reply(msg, 0xC0000022, 0, []byte{9, 0, 0, 0, 0, 0, 0, 0}))
		}
	}
}

func (f *fakeSMB2) seen() (int, []uint16) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns, append([]uint16(nil), f.commands...)
}

// fakeSMB2Reply encadre une réponse à la requête req.
func fakeSMB2Reply(req []byte, status uint32, session uint64, body []byte) []byte {
	n := smb2HeaderLen + len(body)
	out := make([]byte, 4+smb2HeaderLen, 4+n)
	out[1], out[2], out[3] = byte(n>>16), byte(n>>8), byte(n)
	h := out[4:]
	copy(h, "\xfeSMB")
	le.PutUint16(h[4:], smb2HeaderLen)
	le.PutUint32(h[8:], status)
	copy(h[12:14], req[12:14])
	le.PutUint16(h[14:], 16)
	le.PutUint32(h[16:], 1)
	copy(h[24:32], req[24:32])
	le.PutUint64(h[40:], session)
	return append(out, body...)
}

// fakeNTLMChallenge construit un message NTLM de type 2 annonçant ses noms.
func fakeNTLMChallenge(target, computer, dns string) []byte {
	pair := func(id uint16, value string) []byte {
		v := utf16Bytes(value)
		b := make([]byte, 4, 4+len(v))
		le.PutUint16(b[0:], id)
		le.PutUint16(b[2:], uint16(len(v)))
		return append(b, v...)
	}
	name := utf16Bytes(target)
	info := append(pair(2, "DOMAINE"), pair(1, computer)...)
	info = append(info, pair(3, dns)...)
	info = append(info, 0, 0, 0, 0)

	m := make([]byte, 56, 56+len(name)+len(info))
	copy(m, ntlmSignature)
	le.PutUint32(m[8:], 2)
	le.PutUint16(m[12:], uint16(len(name)))
	le.PutUint16(m[14:], uint16(len(name)))
	le.PutUint32(m[16:], 56)
	le.PutUint32(m[20:], ntlmClientFlags)
	le.PutUint16(m[40:], uint16(len(info)))
	le.PutUint16(m[42:], uint16(len(info)))
	le.PutUint32(m[44:], uint32(56+len(name)))
	m = append(m, name...)
	return append(m, info...)
}

func quick(o Options) Options {
	if o.Timeout == 0 {
		o.Timeout = 300 * time.Millisecond
	}
	if o.Budget == 0 {
		o.Budget = 5 * time.Second
	}
	return o
}

// Aucun serveur : (nil, nil), sans attendre.
func TestSMBNoServer(t *testing.T) {
	usePort(t, &smbPort, freePort(t))
	start := time.Now()
	scan, err := SMB(context.Background(), "127.0.0.1", quick(Options{TryGuest: true, User: "u", Password: "p"}))
	if scan != nil || err != nil {
		t.Fatalf("SMB = %+v, %v ; attendu nil, nil", scan, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("trop long sans serveur : %v", d)
	}
}

// Port ouvert mais muet : (nil, nil) après les deux délais de reconnaissance.
func TestSMBMuteServer(t *testing.T) {
	usePort(t, &smbPort, serve(t, func(c net.Conn) { io.Copy(io.Discard, c) }))
	start := time.Now()
	scan, err := SMB(context.Background(), "127.0.0.1", quick(Options{TryGuest: true}))
	elapsed := time.Since(start)
	if scan != nil || err != nil {
		t.Fatalf("SMB = %+v, %v ; attendu nil, nil", scan, err)
	}
	if elapsed < 250*time.Millisecond || elapsed > 2*time.Second {
		t.Errorf("durée = %v ; attendu environ deux délais de 300 ms", elapsed)
	}
}

// Port qui parle autre chose (ou n'importe quoi) : (nil, nil).
func TestSMBNotSMB(t *testing.T) {
	replies := map[string][]byte{
		"http":         []byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"),
		"longueur":     {0x00, 0xff, 0xff, 0xff, 0xfe, 'S', 'M', 'B'},
		"court":        {0x00, 0x00, 0x00, 0x04, 0xfe, 'S', 'M', 'B'},
		"faux en-tête": append([]byte{0x00, 0x00, 0x00, 0x48}, make([]byte, 0x48)...),
		"fermeture":    nil,
	}
	for name, reply := range replies {
		t.Run(name, func(t *testing.T) {
			usePort(t, &smbPort, serve(t, func(c net.Conn) {
				buf := make([]byte, 512)
				c.Read(buf)
				c.Write(reply)
			}))
			scan, err := SMB(context.Background(), "127.0.0.1", quick(Options{TryGuest: true}))
			if scan != nil || err != nil {
				t.Fatalf("SMB = %+v, %v ; attendu nil, nil", scan, err)
			}
		})
	}
}

// Serveur limité à SMB1 : il ignore SMB2 et répond à la négociation SMB1.
func TestSMB1Only(t *testing.T) {
	usePort(t, &smbPort, serve(t, func(c net.Conn) {
		buf := make([]byte, 512)
		n, _ := c.Read(buf)
		if n < 9 || string(buf[4:8]) != "\xffSMB" {
			return // un message SMB2 : connexion fermée, comme un vieux serveur
		}
		reply := make([]byte, 4+32+3)
		reply[3] = 32 + 3
		copy(reply[4:], "\xffSMB\x72")
		reply[4+9] = 0x98
		c.Write(reply)
	}))
	scan, err := SMB(context.Background(), "127.0.0.1", quick(Options{TryGuest: true, User: "u", Password: "p"}))
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if len(scan.Shares) != 0 || scan.Auth != "" || len(scan.Errors) != 1 || scan.Errors[0] != "smb: smb1_only" {
		t.Fatalf("résultat = %+v", scan)
	}
	if scan.CollectedAt.IsZero() {
		t.Error("date de collecte absente")
	}
}

// Serveur SMB2 qui se tait à l'ouverture de session : « timeout », chaque
// échange borné par le délai par connexion.
func TestSMBTimeout(t *testing.T) {
	f := &fakeSMB2{muteAtSessionSetup: true}
	usePort(t, &smbPort, serve(t, f.handle))
	start := time.Now()
	scan, err := SMB(context.Background(), "127.0.0.1", quick(Options{TryGuest: true, User: "u", Password: "p"}))
	elapsed := time.Since(start)
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if len(scan.Shares) != 0 || scan.Auth != "" || len(scan.Errors) != 1 || scan.Errors[0] != "smb: timeout" {
		t.Fatalf("résultat = %+v", scan)
	}
	// Reconnaissance, compte, invité, anonyme : quatre délais de 300 ms au plus.
	if elapsed > 2500*time.Millisecond {
		t.Errorf("délais non respectés : %v", elapsed)
	}
}

// Le budget par hôte coupe court, quel que soit le nombre de méthodes.
func TestSMBBudget(t *testing.T) {
	f := &fakeSMB2{muteAtSessionSetup: true}
	usePort(t, &smbPort, serve(t, f.handle))
	start := time.Now()
	scan, err := SMB(context.Background(), "127.0.0.1", Options{
		TryGuest: true, User: "u", Password: "p", Timeout: 2 * time.Second, Budget: 500 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if len(scan.Errors) != 1 || scan.Errors[0] != "smb: timeout" {
		t.Fatalf("erreurs = %v", scan.Errors)
	}
	if elapsed < 400*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Errorf("durée = %v ; attendu le budget de 500 ms", elapsed)
	}
}

// Contexte annulé par l'appelant : retour immédiat avec son erreur.
func TestSMBCancelled(t *testing.T) {
	f := &fakeSMB2{muteAtSessionSetup: true}
	usePort(t, &smbPort, serve(t, f.handle))
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	scan, err := SMB(ctx, "127.0.0.1", Options{TryGuest: true, Timeout: 5 * time.Second, Budget: 20 * time.Second})
	if scan != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("SMB = %+v, %v ; attendu l'annulation", scan, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("annulation ignorée pendant %v", d)
	}
}

// Le nom annoncé dans le défi NTLM est lu sans s'authentifier.
func TestSMBServerNameFromChallenge(t *testing.T) {
	f := &fakeSMB2{}
	usePort(t, &smbPort, serve(t, f.handle))
	scan, err := SMB(context.Background(), "127.0.0.1", quick(Options{TryGuest: true}))
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if scan.Server != "FAUX-SERVEUR" {
		t.Errorf("serveur = %q", scan.Server)
	}
	if scan.Auth != "" || len(scan.Shares) != 0 || len(scan.Errors) != 1 {
		t.Errorf("résultat = %+v", scan)
	}
}

// Adresse publique sans AllowPublic : rien d'autre que la reconnaissance
// n'atteint le serveur, et le résultat le dit.
func TestSMBPublicAddressNoAuthentication(t *testing.T) {
	f := &fakeSMB2{}
	usePort(t, &smbPort, serve(t, f.handle))
	redirectTo(t, "127.0.0.1")
	for _, ip := range []string{"8.8.8.8", "203.0.113.7", "2001:4860:4860::8888", "172.32.0.1", "100.128.0.1"} {
		before, _ := f.seen()
		scan, err := SMB(context.Background(), ip, quick(Options{User: "alice", Password: "secret-xyz", UseSession: true}))
		if err != nil || scan == nil {
			t.Fatalf("%s : SMB = %+v, %v", ip, scan, err)
		}
		// Session et compte écartés : un seul « public_address ».
		if scan.Auth != "" || len(scan.Errors) != 1 || scan.Errors[0] != "smb: public_address" {
			t.Fatalf("%s : résultat = %+v", ip, scan)
		}
		after, _ := f.seen()
		if after-before != 1 {
			t.Errorf("%s : %d connexions ; attendu la seule reconnaissance", ip, after-before)
		}
	}
	_, commands := f.seen()
	for _, cmd := range commands {
		if cmd != smb2Negotiate && cmd != smb2SessionSetup {
			t.Fatalf("commande %d envoyée à une adresse publique", cmd)
		}
	}
	// Une seule demande d'ouverture de session par connexion : le défi est lu,
	// aucune réponse d'authentification ne suit.
	conns, _ := f.seen()
	setups := 0
	for _, cmd := range commands {
		if cmd == smb2SessionSetup {
			setups++
		}
	}
	if setups != conns {
		t.Fatalf("%d ouvertures de session pour %d connexions", setups, conns)
	}
}

// Sans méthode demandée, l'hôte n'est même pas contacté.
func TestSMBNoMethod(t *testing.T) {
	f := &fakeSMB2{}
	usePort(t, &smbPort, serve(t, f.handle))
	scan, err := SMB(context.Background(), "127.0.0.1", quick(Options{TestAccess: true, AllowPublic: true}))
	if scan != nil || err != nil {
		t.Fatalf("SMB = %+v, %v ; attendu nil, nil", scan, err)
	}
	if conns, _ := f.seen(); conns != 0 {
		t.Errorf("%d connexions sans méthode demandée", conns)
	}
}

func TestSMBInvalidAddress(t *testing.T) {
	for _, ip := range []string{"", "pas-une-ip", "300.1.1.1", "exemple.lan"} {
		if scan, err := SMB(context.Background(), ip, Options{TryGuest: true}); scan != nil || err == nil {
			t.Errorf("SMB(%q) = %+v, %v ; attendu une erreur", ip, scan, err)
		}
		if scan, err := AFP(context.Background(), ip, Options{TryGuest: true}); scan != nil || err == nil {
			t.Errorf("AFP(%q) = %+v, %v ; attendu une erreur", ip, scan, err)
		}
	}
}

func TestIsPrivateAddr(t *testing.T) {
	cases := map[string]bool{
		"10.0.0.1":             true,
		"10.255.255.254":       true,
		"172.16.0.1":           true,
		"172.31.255.254":       true,
		"172.15.255.254":       false,
		"172.32.0.1":           false,
		"192.168.0.1":          true,
		"192.169.0.1":          false,
		"169.254.10.20":        true,
		"169.255.0.1":          false,
		"100.64.0.1":           true,
		"100.127.255.254":      true,
		"100.63.255.254":       false,
		"100.128.0.1":          false,
		"127.0.0.1":            true,
		"127.200.3.4":          true,
		"8.8.8.8":              false,
		"1.1.1.1":              false,
		"203.0.113.7":          false,
		"::1":                  true,
		"fe80::1":              true,
		"fd12:3456::1":         true,
		"2001:4860:4860::8888": false,
		"::ffff:192.168.1.5":   true,
		"::ffff:8.8.8.8":       false,
	}
	for ip, want := range cases {
		if got := isPrivateAddr(netip.MustParseAddr(ip)); got != want {
			t.Errorf("isPrivateAddr(%s) = %v ; attendu %v", ip, got, want)
		}
	}
}

func TestPlanSMB(t *testing.T) {
	all := Options{UseSession: true, User: "alice", Password: "x", TryGuest: true}
	cases := []struct {
		name      string
		opts      Options
		trusted   bool
		sessionOK bool
		want      string
		guarded   bool
	}{
		{"tout, Windows, privé", all, true, true, "session,account,guest,anonymous", false},
		{"tout, autre système", all, true, false, "account,guest,anonymous", false},
		{"tout, Windows, public", all, false, true, "guest,anonymous", true},
		{"tout, autre système, public", all, false, false, "guest,anonymous", true},
		{"compte seul, public", Options{User: "alice"}, false, false, "", true},
		{"session seule, public", Options{UseSession: true}, false, true, "", true},
		{"session seule, autre système, public", Options{UseSession: true}, false, false, "", false},
		{"invité seul, public", Options{TryGuest: true}, false, true, "guest,anonymous", false},
		{"nom vide", Options{User: "   ", TryGuest: true}, true, false, "guest,anonymous", false},
		{"rien", Options{TestAccess: true}, true, true, "", false},
	}
	for _, c := range cases {
		methods, guarded := planSMB(c.opts, c.trusted, c.sessionOK)
		if got := strings.Join(methods, ","); got != c.want || guarded != c.guarded {
			t.Errorf("%s : %q, %v ; attendu %q, %v", c.name, got, guarded, c.want, c.guarded)
		}
	}
}

func TestSplitAccount(t *testing.T) {
	cases := []struct{ domain, user, wantDomain, wantUser string }{
		{"", "alice", "", "alice"},
		{"MAISON", "alice", "MAISON", "alice"},
		{"", `MAISON\alice`, "MAISON", "alice"},
		{"", "MAISON/alice", "MAISON", "alice"},
		{"BUREAU", `MAISON\alice`, "BUREAU", "alice"},
		{" ", " alice@exemple.lan ", "", "alice@exemple.lan"},
	}
	for _, c := range cases {
		d, u := splitAccount(c.domain, c.user)
		if d != c.wantDomain || u != c.wantUser {
			t.Errorf("splitAccount(%q, %q) = %q, %q", c.domain, c.user, d, u)
		}
	}
}

func TestUNCHost(t *testing.T) {
	cases := map[string]string{
		"192.168.1.10":   "192.168.1.10",
		"fe80::1":        "fe80--1.ipv6-literal.net",
		"fe80::1%eth0":   "fe80--1seth0.ipv6-literal.net",
		"2001:db8::8:17": "2001-db8--8-17.ipv6-literal.net",
	}
	for ip, want := range cases {
		if got := uncHost(netip.MustParseAddr(ip)); got != want {
			t.Errorf("uncHost(%s) = %q ; attendu %q", ip, got, want)
		}
	}
}

func TestMountable(t *testing.T) {
	for name, want := range map[string]bool{
		"public": true, "Données partagées": true, "C$": true,
		"": false, `a\b`: false, "a/b": false, "a:b": false, "x\x00y": false, "étoile*": false,
		strings.Repeat("n", 200): false,
	} {
		if got := mountable(name); got != want {
			t.Errorf("mountable(%q) = %v", name, got)
		}
	}
}

func TestShareDescriptions(t *testing.T) {
	cases := []struct {
		name   string
		stype  uint32
		remark string
		want   model.Share
	}{
		{"Documents", 0, "Dossier commun", model.Share{Protocol: "smb", Name: "Documents", Kind: "disk", Comment: "Dossier commun"}},
		{"C$", 0x80000000, "Partage par défaut", model.Share{Protocol: "smb", Name: "C$", Kind: "disk", Comment: "Partage par défaut", Hidden: true}},
		{"IPC$", 0x80000003, "IPC distant", model.Share{Protocol: "smb", Name: "IPC$", Kind: "ipc", Comment: "IPC distant", Hidden: true}},
		{"Laser", 1, "", model.Share{Protocol: "smb", Name: "Laser", Kind: "printer"}},
		{"print$", 0, "Pilotes", model.Share{Protocol: "smb", Name: "print$", Kind: "disk", Comment: "Pilotes", Hidden: true}},
		{"COM1", 2, "", model.Share{Protocol: "smb", Name: "COM1", Kind: "device"}},
		{"Temp", 0x40000000, "", model.Share{Protocol: "smb", Name: "Temp", Kind: "disk"}},
		{"Grappe", 0x02000000, "", model.Share{Protocol: "smb", Name: "Grappe", Kind: "disk"}},
		{"sale\x07nom\r\n", 0, "ligne 1\nligne 2\x00", model.Share{Protocol: "smb", Name: "salenom", Kind: "disk", Comment: "ligne 1 ligne 2"}},
	}
	for _, c := range cases {
		if got := typedShare(c.name, c.stype, c.remark); got != c.want {
			t.Errorf("typedShare(%q) = %+v ; attendu %+v", c.name, got, c.want)
		}
	}
	if got := namedShare("IPC$"); got.Kind != model.ShareKindIPC || !got.Hidden {
		t.Errorf("namedShare(IPC$) = %+v", got)
	}
	if got := namedShare("print$"); got.Kind != model.ShareKindDisk || !got.Hidden || got.Comment != "" {
		t.Errorf("namedShare(print$) = %+v", got)
	}
	if got := namedShare("Films"); got.Kind != model.ShareKindDisk || got.Hidden {
		t.Errorf("namedShare(Films) = %+v", got)
	}
}

// Tri et bornes : visibles d'abord, puis par nom ; au plus 128 partages.
func TestFinishShares(t *testing.T) {
	var list []model.Share
	for i := 0; i < 200; i++ {
		list = append(list, namedShare(fmt.Sprintf("cache%03d$", i)))
	}
	list = append(list, namedShare("zoo"), namedShare("Alpha"), namedShare("beta"), namedShare("ALPHA"), namedShare(""))
	out := finishShares(list)
	if len(out) != maxShares {
		t.Fatalf("%d partages ; attendu %d", len(out), maxShares)
	}
	if out[0].Name != "Alpha" || out[1].Name != "beta" || out[2].Name != "zoo" || out[3].Name != "cache000$" {
		t.Errorf("ordre = %q, %q, %q, %q", out[0].Name, out[1].Name, out[2].Name, out[3].Name)
	}
}

// Le classement des erreurs ne laisse jamais passer le mot de passe et borne
// le détail.
func TestClassifySMB(t *testing.T) {
	const password = "S3cret-Tr3s-Long"
	cases := []struct {
		err  error
		want string
	}{
		{ntStatus(0xC000006D), "smb: logon_failure"},
		{ntStatus(0xC0000072), "smb: logon_failure"},
		{ntStatus(0xC0000022), "smb: access_denied"},
		{fmt.Errorf("montage : %w", ntStatus(0xC00000CC)), "smb: error: 0xC00000CC"},
		{os.ErrPermission, "smb: access_denied"},
		{&os.PathError{Op: "open", Path: "srvsvc", Err: os.ErrPermission}, "smb: access_denied"},
		{errRPCAccessDenied, "smb: access_denied"},
		{context.DeadlineExceeded, "smb: timeout"},
		{os.ErrDeadlineExceeded, "smb: timeout"},
		{&net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, "smb: timeout"},
		{&codeError{code: smbErrOther, detail: "win32 53"}, "smb: error: win32 53"},
		{&codeError{code: smbErrLogonFailure}, "smb: logon_failure"},
		{errors.New("échec avec " + password + " dedans"), "smb: error: échec avec *** dedans"},
	}
	for _, c := range cases {
		if got := classifySMB(c.err, password); got != c.want {
			t.Errorf("classifySMB(%v) = %q ; attendu %q", c.err, got, c.want)
		}
	}
	long := classifySMB(errors.New(strings.Repeat("x", 500)+"\n\x00fin"), "")
	if len(long) > len("smb: error: ")+80 || strings.ContainsAny(long, "\n\x00") {
		t.Errorf("détail non borné : %q", long)
	}
}

func TestParseNTLMChallenge(t *testing.T) {
	valid := fakeNTLMChallenge("CIBLE", "PC-SALON", "pc-salon.maison.lan")
	ch, err := parseNTLMChallenge(append([]byte("enveloppe"), valid...))
	if err != nil || ch.serverName() != "PC-SALON" || ch.dnsComputer != "pc-salon.maison.lan" || ch.target != "CIBLE" {
		t.Fatalf("défi = %+v, %v", ch, err)
	}
	// Toute troncature et toute position folle doivent être refusées sans panique.
	for n := 0; n < len(valid); n++ {
		parseNTLMChallenge(valid[:n])
	}
	for off := 12; off+4 <= 48; off += 4 {
		bad := append([]byte(nil), valid...)
		le.PutUint32(bad[off:], 0xFFFFFFFF)
		parseNTLMChallenge(bad)
	}
	if _, err := parseNTLMChallenge([]byte("pas de NTLM ici")); err == nil {
		t.Error("jeton sans NTLM accepté")
	}
}

func TestValidSMB2Message(t *testing.T) {
	header := func(next uint32) []byte {
		h := make([]byte, smb2HeaderLen)
		copy(h, "\xfeSMB")
		le.PutUint16(h[4:], smb2HeaderLen)
		le.PutUint32(h[20:], next)
		return h
	}
	padded := func(h []byte, n int) []byte { return append(h, make([]byte, n)...) }
	chain := append(padded(header(72), 8), padded(header(0), 9)...)
	badSize := header(0)
	le.PutUint16(badSize[4:], 60)

	cases := []struct {
		name string
		msg  []byte
		want bool
	}{
		{"réponse simple", padded(header(0), 9), true},
		{"en-tête seul", header(0), true},
		{"chaîne de deux réponses", chain, true},
		{"vide", nil, false},
		{"dix octets", header(0)[:10], false},
		{"en-tête tronqué", header(0)[:63], false},
		{"mauvaise signature", append([]byte("\xffSMB"), make([]byte, 80)...), false},
		{"taille d'en-tête fausse", badSize, false},
		{"suivant au-delà du message", padded(header(4096), 9), false},
		{"suivant dans l'en-tête", padded(header(8), 200), false},
		{"suivant sans en-tête complet", padded(header(72), 8+63), false},
		{"second maillon invalide", append(padded(header(72), 8), make([]byte, 64)...), false},
		{"chiffré complet", append([]byte("\xfdSMB"), make([]byte, 48+64)...), true},
		{"chiffré tronqué", append([]byte("\xfdSMB"), make([]byte, 20)...), false},
	}
	for _, c := range cases {
		if got := validSMB2Message(c.msg); got != c.want {
			t.Errorf("%s : %v ; attendu %v", c.name, got, c.want)
		}
	}
}

// Serveur hostile : il négocie normalement puis répond n'importe quoi à
// l'ouverture de session. Ni le client minimal ni go-smb2 (dont la goroutine
// de réception ne vérifie pas les tailles) ne doivent faire tomber le
// programme ; l'hôte ressort avec une erreur.
func TestSMBHostileServer(t *testing.T) {
	frame := func(payload []byte) []byte {
		n := len(payload)
		return append([]byte{0, byte(n >> 16), byte(n >> 8), byte(n)}, payload...)
	}
	// reply : en-tête de réponse correct pour req, statut et corps au choix.
	reply := func(req []byte, status uint32, body []byte) []byte {
		return fakeSMB2Reply(req, status, 0x42, body)
	}
	withNext := func(req []byte, next uint32, extra int) []byte {
		out := reply(req, statusMoreProcessing, make([]byte, extra))
		le.PutUint32(out[4+20:], next)
		return out
	}
	rng := rand.New(rand.NewSource(3))

	cases := map[string]func(req []byte) []byte{
		"dix octets":           func(req []byte) []byte { return frame([]byte("\xfeSMB\x40\x00abcd")) },
		"cadre vide":           func(req []byte) []byte { return []byte{0, 0, 0, 0} },
		"vingt-trois octets":   func(req []byte) []byte { return frame(reply(req, 0, nil)[4 : 4+23]) },
		"en-tête sans corps":   func(req []byte) []byte { return reply(req, statusMoreProcessing, nil) },
		"corps de deux octets": func(req []byte) []byte { return reply(req, statusMoreProcessing, []byte{9, 0}) },
		"suivant au-delà":      func(req []byte) []byte { return withNext(req, 0x10000, 16) },
		"suivant minuscule":    func(req []byte) []byte { return withNext(req, 8, 200) },
		"suivant sans place":   func(req []byte) []byte { return withNext(req, 72, 8+40) },
		"tampon hors bornes": func(req []byte) []byte {
			body := []byte{9, 0, 0, 0, 0xf0, 0xff, 0xff, 0xff}
			return reply(req, statusMoreProcessing, body)
		},
		"jeton illisible": func(req []byte) []byte {
			body := append([]byte{9, 0, 0, 0, 72, 0, 40, 0}, make([]byte, 40)...)
			return reply(req, statusMoreProcessing, body)
		},
		"succès sans défi":   func(req []byte) []byte { return reply(req, 0, []byte{9, 0, 0, 0, 72, 0, 0, 0}) },
		"chiffré tronqué":    func(req []byte) []byte { return frame(append([]byte("\xfdSMB"), make([]byte, 20)...)) },
		"chiffré inconnu":    func(req []byte) []byte { return frame(append([]byte("\xfdSMB"), make([]byte, 48+64)...)) },
		"longueur démesurée": func(req []byte) []byte { return []byte{0, 0xff, 0xff, 0xff, 0xfe, 'S', 'M', 'B'} },
		"SMB1 en réponse":    func(req []byte) []byte { return frame(append([]byte("\xffSMB\x73"), make([]byte, 60)...)) },
		"au hasard": func(req []byte) []byte {
			body := make([]byte, rng.Intn(300))
			rng.Read(body)
			status := []uint32{0, statusMoreProcessing, 0xC000006D, statusPending}[rng.Intn(4)]
			return reply(req, status, body)
		},
	}
	for name, make := range cases {
		rounds := 1
		if name == "au hasard" {
			rounds = 25
		}
		for i := 0; i < rounds; i++ {
			f := &fakeSMB2{sessionReply: make}
			usePort(t, &smbPort, serve(t, f.handle))
			scan, err := SMB(context.Background(), "127.0.0.1", Options{
				User: "alice", Password: "secret-hostile", TryGuest: true, TestAccess: true,
				Timeout: 150 * time.Millisecond, Budget: 3 * time.Second,
			})
			if err != nil || scan == nil {
				t.Fatalf("%s : SMB = %+v, %v", name, scan, err)
			}
			if scan.Auth != "" || len(scan.Shares) != 0 || len(scan.Errors) != 1 {
				t.Fatalf("%s : résultat = %+v", name, scan)
			}
			noSecret(t, scan, "secret-hostile")
		}
	}
}
