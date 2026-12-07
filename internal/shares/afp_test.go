package shares

import (
	"context"
	"io"
	"math/rand"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// afpStatusSpec décrit le bloc d'état servi par le faux serveur.
type afpStatusSpec struct {
	name     []byte // nom court, tel qu'écrit sur le fil
	utf8Name string
	machine  string
	versions []string
	uams     []string
}

// build encode le bloc d'état de FPGetSrvrInfo.
func (s afpStatusSpec) build() []byte {
	pascal := func(v []byte) []byte { return append([]byte{byte(len(v))}, v...) }
	b := make([]byte, 10)
	flags := uint16(0x0021)
	if s.utf8Name != "" {
		flags |= 0x0200
	}
	be.PutUint16(b[8:], flags)
	b = append(b, pascal(s.name)...)
	if len(b)%2 != 0 {
		b = append(b, 0)
	}
	offsets := len(b)
	b = append(b, make([]byte, 8)...)

	be.PutUint16(b[0:], uint16(len(b)))
	b = append(b, pascal([]byte(s.machine))...)

	be.PutUint16(b[2:], uint16(len(b)))
	b = append(b, byte(len(s.versions)))
	for _, v := range s.versions {
		b = append(b, pascal([]byte(v))...)
	}

	be.PutUint16(b[4:], uint16(len(b)))
	b = append(b, byte(len(s.uams)))
	for _, u := range s.uams {
		b = append(b, pascal([]byte(u))...)
	}

	if s.utf8Name != "" {
		be.PutUint16(b[offsets+6:], uint16(len(b)))
		b = append(b, byte(len(s.utf8Name)>>8), byte(len(s.utf8Name)))
		b = append(b, s.utf8Name...)
	}
	return b
}

var afpSampleStatus = afpStatusSpec{
	name:     []byte("NAS-SALON"),
	utf8Name: "NAS du salon – Zoé",
	machine:  "Netatalk3.1.12",
	versions: []string{"AFP2.2", "AFPX03", "AFP3.1", "AFP3.2", "AFP3.3", "AFP3.4"},
	uams:     []string{"DHX2", "No User Authent", "DHCAST128"},
}

// fakeAFP est un serveur DSI/AFP en mémoire.
type fakeAFP struct {
	status    []byte   // bloc d'état
	loginCode int32    // code rendu à FPLogin
	parmsCode int32    // code rendu à FPGetSrvrParms
	volumes   []string // volumes annoncés
	parms     []byte   // réponse brute à FPGetSrvrParms (prioritaire)
	tickle    bool     // envoie un battement avant chaque réponse

	mu       sync.Mutex
	log      []string
	loginVer string
	loginUAM string
}

func (f *fakeAFP) note(event string) {
	f.mu.Lock()
	f.log = append(f.log, event)
	f.mu.Unlock()
}

func (f *fakeAFP) events() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.log, " ")
}

func (f *fakeAFP) login() (version, uam string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loginVer, f.loginUAM
}

func dsiReply(cmd byte, id uint16, code int32, payload []byte) []byte {
	out := make([]byte, dsiHeaderLen, dsiHeaderLen+len(payload))
	out[0], out[1] = 1, cmd
	be.PutUint16(out[2:], id)
	be.PutUint32(out[4:], uint32(code))
	be.PutUint32(out[8:], uint32(len(payload)))
	return append(out, payload...)
}

func (f *fakeAFP) handle(c net.Conn) {
	for {
		var h [dsiHeaderLen]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return
		}
		payload := make([]byte, be.Uint32(h[8:]))
		if _, err := io.ReadFull(c, payload); err != nil {
			return
		}
		id := be.Uint16(h[2:])
		if f.tickle {
			c.Write([]byte{0, dsiTickle, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
		}
		switch h[1] {
		case dsiGetStatus:
			f.note("status")
			c.Write(dsiReply(dsiGetStatus, id, 0, f.status))
			return
		case dsiOpenSession:
			f.note("open")
			c.Write(dsiReply(dsiOpenSession, id, 0, []byte{0x00, 0x04, 0x00, 0x10, 0x00, 0x00}))
		case dsiCloseSession:
			f.note("close")
			return
		case dsiCommand:
			if len(payload) == 0 {
				return
			}
			switch payload[0] {
			case afpLogin:
				f.note("login")
				if ver, next, ok := pascalAt(payload, 1); ok {
					uam, _, _ := pascalAt(payload, next)
					f.mu.Lock()
					f.loginVer, f.loginUAM = string(ver), string(uam)
					f.mu.Unlock()
				}
				c.Write(dsiReply(dsiCommand, id, f.loginCode, nil))
			case afpGetSrvrParms:
				f.note("volumes")
				reply := f.parms
				if reply == nil {
					reply = []byte{0x12, 0x34, 0x56, 0x78, byte(len(f.volumes))}
					for i, v := range f.volumes {
						flags := byte(0)
						if i%2 == 1 {
							flags = 0x80 // protégé par mot de passe
						}
						reply = append(reply, flags, byte(len(v)))
						reply = append(reply, v...)
					}
				}
				c.Write(dsiReply(dsiCommand, id, f.parmsCode, reply))
			case afpLogout:
				f.note("logout")
				c.Write(dsiReply(dsiCommand, id, 0, nil))
			default:
				c.Write(dsiReply(dsiCommand, id, -5019, nil))
			}
		}
	}
}

func startAFP(t *testing.T, f *fakeAFP) {
	t.Helper()
	if f.status == nil {
		f.status = afpSampleStatus.build()
	}
	usePort(t, &afpPort, serve(t, f.handle))
}

// waitEvents attend que le faux serveur ait vu passer la fin de session.
func waitEvents(f *fakeAFP, want string) string {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if f.events() == want {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return f.events()
}

// Invité admis : état lu, session ouverte, volumes listés, session refermée.
func TestAFPGuest(t *testing.T) {
	for _, tickle := range []bool{false, true} {
		f := &fakeAFP{volumes: []string{"Sauvegardes", "Données", "public", "Time Machine de Léa"}, tickle: tickle}
		startAFP(t, f)
		scan, err := AFP(context.Background(), "127.0.0.1", quick(Options{TryGuest: true, User: "alice", Password: "secret-afp"}))
		if err != nil || scan == nil {
			t.Fatalf("AFP = %+v, %v", scan, err)
		}
		if scan.Auth != model.ShareAuthGuest || scan.User != "" || len(scan.Errors) != 0 {
			t.Fatalf("résultat = %+v", scan)
		}
		if scan.Server != "NAS du salon – Zoé" || scan.Machine != "Netatalk3.1.12" {
			t.Errorf("serveur = %q, machine = %q", scan.Server, scan.Machine)
		}
		if scan.CollectedAt.IsZero() {
			t.Error("date de collecte absente")
		}
		var names []string
		for _, s := range scan.Shares {
			if s.Protocol != model.ShareAFP || s.Kind != model.ShareKindDisk || s.Hidden || s.Access != "" {
				t.Errorf("volume = %+v", s)
			}
			names = append(names, s.Name)
		}
		if got := strings.Join(names, "|"); got != "Données|public|Sauvegardes|Time Machine de Léa" {
			t.Errorf("volumes = %s", got)
		}
		if ver, uam := f.login(); ver != "AFP3.4" || uam != afpGuestUAM {
			t.Errorf("ouverture de session avec %q, %q", ver, uam)
		}
		if got := waitEvents(f, "status open login volumes logout close"); got != "status open login volumes logout close" {
			t.Errorf("déroulé = %q", got)
		}
		noSecret(t, scan, "secret-afp", "alice")
	}
}

// Invité refusé à l'ouverture de session : « login_refused », serveur renseigné.
func TestAFPGuestRefused(t *testing.T) {
	f := &fakeAFP{loginCode: -5023, volumes: []string{"Données"}}
	startAFP(t, f)
	scan, err := AFP(context.Background(), "127.0.0.1", quick(Options{TryGuest: true}))
	if err != nil || scan == nil {
		t.Fatalf("AFP = %+v, %v", scan, err)
	}
	if scan.Auth != "" || len(scan.Shares) != 0 || len(scan.Errors) != 1 || scan.Errors[0] != "afp: login_refused" {
		t.Fatalf("résultat = %+v", scan)
	}
	if scan.Server != "NAS du salon – Zoé" || scan.Machine != "Netatalk3.1.12" {
		t.Errorf("serveur = %q, machine = %q", scan.Server, scan.Machine)
	}
	if got := waitEvents(f, "status open login close"); got != "status open login close" {
		t.Errorf("déroulé = %q", got)
	}
}

// Invité non proposé, ou non demandé : « login_required », aucune session.
func TestAFPLoginRequired(t *testing.T) {
	noGuest := afpSampleStatus
	noGuest.uams = []string{"DHX2", "DHCAST128", "Recon1"}
	noGuest.utf8Name = ""
	cases := []struct {
		name   string
		status []byte
		opts   Options
		server string
	}{
		{"invité absent", noGuest.build(), Options{TryGuest: true}, "NAS-SALON"},
		{"invité non demandé", afpSampleStatus.build(), Options{User: "alice", Password: "x"}, "NAS du salon – Zoé"},
	}
	for _, c := range cases {
		f := &fakeAFP{status: c.status, volumes: []string{"Données"}}
		startAFP(t, f)
		scan, err := AFP(context.Background(), "127.0.0.1", quick(c.opts))
		if err != nil || scan == nil {
			t.Fatalf("%s : AFP = %+v, %v", c.name, scan, err)
		}
		if scan.Auth != "" || len(scan.Shares) != 0 || len(scan.Errors) != 1 || scan.Errors[0] != "afp: login_required" {
			t.Fatalf("%s : résultat = %+v", c.name, scan)
		}
		if scan.Server != c.server || scan.Machine != "Netatalk3.1.12" {
			t.Errorf("%s : serveur = %q, machine = %q", c.name, scan.Server, scan.Machine)
		}
		time.Sleep(50 * time.Millisecond)
		if got := f.events(); got != "status" {
			t.Errorf("%s : déroulé = %q ; aucune session attendue", c.name, got)
		}
	}
}

// Liste des volumes refusée ou tronquée.
func TestAFPVolumesEdgeCases(t *testing.T) {
	f := &fakeAFP{parmsCode: -5000}
	startAFP(t, f)
	scan, err := AFP(context.Background(), "127.0.0.1", quick(Options{TryGuest: true}))
	if err != nil || scan == nil || len(scan.Errors) != 1 || scan.Errors[0] != "afp: access_denied" || scan.Auth != "" {
		t.Fatalf("refus : %+v, %v", scan, err)
	}

	// Le compteur annonce 200 volumes, deux seulement suivent, puis un nom
	// dont la longueur déborde.
	truncated := []byte{0, 0, 0, 0, 200, 0x00, 3, 'U', 'n', 'e', 0x80, 4, 'D', 'e', 'u', 'x', 0x00, 250, 'x'}
	f = &fakeAFP{parms: truncated}
	startAFP(t, f)
	scan, err = AFP(context.Background(), "127.0.0.1", quick(Options{TryGuest: true}))
	if err != nil || scan == nil || scan.Auth != model.ShareAuthGuest || len(scan.Shares) != 2 {
		t.Fatalf("liste tronquée : %+v, %v", scan, err)
	}
	if scan.Shares[0].Name != "Deux" || scan.Shares[1].Name != "Une" {
		t.Errorf("volumes = %+v", scan.Shares)
	}

	// Réponse trop courte pour contenir un compteur.
	f = &fakeAFP{parms: []byte{1, 2}}
	startAFP(t, f)
	scan, err = AFP(context.Background(), "127.0.0.1", quick(Options{TryGuest: true}))
	if err != nil || scan == nil || scan.Auth != "" || len(scan.Errors) != 1 || !strings.HasPrefix(scan.Errors[0], "afp: error") {
		t.Fatalf("réponse courte : %+v, %v", scan, err)
	}

	// Aucun volume : session invité valable, liste vide.
	f = &fakeAFP{}
	startAFP(t, f)
	scan, err = AFP(context.Background(), "127.0.0.1", quick(Options{TryGuest: true}))
	if err != nil || scan == nil || scan.Auth != model.ShareAuthGuest || len(scan.Shares) != 0 || len(scan.Errors) != 0 {
		t.Fatalf("aucun volume : %+v, %v", scan, err)
	}
}

// Le port ne parle pas DSI : (nil, nil), dans les délais.
func TestAFPNotDSI(t *testing.T) {
	usePort(t, &afpPort, freePort(t))
	if scan, err := AFP(context.Background(), "127.0.0.1", quick(Options{TryGuest: true})); scan != nil || err != nil {
		t.Fatalf("sans serveur : %+v, %v", scan, err)
	}

	usePort(t, &afpPort, serve(t, func(c net.Conn) { io.Copy(io.Discard, c) }))
	start := time.Now()
	if scan, err := AFP(context.Background(), "127.0.0.1", quick(Options{TryGuest: true})); scan != nil || err != nil {
		t.Fatalf("serveur muet : %+v, %v", scan, err)
	}
	if d := time.Since(start); d < 250*time.Millisecond || d > 1500*time.Millisecond {
		t.Errorf("serveur muet : %v ; attendu le délai de 300 ms", d)
	}

	replies := map[string][]byte{
		"http":              []byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"),
		"ssh":               []byte("SSH-2.0-OpenSSH_9.6\r\n"),
		"en-tête court":     {1, 3, 0, 0, 0},
		"longueur géante":   {1, 3, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0},
		"commande inconnue": {1, 99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		"drapeau inconnu":   {7, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		"fermeture":         nil,
	}
	for name, reply := range replies {
		usePort(t, &afpPort, serve(t, func(c net.Conn) {
			buf := make([]byte, 64)
			c.Read(buf)
			c.Write(reply)
		}))
		if scan, err := AFP(context.Background(), "127.0.0.1", quick(Options{TryGuest: true})); scan != nil || err != nil {
			t.Errorf("%s : %+v, %v ; attendu nil, nil", name, scan, err)
		}
	}
}

// Le serveur parle DSI mais son état est tronqué ou incohérent : une erreur
// dans le résultat, jamais de panique ni d'attente au-delà du délai.
func TestAFPHostileStatus(t *testing.T) {
	valid := afpSampleStatus.build()
	wild := append([]byte(nil), valid...)
	for i := 0; i < 8; i++ {
		wild[i] = 0xff
	}
	selfRef := append([]byte(nil), valid...)
	be.PutUint16(selfRef[2:], 2) // la liste des versions pointe sur elle-même
	be.PutUint16(selfRef[4:], 4)

	statuses := map[string][]byte{
		"vide":             {},
		"cinq octets":      {0, 1, 2, 3, 4},
		"positions folles": wild,
		"nom débordant":    {0, 20, 0, 20, 0, 20, 0, 0, 0, 0, 200, 'x', 'y'},
	}
	for name, status := range statuses {
		f := &fakeAFP{status: status}
		startAFP(t, f)
		scan, err := AFP(context.Background(), "127.0.0.1", quick(Options{TryGuest: true}))
		if err != nil || scan == nil {
			t.Fatalf("%s : AFP = %+v, %v", name, scan, err)
		}
		if scan.Auth != "" || len(scan.Shares) != 0 || len(scan.Errors) != 1 || scan.Errors[0] != "afp: error: bad_status" {
			t.Errorf("%s : résultat = %+v", name, scan)
		}
	}

	// Positions qui se recouvrent : pas de panique, résultat quelconque mais borné.
	f := &fakeAFP{status: selfRef}
	startAFP(t, f)
	if scan, err := AFP(context.Background(), "127.0.0.1", quick(Options{TryGuest: true})); err != nil || scan == nil {
		t.Fatalf("positions recouvrantes : %+v, %v", scan, err)
	}

	// En-tête valide annonçant 300 octets, 40 seulement, puis fermeture.
	usePort(t, &afpPort, serve(t, func(c net.Conn) {
		buf := make([]byte, 64)
		c.Read(buf)
		c.Write(dsiReply(dsiGetStatus, 0, 0, valid)[:dsiHeaderLen+40])
	}))
	scan, err := AFP(context.Background(), "127.0.0.1", quick(Options{TryGuest: true}))
	if err != nil || scan == nil || len(scan.Errors) != 1 || scan.Errors[0] != "afp: error: bad_status" {
		t.Fatalf("état coupé : %+v, %v", scan, err)
	}

	// En-tête valide puis silence : le délai borne l'attente.
	usePort(t, &afpPort, serve(t, func(c net.Conn) {
		buf := make([]byte, 64)
		c.Read(buf)
		c.Write(dsiReply(dsiGetStatus, 0, 0, valid)[:dsiHeaderLen+40])
		io.Copy(io.Discard, c)
	}))
	start := time.Now()
	scan, err = AFP(context.Background(), "127.0.0.1", quick(Options{TryGuest: true}))
	if err != nil || scan == nil || len(scan.Errors) != 1 {
		t.Fatalf("état interrompu : %+v, %v", scan, err)
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("état interrompu : attente de %v", d)
	}

	// Battements sans fin au lieu de la réponse : abandon.
	usePort(t, &afpPort, serve(t, func(c net.Conn) {
		buf := make([]byte, 64)
		c.Read(buf)
		for i := 0; i < 100; i++ {
			if _, err := c.Write([]byte{0, dsiTickle, 0, byte(i), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}); err != nil {
				return
			}
		}
	}))
	if scan, err := AFP(context.Background(), "127.0.0.1", quick(Options{TryGuest: true})); err != nil || scan == nil || len(scan.Shares) != 0 {
		t.Fatalf("battements sans fin : %+v, %v", scan, err)
	}
}

// Le serveur ouvre la session puis se tait : « timeout ».
func TestAFPSessionTimeout(t *testing.T) {
	status := afpSampleStatus.build()
	usePort(t, &afpPort, serve(t, func(c net.Conn) {
		var h [dsiHeaderLen]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return
		}
		if h[1] == dsiGetStatus {
			c.Write(dsiReply(dsiGetStatus, be.Uint16(h[2:]), 0, status))
			return
		}
		io.Copy(io.Discard, c)
	}))
	start := time.Now()
	scan, err := AFP(context.Background(), "127.0.0.1", quick(Options{TryGuest: true}))
	if err != nil || scan == nil || len(scan.Errors) != 1 || scan.Errors[0] != "afp: timeout" {
		t.Fatalf("AFP = %+v, %v", scan, err)
	}
	if scan.Server == "" {
		t.Error("serveur non renseigné")
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("attente de %v", d)
	}
}

func TestParseAFPStatus(t *testing.T) {
	st, err := parseAFPStatus(afpSampleStatus.build())
	if err != nil {
		t.Fatal(err)
	}
	if st.server != "NAS du salon – Zoé" || st.machine != "Netatalk3.1.12" || len(st.versions) != 6 || len(st.uams) != 3 || !st.offersGuest() || st.version() != "AFP3.4" {
		t.Fatalf("état = %+v", st)
	}

	// Vieux serveur : nom court en MacRoman, pas de nom UTF-8, AFP 2 seulement.
	old := afpStatusSpec{
		name:     []byte("Biblioth\x8fque de Zo\x8e"),
		machine:  "Macintosh",
		versions: []string{"AFPVersion 2.0", "AFPVersion 2.1", "AFP2.2"},
		uams:     []string{"no user authent", "Cleartxt Passwrd"},
	}
	st, err = parseAFPStatus(old.build())
	if err != nil {
		t.Fatal(err)
	}
	if st.server != "Bibliothèque de Zoé" || st.machine != "Macintosh" || !st.offersGuest() || st.version() != "AFP2.2" {
		t.Fatalf("vieux serveur = %+v", st)
	}

	// Version inconnue du client : la première proposée est demandée.
	unknown := afpStatusSpec{name: []byte("X"), machine: "M", versions: []string{"AFP9.9"}, uams: []string{afpGuestUAM}}
	if st, err = parseAFPStatus(unknown.build()); err != nil || st.version() != "AFP9.9" {
		t.Fatalf("version inconnue = %+v, %v", st, err)
	}

	// Toute troncature, toute altération : pas de panique, textes bornés.
	valid := afpSampleStatus.build()
	for n := 0; n <= len(valid); n++ {
		parseAFPStatus(valid[:n])
	}
	rng := rand.New(rand.NewSource(2))
	for i := 0; i < 5000; i++ {
		mutated := append([]byte(nil), valid...)
		for k := 0; k < 1+rng.Intn(8); k++ {
			mutated[rng.Intn(len(mutated))] = byte(rng.Intn(256))
		}
		if st, err := parseAFPStatus(mutated[:rng.Intn(len(mutated)+1)]); err == nil {
			if len([]rune(st.server)) > maxNameLen || len([]rune(st.machine)) > maxNameLen || len(st.uams) > 255 {
				t.Fatalf("état non borné : %+v", st)
			}
		}
	}
	for i := 0; i < 2000; i++ {
		junk := make([]byte, rng.Intn(300))
		rng.Read(junk)
		parseAFPStatus(junk)
	}
}

func TestAFPText(t *testing.T) {
	if len(macRomanRunes) != 128 {
		t.Fatalf("table MacRoman de %d caractères", len(macRomanRunes))
	}
	cases := map[string]string{
		"Disque":      "Disque",
		"\x83t\x8e":   "Été",
		"Donn\x8ees":  "Données",
		"Caf\xc3\xa9": "Café", // UTF-8 valide : gardé tel quel
		"\xa5 Puce":   "• Puce",
		"Prix 10\xdb": "Prix 10€",
		"\xff":        "ˇ",
	}
	for raw, want := range cases {
		if got := afpText([]byte(raw)); got != want {
			t.Errorf("afpText(%q) = %q ; attendu %q", raw, got, want)
		}
	}
}
