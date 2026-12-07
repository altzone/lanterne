package kb

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/oui"
	"github.com/altzone/lanterne/internal/safefile"
)

// Chaque clé de vendors.tsv doit correspondre à au moins une raison sociale
// du registre IEEE embarqué : une clé morte ne reconnaît personne (c'est ce
// qui arrivait à Meross, enregistré sous « Chengdu Meross Technology »).
func TestVendorKeysMatchRegistry(t *testing.T) {
	tab := parseVendors(vendorsData)
	if tab.count() < 150 {
		t.Fatalf("table des constructeurs presque vide : %d lignes", tab.count())
	}
	used := map[*vendorEntry]bool{}
	for name := range oui.Registrants() {
		words := normalize(name)
		if e, ok := tab.exact[strings.Join(words, " ")]; ok {
			used[e] = true
		}
		for i, w := range words {
			for _, e := range tab.byWord[w] {
				if (!e.anchored || i == 0) && hasWordsAt(words, i, e.words) {
					used[e] = true
				}
			}
		}
	}
	dead := 0
	check := func(e *vendorEntry) {
		if !used[e] {
			dead++
			t.Errorf("clé sans correspondance dans le registre : %q", strings.Join(e.words, " "))
		}
	}
	for _, e := range tab.exact {
		check(e)
	}
	for _, list := range tab.byWord {
		for _, e := range list {
			check(e)
		}
	}
}

func TestVendorLookup(t *testing.T) {
	cases := []struct {
		registrant, typ string
		minScore        int
	}{
		{"Chengdu Meross Technology Co., Ltd.", model.TypeIoT, 70},
		{"Hangzhou Hikvision Digital Technology Co.,Ltd.", model.TypeCamera, 70},
		{"Zhejiang Dahua Technology Co., Ltd.", model.TypeCamera, 70},
		{"Sonos, Inc.", model.TypeSpeaker, 70},
		{"Synology Incorporated", model.TypeNAS, 70},
		{"Espressif Inc.", model.TypeIoT, 70},
		{"Tuya Smart Inc.", model.TypeIoT, 70},
		{"Lumi United Technology Co., Ltd", model.TypeIoT, 70},
		{"Routerboard.com", model.TypeRouter, 70},
		{"YEALINK(XIAMEN) NETWORK TECHNOLOGY CO.,LTD.", model.TypeVoIP, 70},
		{"Brother Industries, LTD.", model.TypePrinter, 70},
		{"Intel Corporate", model.TypeComputer, 50},
		{"Sony Interactive Entertainment Inc.", model.TypeConsole, 70},
		{"LG Electronics (Mobile Communications)", model.TypePhone, 70},
		{"Ring LLC", model.TypeCamera, 50},
	}
	for _, c := range cases {
		v, ok := Vendor(c.registrant)
		if !ok {
			t.Errorf("%s : inconnu de la base", c.registrant)
			continue
		}
		if v.Type != c.typ || v.Score < c.minScore {
			t.Errorf("%s : %s (%d), attendu %s (>= %d)", c.registrant, v.Type, v.Score, c.typ, c.minScore)
		}
	}
	// Un mot entier est exigé : « Ring » ne reconnaît pas « Airborne Engineering ».
	for _, name := range []string{"Airborne Engineering Limited", "Pineapple Technology", "Ring Solutions", ""} {
		if v, ok := Vendor(name); ok && v.Score >= 50 {
			t.Errorf("%q reconnu à tort : %+v", name, v)
		}
	}
	// Une marque multi-produits reste sous le seuil de décision.
	if v, ok := Vendor("Samsung Electronics Co.,Ltd"); !ok || v.Score >= 25 {
		t.Errorf("Samsung : %+v, attendu un simple indice", v)
	}
}

func TestBrandIn(t *testing.T) {
	if !BrandIn("Meross", "Chengdu Meross Technology Co., Ltd.") {
		t.Error("Meross devrait figurer dans sa raison sociale")
	}
	if BrandIn("Aqara", "Lumi United Technology Co., Ltd") || BrandIn("", "x") {
		t.Error("marque absente de la raison sociale reconnue à tort")
	}
}

func TestGlob(t *testing.T) {
	cases := []struct {
		pattern, s string
		want       bool
	}{
		{"k[lps]*", "kp115-salon", true},
		{"k[lps]*", "kx115", false},
		{"60A4B7*", "60A4B7112233", true},
		{"60A4B7*", "60A4B8112233", false},
		{"shelly*", "ShellyPlug-S-1234", true},
		{"axis-00408c*", "axis-00408cabcdef", true},
		{"a?c", "abc", true},
		{"a?c", "abbc", false},
		{"[!a]bc", "xbc", true},
		{"[!a]bc", "abc", false},
		{"lit.eral", "litXeral", false},
	}
	for _, c := range cases {
		re := glob(c.pattern)
		if re == nil {
			t.Fatalf("motif refusé : %q", c.pattern)
		}
		if got := re.MatchString(c.s); got != c.want {
			t.Errorf("glob(%q) sur %q = %v, attendu %v", c.pattern, c.s, got, c.want)
		}
	}
}

func TestRules(t *testing.T) {
	b := &database{}
	n := b.addRules([]*Rule{
		{ID: "t:plug", Type: model.TypeIoT, Score: 80, Host: "kp*", MAC: "60A4B7*"},
		{ID: "t:cam", Type: model.TypeCamera, Score: 85, MDNS: "_hap._tcp.local.", TXT: map[string]string{"md": "cam*"}},
		{ID: "t:tv", Type: model.TypeTV, Score: 85, UPnP: map[string]string{"manufacturer": "ACME", "deviceType": "urn:*:MediaRenderer:1"}},
		{ID: "t:vide", Type: model.TypeTV, Score: 85},                                           // aucune condition
		{ID: "t:type", Type: "frigo", Score: 85, Host: "x*"},                                    // type inconnu
		{ID: "t:champ", Type: model.TypeTV, Score: 85, UPnP: map[string]string{"inconnu": "x"}}, // champ non collecté
	})
	if n != 3 {
		t.Fatalf("%d règles acceptées, attendu 3", n)
	}
	hits := func(d *model.Device) string {
		var ids []string
		for _, h := range b.matchRules(d, nil) {
			ids = append(ids, h.Type)
		}
		return strings.Join(ids, ",")
	}
	plug := &model.Device{MAC: "60:A4:B7:11:22:33", Names: []model.NameRecord{{Source: "dns", Name: "KP115-Salon.lan"}}}
	if got := hits(plug); got != model.TypeIoT {
		t.Errorf("prise : %q", got)
	}
	// Le nom seul ne suffit pas : l'adresse doit correspondre aussi.
	other := &model.Device{MAC: "00:11:22:33:44:55", Names: []model.NameRecord{{Source: "dns", Name: "kp115"}}}
	if got := hits(other); got != "" {
		t.Errorf("autre constructeur reconnu à tort : %q", got)
	}
	// Un nom saisi par l'utilisateur ne compte pas.
	user := &model.Device{MAC: "60:A4:B7:11:22:33", Names: []model.NameRecord{{Source: "user", Name: "kp115"}}}
	if got := hits(user); got != "" {
		t.Errorf("nom saisi pris pour un nom d'hôte : %q", got)
	}
	cam := &model.Device{MDNS: []model.MDNSService{{Type: "_hap._tcp", TXT: map[string]string{"md": "Cam Pro 2"}}}}
	if got := hits(cam); got != model.TypeCamera {
		t.Errorf("caméra : %q", got)
	}
	// Les propriétés doivent être celles du même service.
	split := &model.Device{MDNS: []model.MDNSService{{Type: "_hap._tcp"}, {Type: "_http._tcp", TXT: map[string]string{"md": "cam"}}}}
	if got := hits(split); got != "" {
		t.Errorf("propriétés d'un autre service acceptées : %q", got)
	}
	tv := &model.Device{UPnP: []model.UPnPDevice{{Manufacturer: "Acme", DeviceType: "urn:schemas-upnp-org:device:MediaRenderer:1"}}}
	if got := hits(tv); got != model.TypeTV {
		t.Errorf("TV : %q", got)
	}
}

func TestEmbeddedData(t *testing.T) {
	s := GetStats()
	if s.Vendors < 150 || s.Recog < 2000 {
		t.Fatalf("base embarquée incomplète : %+v", s)
	}
	b := base()
	// Toutes les expressions de Recog doivent être acceptées par Go.
	for name, set := range b.recog {
		set.compile()
		for i, re := range set.res {
			if re == nil {
				t.Errorf("%s : expression %d refusée : %s", name, i, set.fps[i].Re)
			}
		}
	}
	for _, r := range b.rules {
		if !validType(r.Type) {
			t.Errorf("règle %s : type %q", r.ID, r.Type)
		}
	}
}

func TestRecog(t *testing.T) {
	b := base()
	cases := []struct{ set, input, typ, vendor string }{
		{"http.server", "Netwave IP Camera", model.TypeCamera, "Netwave"},
		{"ssh", "RomSShell_4.62", "", ""},
		{"http.title", "301 Moved Permanently", "", ""}, // page générique : aucune conclusion
	}
	for _, c := range cases {
		r := b.recogMatch(c.set, c.input)
		got, vendor := "", ""
		if r != nil {
			got, vendor = r.typ, r.vendor
		}
		if got != c.typ || (c.vendor != "" && vendor != c.vendor) {
			t.Errorf("%s %q : type %q constructeur %q, attendu %q %q", c.set, c.input, got, vendor, c.typ, c.vendor)
		}
	}
	d := &model.Device{Ports: []model.Port{{Number: 80, Proto: "tcp", Service: "http", HTTP: &model.HTTPInfo{Server: "Netwave IP Camera"}}}}
	hints := Lookup(d, "")
	if len(hints) != 1 || hints[0].Type != model.TypeCamera || hints[0].Family != FamilyRecog {
		t.Errorf("indices tirés d'une bannière : %+v", hints)
	}
	if got := ftpText("220-FTP server ready"); got != "FTP server ready" {
		t.Errorf("ftpText = %q", got)
	}
	if got := expand("$2", []string{"tout", "a", " b "}); got != "b" {
		t.Errorf("expand = %q", got)
	}
}

func TestLocalRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "connaissances.json")
	if out := OpenLocal(path); out != safefile.Missing {
		t.Fatalf("fichier absent : %v", out)
	}
	t.Cleanup(func() { _ = OpenLocal("") })

	d := &model.Device{MACInfo: &model.MACInfo{Kind: model.MACUniversal, Vendor: "Acme Widgets Co., Ltd."}}
	if hints := Lookup(d, ""); len(hints) != 0 {
		t.Fatalf("indices avant apprentissage : %+v", hints)
	}
	r, err := Learn(ScopeVendor, "Acme Widgets Co., Ltd.", "Acme", model.TypeIoT)
	if err != nil {
		t.Fatal(err)
	}
	// Une autre écriture de la même raison sociale est reconnue.
	d2 := &model.Device{MACInfo: &model.MACInfo{Kind: model.MACUniversal, Vendor: "ACME WIDGETS CO.,LTD"}}
	for _, dev := range []*model.Device{d, d2} {
		hints := Lookup(dev, "")
		if len(hints) != 1 || hints[0].Type != model.TypeIoT || hints[0].Family != FamilyLearned {
			t.Errorf("règle apprise non appliquée : %+v", hints)
		}
	}
	// Apprendre de nouveau remplace la règle.
	if _, err := Learn(ScopeVendor, "acme widgets co ltd", "Acme", model.TypeCamera); err != nil {
		t.Fatal(err)
	}
	if rules := LocalRules(); len(rules) != 1 || rules[0].Type != model.TypeCamera || rules[0].ID != r.ID {
		t.Errorf("règle non remplacée : %+v", rules)
	}
	if _, err := Learn(ScopeModel, "MSS310", "", model.TypeIoT); err != nil {
		t.Fatal(err)
	}
	if hints := Lookup(&model.Device{}, "mss310"); len(hints) != 1 || hints[0].Type != model.TypeIoT {
		t.Errorf("règle de modèle non appliquée : %+v", hints)
	}
	// Les règles survivent à un redémarrage.
	if out := OpenLocal(path); out != safefile.Loaded {
		t.Fatalf("relecture : %v", out)
	}
	if n := len(LocalRules()); n != 2 {
		t.Fatalf("%d règles relues, attendu 2", n)
	}
	// Un fichier abîmé n'efface pas les règles : la version précédente est
	// reprise, et l'abîmé est gardé à côté au lieu d'être écrasé.
	if err := os.WriteFile(path, []byte("{\"version\": 1, \"rules\": ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := OpenLocal(path); out != safefile.Restored {
		t.Fatalf("fichier abîmé : %v", out)
	}
	if n := len(LocalRules()); n != 1 {
		t.Fatalf("%d règle(s) reprise(s) de la version précédente, attendu 1", n)
	}
	if _, err := os.Stat(path + safefile.CorruptSuffix); err != nil {
		t.Errorf("le fichier abîmé n'a pas été gardé : %v", err)
	}
	if _, err := Learn(ScopeModel, "Widget 3000", "Widget 3000", model.TypeCamera); err != nil {
		t.Fatal(err)
	}
	if n := len(LocalRules()); n != 2 {
		t.Fatalf("%d règles après réapprentissage, attendu 2", n)
	}
	if err := Forget(r.ID); err != nil {
		t.Fatal(err)
	}
	if n := len(LocalRules()); n != 1 {
		t.Errorf("%d règles après suppression, attendu 1", n)
	}
	for _, bad := range [][3]string{{"vendor", "", "iot"}, {"vendor", "Acme", "frigo"}, {"ailleurs", "Acme", "iot"}, {"model", "--", "iot"}} {
		if _, err := Learn(bad[0], bad[1], "", bad[2]); err == nil {
			t.Errorf("règle invalide acceptée : %v", bad)
		}
	}
}

func TestFingerprintIsAnonymous(t *testing.T) {
	d := &model.Device{
		IP: "192.168.1.57", MAC: "48:E1:E9:AA:BB:CC", Serial: "SN-99887766",
		MACInfo: &model.MACInfo{Kind: model.MACUniversal, Vendor: "Chengdu Meross Technology Co., Ltd."},
		Vendor:  "Meross", Type: model.TypeUnknown,
		Names: []model.NameRecord{
			{Source: "dns", Name: "Meross_Smart_Plug-a1b2.home"},
			{Source: "netbios", Name: "PC-DE-MARIE"},
			{Source: "user", Name: "Prise du salon"},
		},
		MDNS: []model.MDNSService{{Type: "_hap._tcp", Instance: "Chambre de Paul", TXT: map[string]string{"md": "MSS110", "id": "AA:BB:CC:DD:EE:FF", "ci": "7"}}},
		UPnP: []model.UPnPDevice{{Manufacturer: "Meross", ModelName: "MSS110", SerialNumber: "SN-99887766", UDN: "uuid:1234", FriendlyName: "Salon de Marie", ST: []string{"uuid:abcd", "upnp:rootdevice"}}},
		Ports: []model.Port{
			{Number: 80, Proto: "tcp", Service: "http", HTTP: &model.HTTPInfo{Server: "lwIP", Title: "Device 192.168.1.57 (48:e1:e9:aa:bb:cc)"}},
			// Un appareil répète volontiers son nom dans ses textes libres.
			{Number: 8080, Proto: "tcp", Service: "http", HTTP: &model.HTTPInfo{Title: "Accueil - pc-de-marie / Prise du Salon"}},
			{Number: 21, Proto: "tcp", Service: "ftp", Banner: "220 Chambre de Paul FTP ready"},
		},
		Meta: &model.DeviceMeta{TypeOverride: model.TypeIoT, CustomName: "Prise du salon", Notes: "secret"},
	}
	text := FingerprintText(d, "0.1.0", "")
	for _, leak := range []string{"192.168.1.57", "AA:BB:CC", "aa:bb:cc", "48:E1:E9:AA", "99887766", "MARIE", "Marie", "marie", "Paul", "salon", "secret", "uuid:1234", "uuid:abcd", "a1b2"} {
		if strings.Contains(text, leak) {
			t.Errorf("l'empreinte laisse passer %q :\n%s", leak, text)
		}
	}
	for _, want := range []string{`"oui": "48E1E9"`, "Chengdu Meross Technology", `"proposedType": "iot"`, "meross_smart_plug-#", `"md": "MSS110"`, `"ci": "7"`, "upnp:rootdevice", "lwIP", "Accueil - ? / ?", "220 ? FTP ready"} {
		if !strings.Contains(text, want) {
			t.Errorf("l'empreinte devrait contenir %q :\n%s", want, text)
		}
	}
	// Une adresse privée ne révèle ni préfixe ni constructeur.
	r := &model.Device{MAC: "DA:11:22:33:44:55", MACInfo: &model.MACInfo{Kind: model.MACRandom}}
	if text := FingerprintText(r, "", ""); strings.Contains(text, "DA1122") || strings.Contains(text, `"oui"`) {
		t.Errorf("préfixe d'une adresse privée divulgué :\n%s", text)
	}
}

func TestResetLocal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "connaissances.json")
	OpenLocal(path)
	t.Cleanup(func() { _ = OpenLocal("") })
	for _, vendor := range []string{"Acme Widgets Co., Ltd.", "Globex Corporation"} {
		if _, err := Learn(ScopeVendor, vendor, "", model.TypeIoT); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(path + safefile.BackupSuffix); err != nil {
		t.Fatalf("pas de copie de secours après deux écritures : %v", err)
	}
	d := &model.Device{MACInfo: &model.MACInfo{Kind: model.MACUniversal, Vendor: "Acme Widgets Co., Ltd."}}
	if len(Lookup(d, "")) != 1 {
		t.Fatal("règle apprise non appliquée")
	}

	if err := ResetLocal(); err != nil {
		t.Fatal(err)
	}
	if n := len(LocalRules()); n != 0 {
		t.Errorf("%d règle(s) après la remise à zéro", n)
	}
	if hints := Lookup(d, ""); len(hints) != 0 {
		t.Errorf("une règle effacée s'applique encore : %+v", hints)
	}
	for _, p := range []string{path, path + safefile.BackupSuffix} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s est resté", filepath.Base(p))
		}
	}
	// Rien ne revient au lancement suivant, et on peut réapprendre.
	if out := OpenLocal(path); out != safefile.Missing {
		t.Errorf("relecture après la remise à zéro : %v", out)
	}
	if _, err := Learn(ScopeModel, "MSS310", "", model.TypeIoT); err != nil {
		t.Fatal(err)
	}
	if n := len(LocalRules()); n != 1 {
		t.Errorf("%d règle(s) après réapprentissage", n)
	}

	// Sans fichier (règles en mémoire seulement) : pas d'erreur.
	OpenLocal("")
	if err := ResetLocal(); err != nil {
		t.Errorf("sans fichier : %v", err)
	}
}
