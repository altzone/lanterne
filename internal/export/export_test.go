package export

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/altzone/lanterne/internal/demo"
	"github.com/altzone/lanterne/internal/model"
)

func TestRenderAllFormats(t *testing.T) {
	snap := demo.Snapshot()
	for _, lang := range []string{"fr", "en"} {
		for _, format := range []string{"csv", "json", "html"} {
			out, ext, err := Render(format, snap.Devices, model.ScanState{Targets: snap.Summary.Targets}, lang)
			if err != nil {
				t.Fatalf("%s/%s : %v", format, lang, err)
			}
			if ext != format || len(out) == 0 {
				t.Fatalf("%s/%s : extension %q, %d octets", format, lang, ext, len(out))
			}
			switch format {
			case "json":
				var v struct {
					Devices []model.Device `json:"devices"`
				}
				if err := json.Unmarshal(out, &v); err != nil || len(v.Devices) != len(snap.Devices) {
					t.Errorf("json/%s illisible : %v, %d appareils", lang, err, len(v.Devices))
				}
			case "csv":
				r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(out, []byte{0xEF, 0xBB, 0xBF})))
				r.Comma = ';'
				rows, err := r.ReadAll()
				if err != nil || len(rows) != len(snap.Devices)+1 {
					t.Errorf("csv/%s : %v, %d lignes pour %d appareils", lang, err, len(rows), len(snap.Devices))
				}
			case "html":
				html := string(out)
				for _, want := range []string{"NAS-BUREAU", "82.64.12.190", "TCP 443", "SYSVOL", `<html lang="` + lang + `">`} {
					if !strings.Contains(html, want) {
						t.Errorf("html/%s : %q absent du rapport", lang, want)
					}
				}
				if strings.Contains(html, "ADMIN$") {
					t.Errorf("html/%s : les partages administratifs ne doivent pas figurer au rapport", lang)
				}
			}
		}
	}
	if _, _, err := Render("pdf", nil, model.ScanState{}, "fr"); err == nil {
		t.Error("un format inconnu doit être refusé")
	}
}

func TestSafeCell(t *testing.T) {
	for in, want := range map[string]string{
		"=HYPERLINK(\"http://x\")": "'=HYPERLINK(\"http://x\")",
		"+33 1 23":                 "'+33 1 23",
		"-1":                       "'-1",
		"@SUM(A1)":                 "'@SUM(A1)",
		"NAS-BUREAU":               "NAS-BUREAU",
		"":                         "",
	} {
		if got := safeCell(in); got != want {
			t.Errorf("safeCell(%q) = %q, attendu %q", in, got, want)
		}
	}
}

func TestHTMLEscapesNetworkValues(t *testing.T) {
	devices := []model.Device{{
		IP: "192.168.1.9", Name: `<script>alert(1)</script>`, Online: true, Type: "unknown",
		Shares: &model.ShareScan{Auth: model.ShareAuthGuest, Shares: []model.Share{{Protocol: "smb", Name: `<img src=x onerror=alert(2)>`, Kind: "disk", Access: "read"}}},
	}}
	out, _, err := Render("html", devices, model.ScanState{}, "fr")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "<script>alert(1)") || strings.Contains(string(out), "<img src=x") {
		t.Error("une valeur lue sur le réseau est injectée telle quelle dans le rapport")
	}
}

// Un export se transmet : il n'emporte ni la communauté SNMP qui a répondu,
// ni le nom du compte utilisé pour les partages, dans aucun format.
func TestExportCarriesNoCredentials(t *testing.T) {
	devices := []model.Device{{
		Key: "192.168.1.2", IP: "192.168.1.2", Name: "commutateur", Online: true,
		SNMP:   &model.SNMPInfo{Version: "2c", Community: "communaute-privee", V3User: "admin-snmp", SysName: "sw-bureau"},
		Shares: &model.ShareScan{Auth: model.ShareAuthAccount, User: `BUREAU\\compte-partages`, Shares: []model.Share{{Protocol: "smb", Name: "Documents"}}},
	}}
	for _, format := range []string{"json", "csv", "html"} {
		out, _, err := Render(format, devices, model.ScanState{}, "fr")
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"communaute-privee", "admin-snmp", "compte-partages"} {
			if strings.Contains(string(out), secret) {
				t.Errorf("%s : l'export contient %q", format, secret)
			}
		}
		if format == "json" && (!strings.Contains(string(out), "sw-bureau") || !strings.Contains(string(out), "Documents")) {
			t.Errorf("json : le reste de la fiche a disparu")
		}
	}
	// Les fiches de l'application ne sont pas touchées.
	if devices[0].SNMP.Community != "communaute-privee" || devices[0].Shares.User == "" {
		t.Error("l'export a modifié les fiches d'origine")
	}
}

// Un partage est « ouvert » quand son contenu se lit sans identité, quelle
// que soit la méthode qui a obtenu la liste.
func TestOpenShare(t *testing.T) {
	share := func(kind, access string, guest bool) model.Share {
		return model.Share{Protocol: model.ShareSMB, Name: "x", Kind: kind, Access: access, Guest: guest}
	}
	session := &model.ShareScan{Auth: model.ShareAuthSession}
	guest := &model.ShareScan{Auth: model.ShareAuthGuest}
	anonymous := &model.ShareScan{Auth: model.ShareAuthAnonymous}
	cases := []struct {
		name string
		scan *model.ShareScan
		sh   model.Share
		want bool
	}{
		{"liste par la session, lisible sans identité", session, share(model.ShareKindDisk, model.ShareAccessRead, true), true},
		{"liste par la session, réservé", session, share(model.ShareKindDisk, model.ShareAccessRead, false), false},
		{"canal IPC$", session, share(model.ShareKindIPC, model.ShareAccessRead, true), false},
		{"fiche ancienne, invité", guest, share(model.ShareKindDisk, model.ShareAccessRead, false), true},
		{"fiche ancienne, anonyme", anonymous, share(model.ShareKindDisk, model.ShareAccessRead, false), true},
		{"fiche ancienne, accès refusé", guest, share(model.ShareKindDisk, model.ShareAccessDenied, false), false},
		{"fiche ancienne, accès non testé", guest, share(model.ShareKindDisk, "", false), false},
		{"fiche ancienne, canal IPC$", guest, share(model.ShareKindIPC, model.ShareAccessRead, false), false},
		{"sans scan", nil, share(model.ShareKindDisk, model.ShareAccessRead, false), false},
	}
	for _, c := range cases {
		if got := openShare(c.scan, c.sh); got != c.want {
			t.Errorf("%s : %v, attendu %v", c.name, got, c.want)
		}
	}
}
