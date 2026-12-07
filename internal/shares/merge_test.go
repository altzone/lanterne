package shares

import (
	"reflect"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

func TestMergeNil(t *testing.T) {
	if Merge(nil, nil) != nil {
		t.Error("Merge(nil, nil) non nul")
	}
	dst := &model.ShareScan{Auth: "guest"}
	if Merge(dst, nil) != dst {
		t.Error("Merge(dst, nil) ne rend pas dst")
	}
	src := &model.ShareScan{Auth: "guest", Shares: []model.Share{{Protocol: "smb", Name: "a", Kind: "disk"}}, Errors: []string{"smb: timeout"}}
	out := Merge(nil, src)
	if out == src || !reflect.DeepEqual(out, src) {
		t.Fatalf("Merge(nil, src) = %+v ; attendu une copie de src", out)
	}
	// La copie est indépendante de la source.
	out.Shares[0].Name = "modifié"
	out.Errors[0] = "modifié"
	if src.Shares[0].Name != "a" || src.Errors[0] != "smb: timeout" {
		t.Error("la source a été modifiée")
	}
}

func TestMerge(t *testing.T) {
	t1 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)

	smb := &model.ShareScan{
		Shares: []model.Share{
			{Protocol: "smb", Name: "Public", Kind: "disk", Comment: "Dossier commun", Access: "read"},
			{Protocol: "smb", Name: "Sauvegarde", Kind: "disk"},
			{Protocol: "smb", Name: "IPC$", Kind: "ipc", Hidden: true},
		},
		Auth: "account", User: `MAISON\alice`, Server: "NAS",
		Errors:      []string{"smb: timeout"},
		CollectedAt: t2,
	}
	afp := &model.ShareScan{
		Shares: []model.Share{
			{Protocol: "afp", Name: "Public", Kind: "disk"},
			{Protocol: "afp", Name: "Time Machine", Kind: "disk"},
		},
		Auth: "guest", Server: "NAS du salon", Machine: "Netatalk3.1.12",
		Errors:      []string{"afp: login_refused", "smb: timeout"},
		CollectedAt: t1,
	}
	announced := &model.ShareScan{
		Shares: []model.Share{
			{Protocol: "adisk", Name: "Time Machine", Kind: "timemachine"},
		},
		Auth:        "announced",
		CollectedAt: t1,
	}
	again := &model.ShareScan{
		Shares: []model.Share{
			{Protocol: "SMB", Name: "public", Kind: "disk"},
			{Protocol: "smb", Name: "SAUVEGARDE", Kind: "disk", Comment: "Copies du soir", Access: "denied"},
			{Protocol: "smb", Name: "Nouveau", Kind: "disk"},
		},
		Auth: "guest", Server: "AUTRE",
		Errors: []string{"smb: access_denied"},
	}

	out := Merge(nil, announced)
	out = Merge(out, smb)
	out = Merge(out, afp)
	out = Merge(out, again)

	want := []model.Share{
		{Protocol: "smb", Name: "Nouveau", Kind: "disk"},
		{Protocol: "smb", Name: "Public", Kind: "disk", Comment: "Dossier commun", Access: "read"},
		{Protocol: "smb", Name: "SAUVEGARDE", Kind: "disk", Comment: "Copies du soir", Access: "denied"},
		{Protocol: "smb", Name: "IPC$", Kind: "ipc", Hidden: true},
		{Protocol: "afp", Name: "Public", Kind: "disk"},
		{Protocol: "afp", Name: "Time Machine", Kind: "disk"},
		{Protocol: "adisk", Name: "Time Machine", Kind: "timemachine"},
	}
	if !reflect.DeepEqual(out.Shares, want) {
		t.Errorf("partages =\n%+v\nattendu\n%+v", out.Shares, want)
	}
	// « announced » cède devant la première authentification réelle, qui reste.
	if out.Auth != "account" || out.User != `MAISON\alice` {
		t.Errorf("auth = %q, user = %q", out.Auth, out.User)
	}
	if out.Server != "NAS" || out.Machine != "Netatalk3.1.12" {
		t.Errorf("serveur = %q, machine = %q", out.Server, out.Machine)
	}
	if !reflect.DeepEqual(out.Errors, []string{"smb: timeout", "afp: login_refused", "smb: access_denied"}) {
		t.Errorf("erreurs = %v", out.Errors)
	}
	if !out.CollectedAt.Equal(t2) {
		t.Errorf("date = %v", out.CollectedAt)
	}
	// Les sources ne sont pas modifiées.
	if len(smb.Shares) != 3 || smb.Shares[1].Comment != "" || len(afp.Errors) != 2 || announced.Auth != "announced" || len(announced.Shares) != 1 {
		t.Error("une source a été modifiée")
	}
}

func TestMergeAuth(t *testing.T) {
	cases := []struct {
		dstAuth, dstUser, srcAuth, srcUser string
		wantAuth, wantUser                 string
	}{
		{"", "", "announced", "", "announced", ""},
		{"announced", "", "guest", "", "guest", ""},
		{"announced", "", "account", "bob", "account", "bob"},
		{"guest", "", "account", "bob", "guest", ""},
		{"account", "bob", "session", `PC\eve`, "account", "bob"},
		{"account", "bob", "announced", "", "account", "bob"},
		{"", "", "", "", "", ""},
		{"announced", "", "", "", "announced", ""},
	}
	for _, c := range cases {
		out := Merge(&model.ShareScan{Auth: c.dstAuth, User: c.dstUser}, &model.ShareScan{Auth: c.srcAuth, User: c.srcUser})
		if out.Auth != c.wantAuth || out.User != c.wantUser {
			t.Errorf("%q/%q + %q/%q = %q/%q", c.dstAuth, c.dstUser, c.srcAuth, c.srcUser, out.Auth, out.User)
		}
	}
}

func TestMergeShare(t *testing.T) {
	bare := model.Share{Protocol: "smb", Name: "Films", Kind: "disk"}
	commented := model.Share{Protocol: "smb", Name: "films", Kind: "disk", Comment: "Vidéothèque"}
	tested := model.Share{Protocol: "smb", Name: "FILMS", Kind: "disk", Access: "read", Hidden: true}

	if got := mergeShare(bare, commented); got != commented {
		t.Errorf("commentaire : %+v", got)
	}
	if got := mergeShare(commented, bare); got != commented {
		t.Errorf("commentaire (inverse) : %+v", got)
	}
	// L'accès testé prime ; le commentaire de l'autre comble le vide.
	want := model.Share{Protocol: "smb", Name: "FILMS", Kind: "disk", Comment: "Vidéothèque", Access: "read", Hidden: true}
	if got := mergeShare(commented, tested); got != want {
		t.Errorf("accès : %+v", got)
	}
	if got := mergeShare(tested, commented); got != want {
		t.Errorf("accès (inverse) : %+v", got)
	}
	// À richesse égale, la première description reste.
	if got := mergeShare(bare, model.Share{Protocol: "smb", Name: "FILMS", Kind: "disk"}); got != bare {
		t.Errorf("égalité : %+v", got)
	}
	// Un disque annoncé comme Time Machine le devient.
	tm := mergeShare(model.Share{Protocol: "adisk", Name: "TM", Kind: "disk"}, model.Share{Protocol: "adisk", Name: "TM", Kind: "timemachine"})
	if tm.Kind != model.ShareKindTimeMachine {
		t.Errorf("genre : %+v", tm)
	}
}

func TestCleanText(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"simple", 10, "simple"},
		{"  bords  ", 10, "bords"},
		{"a\x00b\x07c\x1b[31m", 10, "abc[31m"},
		{"ligne 1\r\n\tligne 2", 40, "ligne 1 ligne 2"},
		{"é è", 10, "é è"},
		{"abcdefghij", 4, "abcd"},
		{"ab cd", 3, "ab"},
		{"ab cd", 4, "ab c"},
		{"�​vu", 10, "vu"},
		{"", 5, ""},
		{"abc", 0, ""},
	}
	for _, c := range cases {
		if got := cleanText(c.in, c.max); got != c.want {
			t.Errorf("cleanText(%q, %d) = %q ; attendu %q", c.in, c.max, got, c.want)
		}
	}
}
