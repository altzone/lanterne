package shares

import (
	"testing"

	"github.com/altzone/lanterne/internal/model"
)

func TestFromMDNS(t *testing.T) {
	services := []model.MDNSService{
		{Instance: "Time Capsule de Léa", Type: "_adisk._tcp.local.", Host: "capsule.local.", Port: 9, TXT: map[string]string{
			"sys": "waMA=00:11:22:33:44:55,adVF=0x1000",
			"dk0": "adVN=Données,adVF=0x82,adVU=4A6B0A6C-4F43-3A9C-A5F1-3C0E5F1B6C11",
			"dk1": "adVF=0x81,adVN=Archives 2019",
			"dk2": "adVN=Partage simple,adVF=0x1",
		}},
		// Type sans « .local. », clés et champs en casse variable.
		{Instance: "nas", Type: "_ADisk._TCP", TXT: map[string]string{
			"DK0": "ADVN=Sauvegarde NAS,ADVF=0X83",
			"Dk5": "advn=Vrac\\, divers,advf=0x02",
			"dk3": "adVN=Sans drapeau",
		}},
		// Annonce redondante du même volume par une autre instance.
		{Instance: "capsule (2)", Type: "_adisk._tcp.local", TXT: map[string]string{
			"dk0": "adVN=données,adVF=0x82",
		}},
		// Entrées à ignorer.
		{Instance: "smb", Type: "_smb._tcp.local.", TXT: map[string]string{"dk0": "adVN=Intrus,adVF=0x82"}},
		{Instance: "vide", Type: "_adisk._tcp.local.", TXT: map[string]string{
			"dk0":   "adVF=0x82",
			"dk1":   "",
			"dkx":   "adVN=Clé invalide",
			"dk-1":  "adVN=Clé négative",
			"model": "adVN=Autre clé",
		}},
		{Instance: "nul", Type: "_adisk._tcp.local."},
	}
	got := FromMDNS(services)
	want := []model.Share{
		{Protocol: "adisk", Name: "Archives 2019", Kind: "timemachine"},
		{Protocol: "adisk", Name: "Données", Kind: "timemachine"},
		{Protocol: "adisk", Name: "Partage simple", Kind: "disk"},
		{Protocol: "adisk", Name: "Sans drapeau", Kind: "disk"},
		{Protocol: "adisk", Name: "Sauvegarde NAS", Kind: "timemachine"},
		{Protocol: "adisk", Name: "Vrac, divers", Kind: "disk"},
	}
	if len(got) != len(want) {
		t.Fatalf("%d partages ; attendu %d : %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("partage %d = %+v ; attendu %+v", i, got[i], want[i])
		}
	}

	if out := FromMDNS(nil); out != nil {
		t.Errorf("FromMDNS(nil) = %+v", out)
	}
	if out := FromMDNS(services[3:]); out != nil {
		t.Errorf("services sans volume : %+v", out)
	}
}

func TestIsADisk(t *testing.T) {
	for typ, want := range map[string]bool{
		"_adisk._tcp":                     true,
		"_adisk._tcp.":                    true,
		"_adisk._tcp.local":               true,
		"_adisk._tcp.local.":              true,
		" _ADISK._TCP.LOCAL. ":            true,
		"Time Capsule._adisk._tcp.local.": true,
		"_afpovertcp._tcp.local.":         false,
		"_adisk._udp.local.":              false,
		"_xadisk._tcp.local.":             false,
		"":                                false,
	} {
		if got := isADisk(typ); got != want {
			t.Errorf("isADisk(%q) = %v", typ, got)
		}
	}
}

func TestParseADiskVolume(t *testing.T) {
	cases := []struct {
		value string
		name  string
		flags uint64
	}{
		{"adVN=Time Machine,adVF=0x82", "Time Machine", 0x82},
		{"adVF=0x80,adVN=TM", "TM", 0x80},
		{"adVN=Plein,adVF=130", "Plein", 130},
		{"adVN=Hexa nu,adVF=a2", "Hexa nu", 0xa2},
		{"adVN=A\\,B\\\\C,adVF=0x1", `A,B\C`, 1},
		{"adVN=Sans drapeau", "Sans drapeau", 0},
		{"adVN=Mauvais drapeau,adVF=zz", "Mauvais drapeau", 0},
		{"adVF=0x82", "", 0x82},
		{"n'importe quoi", "", 0},
		{"", "", 0},
	}
	for _, c := range cases {
		name, flags := parseADiskVolume(c.value)
		if name != c.name || flags != c.flags {
			t.Errorf("parseADiskVolume(%q) = %q, %#x", c.value, name, flags)
		}
	}
}
