package oui

import (
	"strings"
	"testing"

	"github.com/altzone/lanterne/internal/model"
)

func TestAnalyze(t *testing.T) {
	cases := []struct {
		mac     string
		kind    string
		virtual string
		vendor  string // sous-chaîne attendue du nom court ("" = non vérifié)
	}{
		{"B8:27:EB:12:34:56", model.MACUniversal, "", "Raspberry Pi"},
		{"00:50:56:AA:BB:CC", model.MACVirtual, "VMware", ""},
		{"00-15-5d-01-02-03", model.MACVirtual, "Hyper-V", ""},
		{"52:54:00:12:34:56", model.MACVirtual, "QEMU/KVM", ""},
		{"02:42:ac:11:00:02", model.MACVirtual, "Docker", ""},
		{"bc:24:11:00:00:01", model.MACVirtual, "Proxmox", ""},
		{"DA:A1:19:5C:33:07", model.MACRandom, "", ""}, // adresse privée type iOS/Android
		{"00:00:5E:00:01:0A", model.MACSpecial, "", ""},
		{"01:00:5E:00:00:FB", model.MACSpecial, "", ""},
	}
	for _, c := range cases {
		info := Analyze(c.mac)
		if info == nil {
			t.Fatalf("%s: nil", c.mac)
		}
		if info.Kind != c.kind {
			t.Errorf("%s: kind = %q, attendu %q", c.mac, info.Kind, c.kind)
		}
		if info.Virtual != c.virtual {
			t.Errorf("%s: virtual = %q, attendu %q", c.mac, info.Virtual, c.virtual)
		}
		if c.vendor != "" && ShortName(info.Vendor) != c.vendor {
			t.Errorf("%s: vendor = %q (%q), attendu %q", c.mac, ShortName(info.Vendor), info.Vendor, c.vendor)
		}
	}
	if Analyze("00:00:00:00:00:00") != nil || Analyze("zz") != nil || Analyze("ff:ff:ff:ff:ff:ff") != nil {
		t.Error("les adresses invalides doivent donner nil")
	}
}

func TestNormalizeAndLookup(t *testing.T) {
	if got := Normalize("b827eb123456"); got != "B8:27:EB:12:34:56" {
		t.Errorf("Normalize = %q", got)
	}
	if got := Normalize("b8-27-eb-12-34-56"); got != "B8:27:EB:12:34:56" {
		t.Errorf("Normalize = %q", got)
	}
	if Count() < 40000 {
		t.Errorf("base trop petite : %d", Count())
	}
	for mac, want := range map[string]string{
		"F0:D1:A9:00:00:01": "Apple",
		"00:1C:42:00:00:01": "Parallels",
		"3C:5A:B4:00:00:01": "Google",
	} {
		if got := ShortName(Lookup(mac)); got != want {
			t.Errorf("%s: %q, attendu %q", mac, got, want)
		}
	}
}

func TestShortName(t *testing.T) {
	for in, want := range map[string]string{
		"Samsung Electronics Co.,Ltd":                    "Samsung",
		"HUAWEI TECHNOLOGIES CO.,LTD":                    "Huawei",
		"Beijing Xiaomi Mobile Software Co., Ltd":        "Xiaomi",
		"Hangzhou Hikvision Digital Technology Co.,Ltd.": "Hikvision",
		"Routerboard.com":                                "MikroTik",
		"Aruba, a Hewlett Packard Enterprise Company":    "HPE",
		"XEROX CORPORATION":                              "Xerox",
		"Acme Widgets GmbH":                              "Acme Widgets",
		"":                                               "",
	} {
		if got := ShortName(in); got != want {
			t.Errorf("ShortName(%q) = %q, attendu %q", in, got, want)
		}
	}
}

func TestVirtualRouter(t *testing.T) {
	cases := []struct {
		mac   string
		proto string
		group int
	}{
		{"00:00:5E:00:01:0A", "VRRP", 10},
		{"00:00:5e:00:01:ff", "VRRP", 255},
		{"00:00:5E:00:02:03", "VRRP IPv6", 3},
		{"00:00:0C:07:AC:00", "HSRP", 0},
		{"00:00:0C:07:AC:2A", "HSRP", 42},
		{"00:00:0C:9F:F1:2C", "HSRP v2", 300},
		{"00:05:73:A0:00:07", "HSRP IPv6", 7},
		{"00:07:B4:00:05:01", "GLBP", 5},
		{"00:07:B4:01:02:03", "GLBP", 258},
	}
	for _, c := range cases {
		proto, group, ok := VirtualRouter(c.mac)
		if !ok || proto != c.proto || group != c.group {
			t.Errorf("%s : %q groupe %d (%v), attendu %q groupe %d", c.mac, proto, group, ok, c.proto, c.group)
		}
		info := Analyze(c.mac)
		if info == nil || info.Kind != model.MACSpecial || info.Redundancy != c.proto || info.Group == nil || *info.Group != c.group {
			t.Errorf("%s : Analyze = %+v", c.mac, info)
		}
	}
	// Adresses voisines qui ne sont pas des routeurs virtuels.
	for _, mac := range []string{"00:00:0C:12:34:56", "00:00:0C:9F:E0:01", "00:07:B4:10:00:01", "00:A0:C9:00:11:22", "B8:27:EB:12:34:56"} {
		if proto, _, ok := VirtualRouter(mac); ok {
			t.Errorf("%s reconnu à tort comme %s", mac, proto)
		}
	}
	if info := Analyze("00:00:5E:00:01:0A"); !strings.Contains(info.Note, "CARP") || !strings.Contains(info.Note, "groupe 10") {
		t.Errorf("remarque VRRP : %q", info.Note)
	}
}
