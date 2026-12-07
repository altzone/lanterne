package classify

import (
	"testing"

	m "github.com/altzone/lanterne/internal/model"
)

func port(n int) m.Port { return m.Port{Number: n, Proto: "tcp"} }

func TestClassify(t *testing.T) {
	cases := []struct {
		name    string
		dev     m.Device
		typ     string
		minConf int
		os      string
		vendor  string
		display string
	}{
		{
			name: "iPhone à MAC privée",
			dev: m.Device{IP: "192.168.1.20", MAC: "DA:A1:19:5C:33:07", TTL: 64,
				Names: []m.NameRecord{{Source: "dns", Name: "iPhone-de-Marie.lan"}},
				Ports: []m.Port{port(62078)}},
			typ: m.TypePhone, minConf: 85, os: "iOS", display: "iPhone-de-Marie.lan",
		},
		{
			name: "Android à MAC privée sans autre indice",
			dev:  m.Device{IP: "192.168.1.21", MAC: "5E:11:22:33:44:55", TTL: 64},
			typ:  m.TypePhone, minConf: 25,
		},
		{
			name: "imprimante HP en Bonjour",
			dev: m.Device{IP: "192.168.1.30", MAC: "F4:39:09:11:22:33",
				MDNS: []m.MDNSService{
					{Instance: "HP LaserJet Pro M404dn", Type: "_ipp._tcp", Host: "NPI4A5B6C.local", TXT: map[string]string{"ty": "HP LaserJet Pro M404dn"}},
					{Type: "_pdl-datastream._tcp"},
				},
				Names: []m.NameRecord{{Source: "mdns", Name: "NPI4A5B6C.local"}},
				Ports: []m.Port{port(80), port(443), port(515), port(631), port(9100)}},
			typ: m.TypePrinter, minConf: 95, vendor: "HP", display: "NPI4A5B6C",
		},
		{
			name: "routeur MikroTik passerelle",
			dev: m.Device{IP: "192.168.88.1", MAC: "48:8F:5A:01:02:03", IsGateway: true, TTL: 64,
				Announcements: []m.VendorDiscovery{{Protocol: "mndp", Name: "gw-bureau", Model: "RB4011iGS+", Platform: "MikroTik", Version: "7.14"}},
				Names:         []m.NameRecord{{Source: "mndp", Name: "gw-bureau"}},
				Ports:         []m.Port{port(22), port(53), port(80), port(8291)}},
			typ: m.TypeRouter, minConf: 95, os: "RouterOS", vendor: "MikroTik", display: "gw-bureau",
		},
		{
			name: "switch MikroTik CRS vu en SNMP",
			dev: m.Device{IP: "192.168.88.2", MAC: "48:8F:5A:0A:0B:0C",
				SNMP:  &m.SNMPInfo{SysName: "sw-baie", SysDescr: "RouterOS CRS328-24P-4S+", BridgePorts: 28, IPForwarding: true},
				Names: []m.NameRecord{{Source: "snmp", Name: "sw-baie"}}},
			typ: m.TypeSwitch, minConf: 80, vendor: "MikroTik", display: "sw-baie",
		},
		{
			name: "NAS Synology",
			dev: m.Device{IP: "192.168.1.5", MAC: "00:11:32:AA:BB:CC",
				Names:   []m.NameRecord{{Source: "netbios", Name: "NAS-MAISON"}},
				NetBIOS: &m.NetBIOSInfo{Name: "NAS-MAISON", FileServer: true},
				Ports: []m.Port{port(22), port(80), port(445), port(5000), port(5001),
					{Number: 5001, Proto: "tcp", HTTP: &m.HTTPInfo{Title: "Synology DiskStation - NAS-MAISON"}}}},
			typ: m.TypeNAS, minConf: 95, os: "DSM", vendor: "Synology", display: "NAS-MAISON",
		},
		{
			name: "poste Windows",
			dev: m.Device{IP: "192.168.1.50", MAC: "A4:BB:6D:11:22:33", TTL: 128,
				Names:   []m.NameRecord{{Source: "netbios", Name: "DESKTOP-7K2QH1P"}},
				NetBIOS: &m.NetBIOSInfo{Name: "DESKTOP-7K2QH1P", Workgroup: "WORKGROUP", FileServer: true},
				Ports:   []m.Port{port(135), port(139), {Number: 445, Proto: "tcp", Extra: map[string]string{"ntlm.osBuild": "10.0.22631"}}}},
			typ: m.TypeComputer, minConf: 90, os: "Windows 11", vendor: "Dell",
		},
		{
			name: "contrôleur de domaine",
			dev: m.Device{IP: "10.0.0.10", TTL: 128,
				NetBIOS: &m.NetBIOSInfo{Name: "SRV-AD01", DomainController: true},
				Names:   []m.NameRecord{{Source: "netbios", Name: "SRV-AD01"}},
				Ports:   []m.Port{port(53), port(88), port(135), port(389), port(445), port(636), port(3389)}},
			typ: m.TypeServer, minConf: 95,
		},
		{
			name: "caméra Hikvision",
			dev: m.Device{IP: "192.168.1.64", MAC: "C0:56:E3:11:22:33",
				Ports: []m.Port{port(80), port(554), port(8000)}},
			typ: m.TypeCamera, minConf: 90, vendor: "Hikvision",
		},
		{
			name: "enceinte Sonos",
			dev: m.Device{IP: "192.168.1.70", MAC: "48:A6:B8:11:22:33",
				UPnP: []m.UPnPDevice{{DeviceType: "urn:schemas-upnp-org:device:ZonePlayer:1", Manufacturer: "Sonos, Inc.", ModelName: "Sonos One", FriendlyName: "Salon"}}},
			typ: m.TypeSpeaker, minConf: 95, vendor: "Sonos",
		},
		{
			name: "Chromecast",
			dev: m.Device{IP: "192.168.1.80", MAC: "F4:F5:D8:11:22:33",
				MDNS:  []m.MDNSService{{Instance: "Chromecast-abc", Type: "_googlecast._tcp", TXT: map[string]string{"md": "Chromecast Ultra", "fn": "TV Salon"}}},
				Ports: []m.Port{port(8008), port(8009)}},
			typ: m.TypeTV, minConf: 90, vendor: "Google",
		},
		{
			name: "hyperviseur Proxmox",
			dev: m.Device{IP: "10.0.0.2", MAC: "3C:EC:EF:11:22:33",
				Ports: []m.Port{port(22), {Number: 8006, Proto: "tcp", HTTP: &m.HTTPInfo{Title: "pve1 - Proxmox Virtual Environment"}}}},
			typ: m.TypeHypervisor, minConf: 90, os: "Proxmox VE",
		},
		{
			name: "VM sans rôle connu",
			dev:  m.Device{IP: "10.0.0.50", MAC: "00:50:56:AA:BB:CC", TTL: 64},
			typ:  m.TypeVM, minConf: 40,
		},
		{
			name: "onduleur APC en SNMP",
			dev: m.Device{IP: "10.0.0.60", MAC: "00:C0:B7:11:22:33",
				SNMP: &m.SNMPInfo{SysDescr: "APC Web/SNMP Management Card", UPS: &m.UPSInfo{ChargePercent: 100}}},
			typ: m.TypeUPS, minConf: 95,
		},
		{
			// Aucun nom, aucun port : seul le constructeur de la carte parle.
			name: "prise Meross muette",
			dev:  m.Device{IP: "192.168.1.61", MAC: "48:E1:E9:12:34:56", TTL: 64},
			typ:  m.TypeIoT, minConf: 70, vendor: "Meross",
		},
		{
			name: "prise Meross au nom d'hôte sans intérêt",
			dev: m.Device{IP: "192.168.1.62", MAC: "C4:E7:AE:12:34:56", TTL: 64,
				Names: []m.NameRecord{{Source: "dns", Name: "host-62.lan"}}, Ports: []m.Port{port(80)}},
			typ: m.TypeIoT, minConf: 70, vendor: "Meross",
		},
		{
			name: "module Espressif muet",
			dev:  m.Device{IP: "192.168.1.63", MAC: "24:6F:28:12:34:56", TTL: 255},
			typ:  m.TypeIoT, minConf: 70, vendor: "Espressif",
		},
		{
			name: "accessoire HomeKit : prise",
			dev: m.Device{IP: "192.168.1.64", MAC: "DA:22:33:44:55:66",
				MDNS: []m.MDNSService{{Type: "_hap._tcp", TXT: map[string]string{"ci": "7", "md": "Smart Plug"}}}},
			typ: m.TypeIoT, minConf: 85,
		},
		{
			name: "caméra reconnue à sa bannière (Recog)",
			dev: m.Device{IP: "192.168.1.65", TTL: 64,
				Ports: []m.Port{{Number: 80, Proto: "tcp", Service: "http", HTTP: &m.HTTPInfo{Server: "Netwave IP Camera"}}}},
			typ: m.TypeCamera, minConf: 60,
		},
		{
			// Une marque présente dans plusieurs familles ne suffit pas seule.
			name: "Samsung muet",
			dev:  m.Device{IP: "192.168.1.66", MAC: "00:12:FB:12:34:56", TTL: 64},
			typ:  m.TypeUnknown,
		},
		{
			name: "hôte muet",
			dev:  m.Device{IP: "10.0.0.99", TTL: 64},
			typ:  m.TypeUnknown,
		},
		{
			name: "type imposé par l'utilisateur",
			dev:  m.Device{IP: "10.0.0.98", Meta: &m.DeviceMeta{TypeOverride: m.TypeCamera, CustomName: "Portail"}},
			typ:  m.TypeCamera, minConf: 100, display: "Portail",
		},
	}
	for _, c := range cases {
		d := c.dev
		Apply(&d)
		if d.Type != c.typ {
			t.Errorf("%s: type = %s (%d%%, %v), attendu %s", c.name, d.Type, d.TypeConfidence, d.TypeReasons, c.typ)
			continue
		}
		if d.TypeConfidence < c.minConf {
			t.Errorf("%s: confiance = %d, attendu >= %d (%v)", c.name, d.TypeConfidence, c.minConf, d.TypeReasons)
		}
		if c.os != "" && d.OS != c.os {
			t.Errorf("%s: OS = %q, attendu %q", c.name, d.OS, c.os)
		}
		if c.vendor != "" && d.Vendor != c.vendor {
			t.Errorf("%s: constructeur = %q, attendu %q", c.name, d.Vendor, c.vendor)
		}
		if c.display != "" && d.Name != c.display {
			t.Errorf("%s: nom = %q, attendu %q", c.name, d.Name, c.display)
		}
	}
}

// Apply doit être idempotent : l'appeler deux fois ne change rien.
func TestApplyIdempotent(t *testing.T) {
	d := m.Device{IP: "192.168.1.20", MAC: "DA:A1:19:5C:33:07",
		Names: []m.NameRecord{{Source: "dns", Name: "Galaxy-S23.lan"}}}
	Apply(&d)
	t1, c1, n := d.Type, d.TypeConfidence, len(d.TypeReasons)
	Apply(&d)
	if d.Type != t1 || d.TypeConfidence != c1 || len(d.TypeReasons) != n {
		t.Errorf("non idempotent : %s/%d puis %s/%d", t1, c1, d.Type, d.TypeConfidence)
	}
	if d.Type != m.TypePhone || d.OS != "Android" {
		t.Errorf("Galaxy : %s / %s", d.Type, d.OS)
	}
	if d.MACInfo == nil || d.MACInfo.Kind != m.MACRandom {
		t.Errorf("MAC privée non reconnue : %+v", d.MACInfo)
	}
}

// AirPlay est vendu sous licence : l'annoncer ne fait pas d'un téléviseur LG
// un appareil sous tvOS. Un vrai Apple TV, lui, le reste.
func TestAirPlayLicensee(t *testing.T) {
	lg := m.Device{IP: "192.168.1.40", MAC: "64:95:6C:2B:D4:8E",
		Names: []m.NameRecord{{Source: "dns", Name: "LGwebOSTV.lan"}},
		MDNS:  []m.MDNSService{{Instance: "[LG] webOS TV OLED55C3", Type: "_airplay._tcp", TXT: map[string]string{"manufacturer": "LG", "model": "OLED55C36LC"}}}}
	Apply(&lg)
	if lg.Type != m.TypeTV || lg.OS == "tvOS" {
		t.Errorf("téléviseur LG : %s / OS %q (%v)", lg.Type, lg.OS, lg.TypeReasons)
	}
	atv := m.Device{IP: "192.168.1.41", MAC: "F0:18:98:4C:B1:7A",
		MDNS: []m.MDNSService{{Instance: "Salon", Type: "_airplay._tcp", TXT: map[string]string{"model": "AppleTV6,2"}}}}
	Apply(&atv)
	if atv.Type != m.TypeTV || atv.OS != "tvOS" {
		t.Errorf("Apple TV : %s / OS %q (%v)", atv.Type, atv.OS, atv.TypeReasons)
	}
}
