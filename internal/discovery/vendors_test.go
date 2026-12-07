package discovery

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

func tlv16Bytes(typ uint16, val []byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, typ)
	out = binary.BigEndian.AppendUint16(out, uint16(len(val)))
	return append(out, val...)
}

func mndpPacket() []byte {
	pkt := []byte{0x00, 0x00, 0x00, 0x2a}
	pkt = append(pkt, tlv16Bytes(mndpMAC, []byte{0x48, 0x8f, 0x5a, 0x01, 0x02, 0x03})...)
	pkt = append(pkt, tlv16Bytes(mndpIdentity, []byte("routeur-bureau"))...)
	pkt = append(pkt, tlv16Bytes(mndpVersion, []byte("7.14.2 (stable)"))...)
	pkt = append(pkt, tlv16Bytes(mndpPlatform, []byte("MikroTik"))...)
	pkt = append(pkt, tlv16Bytes(mndpUptime, []byte{0x10, 0x0e, 0x00, 0x00})...) // 3600 s, petit-boutiste
	pkt = append(pkt, tlv16Bytes(mndpSoftwareID, []byte("ABCD-1234"))...)
	pkt = append(pkt, tlv16Bytes(mndpBoard, []byte("RB750Gr3"))...)
	pkt = append(pkt, tlv16Bytes(mndpInterface, []byte("bridge/ether2"))...)
	pkt = append(pkt, tlv16Bytes(mndpIPv4, []byte{192, 168, 88, 1})...)
	return pkt
}

func TestMNDP(t *testing.T) {
	f, ok := parseMNDP(mndpPacket(), net.IPv4(192, 168, 88, 1), "Ethernet")
	if !ok {
		t.Fatal("annonce non reconnue")
	}
	if f.IP != "192.168.88.1" || f.MAC != "48:8F:5A:01:02:03" || f.Protocol != "mndp" {
		t.Errorf("observation incorrecte : %+v", f)
	}
	d := (&collector{fs: []Finding{f, f}}).device("")
	if len(d.Announcements) != 1 {
		t.Fatalf("une annonce attendue (idempotence) : %+v", d.Announcements)
	}
	a := d.Announcements[0]
	if a.Name != "routeur-bureau" || a.Model != "RB750Gr3" || a.Version != "7.14.2 (stable)" || a.Platform != "MikroTik" ||
		a.Fields["uptime"] != "3600" || a.Fields["interface"] != "bridge/ether2" || a.Fields["softwareId"] != "ABCD-1234" {
		t.Errorf("annonce incorrecte : %+v", a)
	}
	if d.Vendor != "MikroTik" || d.OS != "RouterOS" || d.Model != "RB750Gr3" || d.Firmware != "7.14.2 (stable)" || d.MAC != f.MAC {
		t.Errorf("fiche incorrecte : %+v", d)
	}
	if !hasName(d, "mndp", "routeur-bureau") || !hasSource(d, "mndp") {
		t.Errorf("nom ou source absents")
	}
	if f.Neighbor == nil || f.Neighbor.LocalPort != "Ethernet" || f.Neighbor.PortID != "bridge/ether2" || f.Neighbor.Source != "udp" {
		t.Errorf("voisin incorrect : %+v", f.Neighbor)
	}
	if len(d.Neighbors) != 0 {
		t.Errorf("le voisin ne doit pas être rangé dans la fiche de l'émetteur")
	}
	self := (&collector{}).device("")
	f.ApplyLocal(self)
	f.ApplyLocal(self)
	if len(self.Neighbors) != 1 || self.Neighbors[0].SysName != "routeur-bureau" {
		t.Errorf("ApplyLocal : %+v", self.Neighbors)
	}
	// Équipement sans adresse sur le lien : source 0.0.0.0, pas de TLV IPv4.
	f2, ok := parseMNDP(mndpPacket()[:len(mndpPacket())-8], net.IPv4zero, "")
	if !ok || f2.IP != "" || f2.MAC == "" {
		t.Errorf("annonce sans IP : %+v %v", f2, ok)
	}
	if _, ok := parseMNDP([]byte{0, 0, 0, 0}, net.IPv4(1, 2, 3, 4), ""); ok {
		t.Error("la requête de quatre octets ne doit pas produire d'observation")
	}
	if got := mndpOS("CSS326-24G-2S+", "2.13"); got != "SwOS" {
		t.Errorf("mndpOS = %q", got)
	}
}

func TestMNDPDiscover(t *testing.T) {
	quiet(t)
	dstOverride["mndp"] = []*net.UDPAddr{fakeUDP(t, func(req []byte) [][]byte {
		if len(req) != 4 {
			return nil
		}
		return [][]byte{mndpPacket()}
	})}
	c := runProto(t, testOptions(t, "mndp"))
	fs := c.all()
	if len(fs) != 1 {
		t.Fatalf("une observation attendue malgré les relances, obtenu %d", len(fs))
	}
	if fs[0].IP != "127.0.0.1" || !strings.Contains(fs[0].Summary, "routeur-bureau") {
		t.Errorf("observation incorrecte : %+v", fs[0])
	}
}

func ubntTLV(typ byte, val []byte) []byte {
	out := []byte{typ}
	out = binary.BigEndian.AppendUint16(out, uint16(len(val)))
	return append(out, val...)
}

func ubntPacket(version byte) []byte {
	var body []byte
	body = append(body, ubntTLV(0x02, []byte{0x78, 0x8a, 0x20, 0x0a, 0x0b, 0x0c, 192, 168, 1, 20})...)
	body = append(body, ubntTLV(0x01, []byte{0x78, 0x8a, 0x20, 0x0a, 0x0b, 0x0c})...)
	body = append(body, ubntTLV(0x0a, []byte{0, 0, 0x0e, 0x10})...)
	body = append(body, ubntTLV(0x0b, []byte("AP-Salon"))...)
	body = append(body, ubntTLV(0x0c, []byte("U7PG2"))...)
	body = append(body, ubntTLV(0x03, []byte("BZ.qca956x.v4.3.20.11298.200704.1347"))...)
	body = append(body, ubntTLV(0x0d, []byte("Maison"))...)
	if version == 2 {
		body = append(body, ubntTLV(0x15, []byte("UAP-AC-Pro-Gen2"))...)
		body = append(body, ubntTLV(0x16, []byte("4.3.20.11298"))...)
	} else {
		body = append(body, ubntTLV(0x14, []byte("UniFi AP-AC-Pro"))...)
	}
	pkt := []byte{version, 0x00}
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(len(body)))
	return append(pkt, body...)
}

func TestUBNT(t *testing.T) {
	f, ok := parseUBNT(ubntPacket(1), net.IPv4(192, 168, 1, 20), "Wi-Fi")
	if !ok || f.IP != "192.168.1.20" || f.MAC != "78:8A:20:0A:0B:0C" {
		t.Fatalf("réponse v1 : %+v %v", f, ok)
	}
	d := (&collector{fs: []Finding{f}}).device("")
	a := d.Announcements[0]
	if a.Name != "AP-Salon" || a.Model != "UniFi AP-AC-Pro" || a.Fields["platform"] != "U7PG2" || a.Fields["essid"] != "Maison" || a.Fields["uptime"] != "3600" {
		t.Errorf("annonce v1 incorrecte : %+v", a)
	}
	if d.Vendor != "Ubiquiti" || d.Model != "UniFi AP-AC-Pro" || !hasName(d, "ubnt", "AP-Salon") {
		t.Errorf("fiche incorrecte : %+v", d)
	}
	f2, ok := parseUBNT(ubntPacket(2), net.IPv4(192, 168, 1, 20), "")
	if !ok {
		t.Fatal("annonce v2 non reconnue")
	}
	d2 := (&collector{fs: []Finding{f2}}).device("")
	if d2.Announcements[0].Model != "UAP-AC-Pro-Gen2" || d2.Announcements[0].Version != "4.3.20.11298" || d2.Firmware != "4.3.20.11298" {
		t.Errorf("annonce v2 incorrecte : %+v", d2.Announcements[0])
	}
	if _, ok := parseUBNT([]byte{0x01, 0x00, 0x00, 0x00}, net.IPv4(1, 2, 3, 4), ""); ok {
		t.Error("la requête ne doit pas produire d'observation")
	}
}

func TestSADP(t *testing.T) {
	xml := `<?xml version="1.0" encoding="UTF-8"?><ProbeMatch><Uuid>X</Uuid><Types>inquiry</Types>
<DeviceType>131622</DeviceType><DeviceDescription>DS-2CD2143G0-I</DeviceDescription><DeviceSN>DS-2CD2143G0-I20190101AAWRC12345678</DeviceSN>
<CommandPort>8000</CommandPort><HttpPort>80</HttpPort><MAC>c0-56-e3-aa-bb-cc</MAC><IPv4Address>192.168.1.64</IPv4Address>
<IPv4SubnetMask>255.255.255.0</IPv4SubnetMask><IPv4Gateway>192.168.1.1</IPv4Gateway><DHCP>false</DHCP>
<SoftwareVersion>V5.6.3build 190923</SoftwareVersion><Activated>true</Activated></ProbeMatch>`
	// La caméra répond depuis une adresse hors sous-réseau : l'adresse annoncée fait foi.
	f, ok := parseSADP([]byte(xml), net.IPv4(10, 9, 8, 7))
	if !ok || f.IP != "192.168.1.64" || f.MAC != "C0:56:E3:AA:BB:CC" {
		t.Fatalf("réponse SADP : %+v %v", f, ok)
	}
	d := (&collector{fs: []Finding{f}}).device("")
	if d.Vendor != "Hikvision" || d.Model != "DS-2CD2143G0-I" || d.Firmware != "V5.6.3build 190923" || !strings.HasSuffix(d.Serial, "12345678") {
		t.Errorf("fiche incorrecte : %+v", d)
	}
	if a := d.Announcements[0]; a.Fields["httpPort"] != "80" || a.Fields["activated"] != "true" || a.Fields["gateway"] != "192.168.1.1" {
		t.Errorf("champs incorrects : %+v", a.Fields)
	}
	if _, ok := parseSADP([]byte(`<Probe><Uuid>X</Uuid><Types>inquiry</Types></Probe>`), net.IPv4(1, 2, 3, 4)); ok {
		t.Error("notre propre sonde ne doit pas produire d'observation")
	}
}

func TestDahua(t *testing.T) {
	body := `{"mac":"3c:ef:8c:11:22:33","method":"client.notifyDevInfo","params":{"deviceInfo":{"DeviceClass":"IPC","DeviceType":"IPC-HDW2431T-AS","HttpPort":80,
"IPv4Address":{"DefaultGateway":"192.168.1.1","DhcpEnable":false,"IPAddress":"192.168.1.108","SubnetMask":"255.255.255.0"},
"MachineName":"Entree","Port":37777,"SerialNo":"6J0ABC123","Vendor":"Dahua","Version":"2.800.0000000.16.R"}}}`
	f, ok := parseDahua(dahuaPacket([]byte(body)), net.IPv4(192, 168, 1, 108))
	if !ok || f.IP != "192.168.1.108" || f.MAC != "3C:EF:8C:11:22:33" {
		t.Fatalf("réponse Dahua : %+v %v", f, ok)
	}
	d := (&collector{fs: []Finding{f}}).device("")
	if d.Vendor != "Dahua" || d.Model != "IPC-HDW2431T-AS" || d.Serial != "6J0ABC123" || !hasName(d, "dahua", "Entree") {
		t.Errorf("fiche incorrecte : %+v", d)
	}
	if a := d.Announcements[0]; a.Fields["httpPort"] != "80" || a.Fields["port"] != "37777" || a.Fields["deviceClass"] != "IPC" {
		t.Errorf("champs incorrects : %+v", a.Fields)
	}
	if _, ok := parseDahua(dahuaRequest(), net.IPv4(1, 2, 3, 4)); ok {
		t.Error("notre propre requête ne doit pas produire d'observation")
	}
}

func TestKasa(t *testing.T) {
	plain := `{"system":{"get_sysinfo":{"sw_ver":"1.5.6 Build 191114","hw_ver":"2.0","model":"HS110(EU)","deviceId":"8006ABCDEF","alias":"Lampe salon","mic_type":"IOT.SMARTPLUGSWITCH","dev_name":"Smart Wi-Fi Plug With Energy Monitoring","mac":"B0:BE:76:01:02:03","rssi":-52}}}`
	if got := string(kasaCrypt(kasaCrypt([]byte(plain), true), false)); got != plain {
		t.Fatalf("chiffrement non réversible")
	}
	// Vecteur connu : "{" (0x7b) XOR 171 = 0xd0.
	if enc := kasaCrypt([]byte(`{"system":{"get_sysinfo":{}}}`), true); enc[0] != 0xd0 || enc[1] != 0xf2 {
		t.Errorf("chiffrement Kasa incorrect : % x", enc[:2])
	}
	f, ok := parseKasa(kasaCrypt([]byte(plain), true), net.IPv4(192, 168, 1, 77))
	if !ok || f.IP != "192.168.1.77" || f.MAC != "B0:BE:76:01:02:03" {
		t.Fatalf("réponse Kasa : %+v %v", f, ok)
	}
	d := (&collector{fs: []Finding{f}}).device("")
	if d.Vendor != "TP-Link" || d.Model != "HS110(EU)" || !hasName(d, "kasa", "Lampe salon") {
		t.Errorf("fiche incorrecte : %+v", d)
	}
	if a := d.Announcements[0]; a.Fields["type"] != "IOT.SMARTPLUGSWITCH" || a.Fields["rssi"] != "-52" {
		t.Errorf("champs incorrects : %+v", a.Fields)
	}
}
