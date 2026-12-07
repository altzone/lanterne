package discovery

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

const upnpDescription = `<?xml version="1.0" encoding="iso-8859-1"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  <URLBase>http://127.0.0.1:49152/</URLBase>
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Freebox Server</friendlyName>
    <manufacturer>Freebox SAS</manufacturer>
    <modelName>Freebox v7 (r1)</modelName>
    <modelNumber>7</modelNumber>
    <serialNumber>SN12345</serialNumber>
    <UDN>uuid:IGD-1234</UDN>
    <presentationURL>/admin/</presentationURL>
    <serviceList><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType></service></serviceList>
    <deviceList><device>
      <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
      <serviceList><service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType></service></serviceList>
    </device></deviceList>
  </device>
</root>`

func TestSSDPDiscover(t *testing.T) {
	quiet(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(upnpDescription))
	}))
	defer srv.Close()
	location := srv.URL + "/desc.xml"

	old := ssdpDst
	ssdpDst = fakeUDP(t, func(req []byte) [][]byte {
		if !strings.HasPrefix(string(req), "M-SEARCH ") {
			return nil
		}
		resp := func(st, usn string) []byte {
			return []byte("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\n" +
				"Location: " + location + "\r\nSERVER: Linux/5.4 UPnP/1.0 fbxigdd/1.1\r\n" +
				"ST: " + st + "\r\nUSN: " + usn + "\r\n\r\n")
		}
		return [][]byte{
			resp("upnp:rootdevice", "uuid:IGD-1234::upnp:rootdevice"),
			resp("urn:schemas-upnp-org:device:InternetGatewayDevice:1", "uuid:IGD-1234::urn:schemas-upnp-org:device:InternetGatewayDevice:1"),
			// Équipement imbriqué : autre UUID, même description. Regroupé avec la racine.
			resp("urn:schemas-upnp-org:device:WANDevice:1", "uuid:WAN-5678::urn:schemas-upnp-org:device:WANDevice:1"),
			// Équipement dont la description pointe vers une autre machine : jamais lue.
			[]byte("HTTP/1.1 200 OK\r\nLOCATION: http://10.255.255.1:80/evil.xml\r\nSERVER: Evil/1.0\r\nST: upnp:rootdevice\r\nUSN: uuid:EVIL::upnp:rootdevice\r\n\r\n"),
		}
	})
	t.Cleanup(func() { ssdpDst = old })

	c := runProto(t, testOptions(t, "ssdp"))
	d := c.device("ssdp")
	if len(d.UPnP) != 2 {
		t.Fatalf("2 équipements UPnP attendus, obtenu %d : %+v", len(d.UPnP), d.UPnP)
	}
	var igd, evil int = -1, -1
	for i, u := range d.UPnP {
		if strings.Contains(u.USN, "igd-1234") || strings.Contains(u.USN, "IGD-1234") {
			igd = i
		} else {
			evil = i
		}
	}
	if igd < 0 || evil < 0 {
		t.Fatalf("équipements mal identifiés : %+v", d.UPnP)
	}
	u := d.UPnP[igd]
	if u.FriendlyName != "Freebox Server" || u.Manufacturer != "Freebox SAS" || u.ModelName != "Freebox v7 (r1)" ||
		u.SerialNumber != "SN12345" || u.UDN != "uuid:IGD-1234" || u.Location != location ||
		u.DeviceType != "urn:schemas-upnp-org:device:InternetGatewayDevice:1" || u.Server != "Linux/5.4 UPnP/1.0 fbxigdd/1.1" {
		t.Errorf("description UPnP incorrecte : %+v", u)
	}
	if u.PresentationURL != "http://127.0.0.1:49152/admin/" {
		t.Errorf("presentationURL relative mal résolue : %q", u.PresentationURL)
	}
	if len(u.Services) != 2 {
		t.Errorf("services (y compris imbriqués) attendus : %v", u.Services)
	}
	if len(u.ST) != 3 {
		t.Errorf("trois cibles ST attendues : %v", u.ST)
	}
	if d.UPnP[evil].FriendlyName != "" || d.UPnP[evil].Server != "Evil/1.0" {
		t.Errorf("la description d'une adresse tierce ne doit pas être lue : %+v", d.UPnP[evil])
	}
	if hits.Load() != 1 {
		t.Errorf("la description doit être lue une seule fois, %d lectures", hits.Load())
	}
	if d.Vendor != "Freebox SAS" || d.Model != "Freebox v7 (r1)" || d.Serial != "SN12345" {
		t.Errorf("matériel non repris : %q %q %q", d.Vendor, d.Model, d.Serial)
	}
	if !hasName(d, "upnp", "Freebox Server") || !hasSource(d, "ssdp") {
		t.Errorf("nom ou source absents : %+v %v", d.Names, d.Sources)
	}
}

func TestSSDPParse(t *testing.T) {
	kind, hdr := parseSSDP([]byte("NOTIFY * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\nlocation:http://192.168.1.5:80/d.xml\r\nServer:  Foo \r\n\r\n"))
	if kind != ssdpNotify || hdr["nt"] != "upnp:rootdevice" || hdr["location"] != "http://192.168.1.5:80/d.xml" || hdr["server"] != "Foo" {
		t.Errorf("NOTIFY mal analysé : %d %v", kind, hdr)
	}
	if kind, _ := parseSSDP([]byte("M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n")); kind != ssdpSearchMsg {
		t.Errorf("M-SEARCH non reconnu")
	}
	if kind, _ := parseSSDP([]byte("HTTP/1.1 404 Not Found\r\n\r\n")); kind != ssdpUnknown {
		t.Errorf("une réponse 404 doit être ignorée")
	}
	if got := upnpShortType("urn:schemas-upnp-org:device:MediaRenderer:1"); got != "MediaRenderer" {
		t.Errorf("upnpShortType = %q", got)
	}
}

func TestUPnPSoftwareMaker(t *testing.T) {
	base, _ := url.Parse("http://192.168.1.9:32469/")
	dev, ok := parseUPnPDescription([]byte(`<root><device><deviceType>urn:schemas-upnp-org:device:MediaServer:1</deviceType>
<friendlyName>Plex Media Server: nas</friendlyName><manufacturer>Plex, Inc.</manufacturer><modelName>Plex Media Server</modelName></device></root>`), base)
	if !ok {
		t.Fatal("description non analysée")
	}
	d := (&collector{fs: []Finding{ssdpFinding("192.168.1.9", dev)}}).device("")
	if d.Vendor != "" || d.Model != "" {
		t.Errorf("un logiciel ne doit pas renseigner constructeur/modèle : %q %q", d.Vendor, d.Model)
	}
	if len(d.UPnP) != 1 || d.UPnP[0].Manufacturer != "Plex, Inc." {
		t.Errorf("la fiche UPnP doit rester complète : %+v", d.UPnP)
	}
}
