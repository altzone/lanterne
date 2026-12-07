package discovery

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func wsdProbeMatch(endpoint, types, scopes, xaddrs string) []byte {
	return []byte(`<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof"
 xmlns:wprt="http://schemas.microsoft.com/windows/2006/08/wdp/print" xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
<soap:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action></soap:Header>
<soap:Body><wsd:ProbeMatches><wsd:ProbeMatch>
<wsa:EndpointReference><wsa:Address>` + endpoint + `</wsa:Address></wsa:EndpointReference>
<wsd:Types>` + types + `</wsd:Types><wsd:Scopes>` + scopes + `</wsd:Scopes>
<wsd:XAddrs>` + xaddrs + `</wsd:XAddrs><wsd:MetadataVersion>1</wsd:MetadataVersion>
</wsd:ProbeMatch></wsd:ProbeMatches></soap:Body></soap:Envelope>`)
}

const wsdMetadata = `<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsx="http://schemas.xmlsoap.org/ws/2004/09/mex"
 xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof" xmlns:pub="http://schemas.microsoft.com/windows/pub/2005/07">
<soap:Body><wsx:Metadata>
<wsx:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice"><wsdp:ThisDevice>
<wsdp:FriendlyName xml:lang="fr">HP LaserJet Pro M404dn (ABC123)</wsdp:FriendlyName>
<wsdp:FirmwareVersion>002_2310A</wsdp:FirmwareVersion><wsdp:SerialNumber>PHB1234567</wsdp:SerialNumber>
</wsdp:ThisDevice></wsx:MetadataSection>
<wsx:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel"><wsdp:ThisModel>
<wsdp:Manufacturer>HP</wsdp:Manufacturer><wsdp:ModelName>HP LaserJet Pro M404dn</wsdp:ModelName>
</wsdp:ThisModel></wsx:MetadataSection>
</wsx:Metadata></soap:Body></soap:Envelope>`

func TestWSDDiscover(t *testing.T) {
	quiet(t)
	var gotAction string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "transfer/Get") && strings.Contains(string(body), "urn:uuid:printer-1") {
			gotAction = "get"
		}
		_, _ = w.Write([]byte(wsdMetadata))
	}))
	defer srv.Close()

	old := wsdDst
	wsdDst = fakeUDP(t, func(req []byte) [][]byte {
		if !strings.Contains(string(req), "discovery/Probe") {
			return nil
		}
		return [][]byte{
			wsdProbeMatch("urn:uuid:printer-1", "wsdp:Device wprt:PrintDeviceType", "", srv.URL+"/wsd http://[fe80::1]:5357/x"),
			wsdProbeMatch("urn:uuid:cam-1", "dn:NetworkVideoTransmitter",
				"onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/HIKVISION%20DS-2CD2143 onvif://www.onvif.org/hardware/DS-2CD2143G0-I",
				"http://127.0.0.1/onvif/device_service"),
		}
	})
	t.Cleanup(func() { wsdDst = old })

	c := runProto(t, testOptions(t, "wsd"))
	if gotAction != "get" {
		t.Errorf("la requête de métadonnées (WS-Transfer Get) n'a pas été reçue")
	}
	// Deux équipements distincts répondent depuis la même IP dans ce test :
	// on vérifie chaque observation séparément.
	var printer, camera *Finding
	for _, f := range c.all() {
		f := f
		switch {
		case strings.Contains(f.Detail["endpoint"], "printer") && f.Detail["manufacturer"] != "":
			printer = &f
		case strings.Contains(f.Detail["endpoint"], "cam"):
			camera = &f
		}
	}
	if printer == nil || camera == nil {
		t.Fatalf("observations manquantes : %+v", c.all())
	}
	d := (&collector{fs: []Finding{*printer}}).device("")
	if d.WSD == nil || d.WSD.Manufacturer != "HP" || d.WSD.ModelName != "HP LaserJet Pro M404dn" || d.WSD.Serial != "PHB1234567" || d.WSD.Firmware != "002_2310A" {
		t.Fatalf("métadonnées WSD incorrectes : %+v", d.WSD)
	}
	if !hasString(d.WSD.Types, "PrintDeviceType") || !hasString(d.WSD.Types, "Device") || len(d.WSD.XAddrs) != 2 {
		t.Errorf("types/adresses incorrects : %+v", d.WSD)
	}
	if d.Vendor != "HP" || d.Model != "HP LaserJet Pro M404dn" || !hasName(d, "wsd", "HP LaserJet Pro M404dn (ABC123)") {
		t.Errorf("fiche imprimante incomplète : %q %q %+v", d.Vendor, d.Model, d.Names)
	}
	cam := (&collector{fs: []Finding{*camera}}).device("")
	if cam.WSD == nil || cam.WSD.FriendlyName != "HIKVISION DS-2CD2143" || cam.WSD.ModelName != "DS-2CD2143G0-I" || !wsdIsONVIF(cam.WSD) {
		t.Errorf("portées ONVIF mal exploitées : %+v", cam.WSD)
	}
	if !strings.HasPrefix(camera.Summary, "ONVIF") {
		t.Errorf("résumé caméra : %q", camera.Summary)
	}
}

func TestWSDComputer(t *testing.T) {
	meta := parseWSDMetadata([]byte(`<e:Envelope xmlns:e="x" xmlns:pub="y" xmlns:wsdp="z"><e:Body>
<wsdp:ThisDevice><wsdp:FriendlyName>Microsoft Publication Service Device Host</wsdp:FriendlyName></wsdp:ThisDevice>
<wsdp:ThisModel><wsdp:Manufacturer>Microsoft Corporation</wsdp:Manufacturer><wsdp:ModelName>Microsoft Publication Service</wsdp:ModelName></wsdp:ThisModel>
<wsdp:Relationship><wsdp:Host><pub:Computer>PC-BUREAU/Workgroup:MAISON</pub:Computer></wsdp:Host></wsdp:Relationship></e:Body></e:Envelope>`))
	if meta.computer != "PC-BUREAU" || meta.workgroup != "MAISON" {
		t.Fatalf("nom de poste mal lu : %+v", meta)
	}
	if n, g := splitWSDComputer(`SRV01\Domain:CORP`); n != "SRV01" || g != "CORP" {
		t.Errorf("format domaine : %q %q", n, g)
	}
	m := wsdMatch{address: "urn:uuid:pc", types: "wsdp:Device pub:Computer"}
	info := m.info()
	info.Computer, info.Workgroup, info.Manufacturer, info.ModelName = meta.computer, meta.workgroup, meta.manufacturer, meta.modelName
	d := (&collector{fs: []Finding{wsdFinding("192.168.1.30", info)}}).device("")
	if !hasName(d, "wsd", "PC-BUREAU") {
		t.Errorf("nom du poste absent : %+v", d.Names)
	}
	if d.Vendor != "" || d.Model != "" {
		t.Errorf("un poste Windows ne doit pas hériter de « Microsoft Publication Service » : %q %q", d.Vendor, d.Model)
	}
	if d.WSD.Computer != "PC-BUREAU" || d.WSD.Workgroup != "MAISON" {
		t.Errorf("champs Computer/Workgroup : %+v", d.WSD)
	}
}
