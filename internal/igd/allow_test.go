package igd

import (
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestIsReadAction(t *testing.T) {
	allowed := []string{
		"GetExternalIPAddress", // contient « Add » : seul le mot entier exclut
		"GetStatusInfo", "GetConnectionTypeInfo", "GetNATRSIPStatus", "GetCommonLinkProperties",
		"GetTotalBytesSent", "GetTotalBytesReceived", "GetDNSServers", "GetFirewallStatus",
		"GetDefaultConnectionService", "GetEnabledForInternet", "GetAutoDisconnectTime",
		"GetSettings", "GetAssetTag", "GetAddressRange", "GetRequestedState", "GetIPv6Prefix",
		"GetUserName", "GetPassword", "Get1905Info",
		"X_GetWANInfo", "X_AVM-DE_GetExternalIPv6Address", "X_AVM_DE_GetIPv6Prefix", "x_GetInfo",
	}
	for _, name := range allowed {
		if !isReadAction(name, 0) {
			t.Errorf("%s devrait être une lecture permise", name)
		}
		if isReadAction(name, 1) {
			t.Errorf("%s avec un argument d'entrée ne doit pas passer", name)
		}
	}
	refused := []string{
		// Écritures de la norme IGD.
		"AddPortMapping", "AddAnyPortMapping", "DeletePortMapping", "DeletePortMappingRange",
		"SetConnectionType", "SetEnabledForInternet", "SetDefaultConnectionService", "SetDNSServer",
		"ForceTermination", "RequestConnection", "RequestTermination", "UpdatePinhole", "AddPinhole",
		"DeletePinhole", "ConfigureConnection", "Reboot", "FactoryReset", "X_Reboot", "X_AVM-DE_Reboot",
		// Lectures apparentes à effet de bord.
		"GetAndResetCounters", "GetAndClearLog", "GetNewLogAndClear", "X_GetNewLogAndClear",
		"GetAndDeleteLog", "GetAndRemoveEntry", "GetOrAddEntry", "GetAndSetMode", "GetOrCreateSession",
		"GetAndreset", "GetANDRESET", "GetStatsReset", "X_GetAndResetStats", "X_VENDOR_ResetAndGetStats",
		"GetAndUpdateLease", "GetAndRenewLease", "GetAndEnableWPS", "GetAndStartScan", "GetAndReboot",
		"GetLogThenFlush", "GetAndSendReport", "GetAndForceSync", "GetAndRequestKey", "GetAndWriteConfig",
		// Noms qui ne sont pas des lectures, ou mal formés.
		"Get", "Getaway", "getStatus", "GETStatus", "Gets", "Get_Status", "TargetInfo", "ForgetAll",
		"X_", "X_Get", "X_Foo", "X_GetInfo_Now", "", " GetStatus", "GetStatus ", "Get Status",
		"GetStatus\r\nX-Injected: 1", "GetStatus\"", "GetStatus>", "GetStatus<x/>", "GetÉtat", "9GetX",
		strings.Repeat("GetA", 40),
	}
	for _, name := range refused {
		if isReadAction(name, 0) {
			t.Errorf("%q ne doit jamais être appelée", name)
		}
	}
}

// callRead refuse lui-même tout ce qui n'est pas une lecture : même appelé
// à tort, il n'émet rien.
func TestCallReadRefuses(t *testing.T) {
	f := newFakeRouter(t, igdTree(nil, nil, []*fakeService{ipService("203.0.113.7", "Connected")}))
	info := read(t, f, Options{})
	if info.ExternalIP == "" {
		t.Fatal("lecture de référence en échec")
	}
	c := newClient(mustAddr(t, lo), 0)
	defer c.close()
	u := mustURL(t, f.srv.URL+"/ctl/ipconn")
	before := f.requestCount()
	for _, name := range []string{"AddPortMapping", "DeletePortMapping", "ForceTermination", "GetAndResetCounters", "X_Reboot", "GetGenericPortMappingEntry\r\nX: 1"} {
		if _, err := c.callRead(t.Context(), &service{typ: typIP, control: u}, name); err != errRefused {
			t.Errorf("%q : %v, refus attendu", name, err)
		}
	}
	// Type de service ou index invalides : refusés aussi.
	if _, err := c.callRead(t.Context(), &service{typ: `x" y="`, control: u}, "GetStatusInfo"); err != errRefused {
		t.Errorf("type de service invalide : %v", err)
	}
	if _, err := c.callMapping(t.Context(), &service{typ: typIP, control: u}, -1); err != errRefused {
		t.Errorf("index négatif : %v", err)
	}
	if f.requestCount() != before {
		t.Error("une requête est partie pour une action refusée")
	}
}

func TestSplitWords(t *testing.T) {
	cases := map[string][]string{
		"GetExternalIPAddress":            {"get", "external", "ip", "address"},
		"GetDNSServers":                   {"get", "dns", "servers"},
		"NewWEPKey0":                      {"new", "wep", "key", "0"},
		"X_AVM-DE_GetExternalIPv6Address": {"x", "avm", "de", "get", "external", "i", "pv", "6", "address"},
		"GetAndResetCounters":             {"get", "and", "reset", "counters"},
		"":                                nil,
		"__":                              nil,
	}
	for in, want := range cases {
		if got := splitWords(in); !reflect.DeepEqual(got, want) {
			t.Errorf("splitWords(%q) = %q, attendu %q", in, got, want)
		}
	}
}

func TestIsSecret(t *testing.T) {
	secret := [][2]string{
		{"GetPassword", "NewPassword"}, {"GetSecurityKeys", "NewWEPKey0"}, {"GetSecurityKeys", "NewKeyPassphrase"},
		{"GetSecurityKeys", "NewPreSharedKey"}, {"GetInfo", "NewKeyPassphrase"}, {"GetInfo", "NewPreSharedKey"},
		{"GetInfo", "NewWPAPSK"}, {"X_GetWPSInfo", "NewWPSPin"}, {"GetInfo", "NewPASSWORD"},
		{"GetInfo", "Newpasswd"}, {"GetInfo", "NewAdminPwd"}, {"GetInfo", "NewSharedSecret"},
		{"X_GetCredentials", "NewValue"}, {"GetInfo", "NewAuthToken"}, {"GetInfo", "NewWEPKey"},
	}
	for _, c := range secret {
		if !isSecret(c[0], c[1]) {
			t.Errorf("%s/%s devrait être tenu secret", c[0], c[1])
		}
	}
	public := [][2]string{
		{"GetStatusInfo", "NewConnectionStatus"}, {"GetExternalIPAddress", "NewExternalIPAddress"},
		{"GetUserName", "NewUserName"}, {"GetDefaultWEPKeyIndex", "NewDefaultWEPKeyIndex"},
		{"GetInfo", "NewPasswordLength"}, {"GetInfo", "NewKeyType"}, {"GetInfo", "NewMonkey"},
		{"GetCommonLinkProperties", "NewPhysicalLinkStatus"}, {"GetInfo", "NewBypass"}, {"GetInfo", "NewSpinCount"},
	}
	for _, c := range public {
		if isSecret(c[0], c[1]) {
			t.Errorf("%s/%s ne devrait pas être tu", c[0], c[1])
		}
	}
}

func TestClean(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"  Connected \r\n", 64, "Connected"},
		{"a\x00b\x01c\x7fd\u0085e", 64, "abcde"},
		{"ligne 1\nligne 2\t\tfin", 64, "ligne 1 ligne 2 fin"},
		{"sens\u202einversé\u200b\ufeff", 64, "sensinversé"},
		{"caf\xe9 \xff\xfe", 64, "caf"},
		{"abcdef", 3, "abc"},
		{"éèàç", 2, "éè"},
		{"ab   cd", 3, "ab"},
		{"", 8, ""},
		{"\x00\x01", 8, ""},
	}
	for _, c := range cases {
		got := clean(c.in, c.max)
		if got != c.want || !utf8.ValidString(got) {
			t.Errorf("clean(%q, %d) = %q, attendu %q", c.in, c.max, got, c.want)
		}
	}
	if got := clean(strings.Repeat("x", 5000), maxValueRunes); len(got) != maxValueRunes {
		t.Errorf("troncature : %d caractères", len(got))
	}
}

func TestParseXML(t *testing.T) {
	// Préfixes de toute casse, noms en casse libre, suite ignorée après la racine.
	root, err := parseXML([]byte("\xef\xbb\xbf<?xml version=\"1.0\"?>\n<S:ENVELOPE xmlns:S=\"x\"><S:Body><u:R xmlns:u=\"y\"><A>1</A><b><![CDATA[<2>]]></b></u:R></S:Body></S:ENVELOPE>\x00\x00<rebut"), false)
	if err != nil {
		t.Fatal(err)
	}
	if root.lname != "envelope" || root.child("body").child("r").childText("a") != "1" || root.find("b").text != "<2>" {
		t.Errorf("arbre inattendu : %+v", root)
	}
	if root.find("b").name != "b" || root.find("a").name != "A" {
		t.Error("la casse d'origine des noms doit être gardée")
	}
	for _, bad := range []string{"", "   ", "pas du xml", "<a>", "<a><b>texte"} {
		for _, strict := range []bool{false, true} {
			if n, err := parseXML([]byte(bad), strict); err == nil {
				t.Errorf("%q accepté (strict=%v) : %+v", bad, strict, n)
			}
		}
	}
	// Les maladresses courantes passent en mode tolérant, pas en mode strict.
	for _, sloppy := range []string{"<a><b>x</a>", "<a>AT&T</a>", "<a b=c>x</a>"} {
		if _, err := parseXML([]byte(sloppy), false); err != nil {
			t.Errorf("%q refusé en mode tolérant : %v", sloppy, err)
		}
		if _, err := parseXML([]byte(sloppy), true); err == nil {
			t.Errorf("%q accepté en mode strict", sloppy)
		}
	}
	// Documents hostiles : profondeur et nombre d'éléments bornés.
	if _, err := parseXML([]byte(strings.Repeat("<a>", 10000)+strings.Repeat("</a>", 10000)), false); err == nil {
		t.Error("profondeur démesurée acceptée")
	}
	if _, err := parseXML([]byte("<a>"+strings.Repeat("<b/>", xmlMaxNodes+1)+"</a>"), true); err == nil {
		t.Error("nombre d'éléments démesuré accepté")
	}
	// Une entité externe n'est jamais résolue.
	root, err = parseXML([]byte(`<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>`), false)
	if err == nil && strings.Contains(root.text, "root:") {
		t.Errorf("entité externe résolue : %q", root.text)
	}
}

func TestParseSOAPFaults(t *testing.T) {
	if _, err := parseSOAP(500, []byte(faultXML(714))); err == nil || err.Error() != "erreur UPnP 714 (Erreur 714)" {
		t.Errorf("erreur 714 : %v", err)
	}
	// Erreur annoncée avec un code HTTP 200 : c'est quand même une erreur.
	if _, err := parseSOAP(200, []byte(faultXML(713))); err == nil {
		t.Error("erreur UPnP en HTTP 200 ignorée")
	}
	if _, err := parseSOAP(500, []byte(`<s:Envelope><s:Body><s:Fault><faultstring>Oups</faultstring></s:Fault></s:Body></s:Envelope>`)); err == nil || !strings.Contains(err.Error(), "Oups") {
		t.Errorf("erreur sans UPnPError : %v", err)
	}
	for _, body := range []string{"", "<s:Envelope/>", "<s:Envelope><s:Body/></s:Envelope>"} {
		if args, err := parseSOAP(200, []byte(body)); err == nil {
			t.Errorf("%q accepté : %+v", body, args)
		}
	}
	args, err := parseSOAP(200, []byte(`<e:Envelope><e:Body><r><NewA> 1 </NewA><NewB/></r></e:Body></e:Envelope>`))
	if err != nil || len(args) != 2 || arg(args, "newa") != "1" || args[1] != (outArg{"NewB", ""}) {
		t.Errorf("arguments : %+v, %v", args, err)
	}
}
