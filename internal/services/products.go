package services

import (
	"regexp"

	"github.com/altzone/lanterne/internal/model"
)

// httpRule reconnaît un produit dans une réponse HTTP. field désigne la
// partie de la réponse examinée : "server", "title", "body", "realm",
// "header" (tous les en-têtes), "cookie" (noms des cookies) ou "powered".
type httpRule struct {
	field string
	rule
}

// h construit une règle HTTP. Le motif est insensible à la casse ; product et
// version sont des gabarits ($1, $2...).
func h(field, pattern, product, version, typ, vendor, os string) httpRule {
	return httpRule{field: field, rule: rule{
		re:      regexp.MustCompile(`(?i)` + pattern),
		product: product, version: version, typ: typ, vendor: vendor, os: os,
	}}
}

// hs construit une règle HTTP qui fixe aussi le nom du service.
func hs(service string, r httpRule) httpRule {
	r.service = service
	return r
}

// Raccourcis de lisibilité pour la table.
const (
	tRouter   = model.TypeRouter
	tFirewall = model.TypeFirewall
	tSwitch   = model.TypeSwitch
	tAP       = model.TypeAccessPoint
	tServer   = model.TypeServer
	tHyper    = model.TypeHypervisor
	tPrinter  = model.TypePrinter
	tNAS      = model.TypeNAS
	tCamera   = model.TypeCamera
	tTV       = model.TypeTV
	tSpeaker  = model.TypeSpeaker
	tIoT      = model.TypeIoT
	tVoIP     = model.TypeVoIP
	tUPS      = model.TypeUPS
	tIndus    = model.TypeIndustrial
)

// httpRules : la première règle qui correspond l'emporte. Les équipements et
// applications précis viennent d'abord, les serveurs web génériques à la fin.
// Pour ajouter un produit, insérer une ligne dans la section qui convient.
var httpRules = []httpRule{
	// ---- routeurs, pare-feu, box ------------------------------------------
	h("body", `RouterOS v([\d.]+)`, "MikroTik RouterOS", "$1", tRouter, "MikroTik", "RouterOS"),
	h("title", `RouterOS|mikrotik`, "MikroTik RouterOS", "", tRouter, "MikroTik", "RouterOS"),
	h("title", `\bSwOS\b`, "MikroTik SwOS", "", tSwitch, "MikroTik", "SwOS"),
	h("title", `pfSense`, "pfSense", "", tFirewall, "Netgate", "FreeBSD"),
	h("title", `OPNsense`, "OPNsense", "", tFirewall, "Deciso", "FreeBSD"),
	h("server", `^OPNsense`, "OPNsense", "", tFirewall, "Deciso", "FreeBSD"),
	h("title", `FortiGate|FortiWiFi`, "Fortinet FortiGate", "", tFirewall, "Fortinet", "FortiOS"),
	h("server", `^xxxxxxxx-xxxxx`, "Fortinet FortiGate", "", tFirewall, "Fortinet", "FortiOS"),
	h("body", `ftnt-fortinet-grid|fgt_lang|FortiToken`, "Fortinet FortiGate", "", tFirewall, "Fortinet", "FortiOS"),
	h("title", `Forti(Switch|AP|Manager|Analyzer|Mail|Web)`, "Fortinet Forti$1", "", "", "Fortinet", ""),
	h("title", `Sophos`, "Sophos Firewall", "", tFirewall, "Sophos", ""),
	h("server", `SonicWALL`, "SonicWall", "", tFirewall, "SonicWall", "SonicOS"),
	h("title", `SonicWall`, "SonicWall", "", tFirewall, "SonicWall", "SonicOS"),
	h("title", `WatchGuard|Fireware`, "WatchGuard Firebox", "", tFirewall, "WatchGuard", "Fireware"),
	h("title", `Stormshield`, "Stormshield", "", tFirewall, "Stormshield", ""),
	h("title", `Cisco ASDM|Adaptive Security Appliance`, "Cisco ASA", "", tFirewall, "Cisco", ""),
	h("title", `GlobalProtect|Palo Alto`, "Palo Alto Networks", "", tFirewall, "Palo Alto Networks", "PAN-OS"),
	h("title", `ZyWALL|\bUSG ?(?:FLEX)? ?\d+|\bATP\d+`, "Zyxel ZyWALL/USG", "", tFirewall, "Zyxel", ""),
	h("title", `Zyxel`, "Zyxel", "", "", "Zyxel", ""),
	h("title", `Vigor ?(\w+)`, "DrayTek Vigor $1", "", tRouter, "DrayTek", ""),
	h("realm", `Vigor|DrayTek`, "DrayTek Vigor", "", tRouter, "DrayTek", ""),
	h("title", `FRITZ!Box`, "AVM FRITZ!Box", "", tRouter, "AVM", "FRITZ!OS"),
	h("title", `FRITZ!(Repeater|Powerline)`, "AVM FRITZ!$1", "", tAP, "AVM", "FRITZ!OS"),
	h("title", `Livebox`, "Orange Livebox", "", tRouter, "Orange", ""),
	h("title", `Freebox`, "Freebox", "", tRouter, "Free", "Freebox OS"),
	h("title", `\bBbox\b`, "Bouygues Bbox", "", tRouter, "Bouygues Telecom", ""),
	h("title", `SFR ?Box|NeufBox|box de SFR`, "SFR Box", "", tRouter, "SFR", ""),
	h("title", `LuCI|OpenWrt`, "OpenWrt LuCI", "", tRouter, "", "OpenWrt"),
	h("body", `/luci-static/|/cgi-bin/luci`, "OpenWrt LuCI", "", tRouter, "", "OpenWrt"),
	h("title", `DD-WRT`, "DD-WRT", "", tRouter, "", "DD-WRT"),
	h("title", `AsusWRT|ASUS Wireless Router|ASUS Login`, "ASUS Router", "", tRouter, "ASUS", "ASUSWRT"),
	h("title", `EdgeOS|EdgeRouter`, "Ubiquiti EdgeOS", "", tRouter, "Ubiquiti", "EdgeOS"),
	h("title", `EdgeSwitch`, "Ubiquiti EdgeSwitch", "", tSwitch, "Ubiquiti", ""),
	h("title", `UniFi`, "Ubiquiti UniFi", "", "", "Ubiquiti", ""),
	h("title", `airOS|AirMax`, "Ubiquiti airOS", "", tAP, "Ubiquiti", "airOS"),
	h("title", `Omada`, "TP-Link Omada", "", "", "TP-Link", ""),
	h("title", `TP-LINK|TL-\w+|Archer`, "TP-Link", "", "", "TP-Link", ""),
	h("realm", `NETGEAR ([\w\-]+)`, "Netgear $1", "", tRouter, "Netgear", ""),
	h("title", `NETGEAR (?:GS|XS|MS|JGS)\w+|ProSAFE`, "Netgear ProSAFE", "", tSwitch, "Netgear", ""),
	h("title", `NETGEAR`, "Netgear", "", "", "Netgear", ""),
	h("title", `D-LINK`, "D-Link", "", "", "D-Link", ""),
	h("title", `Linksys`, "Linksys", "", tRouter, "Linksys", ""),
	h("title", `Tenda`, "Tenda", "", tRouter, "Tenda", ""),
	h("title", `\bHG\d{3,4}\w*|Huawei`, "Huawei", "", "", "Huawei", ""),
	h("server", `Mini web server .*ZTE`, "ZTE", "", tRouter, "ZTE", ""),
	h("title", `ZXHN|\bZTE\b`, "ZTE", "", tRouter, "ZTE", ""),
	h("title", `Technicolor|Thomson Gateway`, "Technicolor Gateway", "", tRouter, "Technicolor", ""),
	h("title", `Sagemcom`, "Sagemcom", "", tRouter, "Sagemcom", ""),
	h("title", `ArubaOS|Aruba Instant|Aruba`, "Aruba", "", "", "Aruba", ""),
	h("title", `Ruckus`, "Ruckus", "", tAP, "Ruckus", ""),
	h("title", `Cambium|cnPilot|cnMaestro`, "Cambium Networks", "", tAP, "Cambium Networks", ""),
	h("title", `Meraki`, "Cisco Meraki", "", "", "Cisco Meraki", ""),
	h("title", `ProCurve|HP \w+ Switch|Aruba \w+ Switch|OfficeConnect`, "HPE Switch", "", tSwitch, "HPE", ""),
	h("server", `^eHTTP`, "HP ProCurve", "", tSwitch, "HPE", ""),
	h("server", `cisco-IOS`, "Cisco IOS HTTP", "", "", "Cisco", "Cisco IOS"),
	h("title", `Catalyst|Cisco .*Switch`, "Cisco Switch", "", tSwitch, "Cisco", ""),
	h("server", `MiniUPnPd/([\d.]+)`, "MiniUPnPd", "$1", tRouter, "", ""),

	// ---- NAS ----------------------------------------------------------------
	h("body", `SYNO\.SDS|synoSDSjslib|webman/`, "Synology DSM", "", tNAS, "Synology", "DSM"),
	h("title", `Synology|DiskStation|RackStation`, "Synology DSM", "", tNAS, "Synology", "DSM"),
	h("title", `QNAP|\bQu?TS\b|Turbo NAS`, "QNAP QTS", "", tNAS, "QNAP", "QTS"),
	h("body", `QNAP Turbo NAS|/cgi-bin/QTS\.cgi|qnapLogin`, "QNAP QTS", "", tNAS, "QNAP", "QTS"),
	h("title", `TrueNAS|FreeNAS`, "TrueNAS", "", tNAS, "iXsystems", ""),
	h("title", `Unraid`, "Unraid", "", tNAS, "Lime Technology", "Linux"),
	h("title", `openmediavault`, "openmediavault", "", tNAS, "", "Linux"),
	h("title", `My ?Cloud`, "WD My Cloud", "", tNAS, "Western Digital", ""),
	h("title", `ASUSTOR`, "ASUSTOR ADM", "", tNAS, "ASUSTOR", ""),
	h("title", `TerraMaster`, "TerraMaster TOS", "", tNAS, "TerraMaster", ""),
	h("title", `ReadyNAS`, "Netgear ReadyNAS", "", tNAS, "Netgear", ""),

	// ---- hyperviseurs, serveurs, administration -------------------------------
	h("server", `pve-api-daemon/([\d.]+)`, "Proxmox VE", "", tHyper, "Proxmox", "Linux"),
	h("title", `Proxmox Virtual Environment`, "Proxmox VE", "", tHyper, "Proxmox", "Linux"),
	h("title", `Proxmox Backup Server`, "Proxmox Backup Server", "", tServer, "Proxmox", "Linux"),
	h("title", `Proxmox Mail Gateway`, "Proxmox Mail Gateway", "", tServer, "Proxmox", "Linux"),
	h("body", `ID_EESX_Welcome|ng-app="esxUiApp"|VMware ESXi`, "VMware ESXi", "", tHyper, "VMware", "ESXi"),
	h("title", `VMware ESXi`, "VMware ESXi", "", tHyper, "VMware", "ESXi"),
	h("title", `vSphere|vCenter`, "VMware vCenter", "", tServer, "VMware", ""),
	h("title", `XCP-ng|XenServer|Citrix Hypervisor|Xen Orchestra`, "Xen", "", tHyper, "", ""),
	h("title", `Nutanix|Prism Element`, "Nutanix Prism", "", tHyper, "Nutanix", ""),
	h("title", `iDRAC|Dell Remote Access Controller`, "Dell iDRAC", "", tServer, "Dell", ""),
	h("server", `HPE?-iLO-Server/([\d.]+)`, "HPE iLO", "$1", tServer, "HPE", ""),
	h("title", `\biLO\b|Integrated Lights-Out`, "HPE iLO", "", tServer, "HPE", ""),
	h("title", `Supermicro|ATEN International`, "Supermicro IPMI", "", tServer, "Supermicro", ""),
	h("title", `XClarity|Integrated Management Module`, "Lenovo XClarity/IMM", "", tServer, "Lenovo", ""),
	h("server", `MiniServ/([\d.]+)`, "Webmin", "$1", tServer, "", "Linux"),
	h("title", `Outlook|Microsoft Exchange`, "Microsoft Exchange", "", tServer, "Microsoft", "Windows"),
	h("title", `Remote Desktop Web Access|RD Web Access`, "Microsoft RD Web Access", "", tServer, "Microsoft", "Windows"),
	h("title", `IIS Windows Server|IIS Windows`, "Microsoft IIS", "", "", "Microsoft", "Windows"),
	h("title", `Portainer`, "Portainer", "", tServer, "", ""),
	h("title", `Grafana`, "Grafana", "", tServer, "", ""),
	h("title", `Prometheus`, "Prometheus", "", tServer, "", ""),
	h("title", `Kibana|Elastic`, "Elastic Kibana", "", tServer, "", ""),
	h("header", `X-Jenkins: ([\d.]+)`, "Jenkins", "$1", tServer, "", ""),
	h("title", `GitLab`, "GitLab", "", tServer, "", ""),
	h("title", `Zabbix`, "Zabbix", "", tServer, "", ""),
	h("title", `Nagios`, "Nagios", "", tServer, "", ""),
	h("title", `phpMyAdmin`, "phpMyAdmin", "", tServer, "", ""),
	h("title", `Nextcloud`, "Nextcloud", "", tServer, "", ""),
	h("title", `ownCloud`, "ownCloud", "", tServer, "", ""),
	h("title", `Pi-hole`, "Pi-hole", "", tServer, "", "Linux"),
	h("title", `AdGuard Home`, "AdGuard Home", "", tServer, "", ""),
	h("header", `X-Plex-Protocol`, "Plex Media Server", "", tServer, "Plex", ""),
	h("title", `\bPlex\b`, "Plex Media Server", "", tServer, "Plex", ""),
	h("title", `Jellyfin`, "Jellyfin", "", tServer, "", ""),
	h("title", `\bEmby\b`, "Emby", "", tServer, "", ""),
	h("title", `3CX`, "3CX", "", tVoIP, "3CX", ""),
	h("server", `squid/([\d.]+)`, "Squid", "$1", tServer, "", ""),
	h("server", `CUPS/([\d.]+)`, "CUPS", "$1", "", "", ""),

	// ---- domotique, objets connectés -------------------------------------------
	h("title", `Home Assistant`, "Home Assistant", "", tIoT, "", ""),
	h("title", `Node-RED`, "Node-RED", "", tIoT, "", ""),
	h("title", `openHAB`, "openHAB", "", tIoT, "", ""),
	h("title", `Domoticz`, "Domoticz", "", tIoT, "", ""),
	h("title", `Jeedom`, "Jeedom", "", tIoT, "", ""),
	h("title", `ESPHome`, "ESPHome", "", tIoT, "", ""),
	h("title", `Tasmota`, "Tasmota", "", tIoT, "", ""),
	h("body", `Tasmota ([\d.]+)`, "Tasmota", "$1", tIoT, "", ""),
	h("title", `Shelly`, "Shelly", "", tIoT, "Shelly", ""),
	h("title", `\bWLED\b`, "WLED", "", tIoT, "", ""),
	h("title", `hue personal wireless lighting|Philips hue`, "Philips Hue Bridge", "", tIoT, "Signify", ""),
	h("title", `OctoPrint`, "OctoPrint", "", tIoT, "", ""),
	h("title", `Netatmo`, "Netatmo", "", tIoT, "Netatmo", ""),
	h("title", `SolarEdge|Fronius|Sunny (?:Boy|Tripower|WebBox|Portal)|Enphase|Envoy|Victron`, "Solar inverter", "", tIoT, "", ""),
	h("server", `lwIP/([\d.]+)`, "lwIP", "$1", tIoT, "", ""),
	h("server", `ESP(?:8266|32)|esp-idf|ESPAsyncWebServer`, "Espressif ESP", "", tIoT, "Espressif", ""),

	// ---- multimédia ----------------------------------------------------------------
	hs("airplay", h("server", `AirTunes/([\d.]+)`, "Apple AirPlay", "$1", "", "Apple", "")),
	h("server", `Sonos/([\d.\-]+)`, "Sonos", "$1", tSpeaker, "Sonos", ""),
	h("title", `Enigma2|OpenWebif|Dreambox`, "Enigma2", "", tTV, "", "Linux"),
	h("title", `\bKodi\b`, "Kodi", "", tTV, "", ""),
	h("server", `Roku`, "Roku", "", tTV, "Roku", ""),
	h("server", `WebOS|webOS`, "LG webOS", "", tTV, "LG", "webOS"),
	h("server", `Samsung.*(?:TV|UPnP)`, "Samsung TV", "", tTV, "Samsung", ""),
	h("title", `BRAVIA`, "Sony BRAVIA", "", tTV, "Sony", ""),
	h("server", `Chromecast|Eureka`, "Google Cast", "", tTV, "Google", ""),
	h("title", `Yamaha|MusicCast|Denon|Marantz|HEOS|Bose|Bluesound`, "Network audio", "", tSpeaker, "", ""),

	// ---- imprimantes ----------------------------------------------------------------
	h("server", `HP HTTP Server; (HP [^;]+?)(?: - \w+)?;`, "$1", "", tPrinter, "HP", ""),
	h("title", `(HP (?:Color )?(?:LaserJet|Office[Jj]et|Desk[Jj]et|ENVY|PageWide|DesignJet|Smart Tank|Photosmart|Neverstop|Laser)(?: [\w\-]+){0,5}?)(?:\s+\d{1,3}\.\d{1,3}\.\d|\s+[-–|]|\s*$)`, "$1", "", tPrinter, "HP", ""),
	h("server", `HP-ChaiSOE|HP-ChaiServer|Virata-EmWeb|HP HTTP Server`, "HP Embedded Web Server", "", tPrinter, "HP", ""),
	h("title", `(Brother (?:MFC|HL|DCP|QL|ADS|PT)-[\w\-]+)`, "$1", "", tPrinter, "Brother", ""),
	h("server", `debut/([\d.]+)`, "Brother (debut)", "", tPrinter, "Brother", ""),
	h("server", `CANON HTTP Server|KS_HTTP`, "Canon", "", tPrinter, "Canon", ""),
	h("title", `Remote UI|imageRUNNER|imageCLASS|i-SENSYS|\bCanon\b`, "Canon Remote UI", "", tPrinter, "Canon", ""),
	h("server", `EPSON`, "Epson", "", tPrinter, "Epson", ""),
	h("title", `\bEPSON\b|WorkForce|EcoTank`, "Epson", "", tPrinter, "Epson", ""),
	h("server", `Lexmark_Web_Server`, "Lexmark", "", tPrinter, "Lexmark", ""),
	h("title", `Lexmark`, "Lexmark", "", tPrinter, "Lexmark", ""),
	h("server", `Xerox_MicroServer`, "Xerox", "", tPrinter, "Xerox", ""),
	h("title", `Xerox|CentreWare|WorkCentre|VersaLink|AltaLink|Phaser`, "Xerox", "", tPrinter, "Xerox", ""),
	h("server", `KM-MFP-http|KM-httpd`, "Kyocera", "", tPrinter, "Kyocera", ""),
	h("title", `Kyocera|Command Center|ECOSYS|TASKalfa`, "Kyocera Command Center", "", tPrinter, "Kyocera", ""),
	h("title", `Web Image Monitor|RICOH|Aficio|Savin|Lanier|Gestetner`, "Ricoh Web Image Monitor", "", tPrinter, "Ricoh", ""),
	h("title", `PageScope|bizhub|KONICA MINOLTA`, "Konica Minolta PageScope", "", tPrinter, "Konica Minolta", ""),
	h("title", `SyncThru`, "Samsung SyncThru", "", tPrinter, "Samsung", ""),
	h("title", `TopAccess|e-STUDIO`, "Toshiba TopAccess", "", tPrinter, "Toshiba", ""),
	h("title", `Sharp (?:MX|AR|BP)-\w+`, "Sharp MFP", "", tPrinter, "Sharp", ""),
	h("title", `\bOKI\b|Oki Data`, "OKI", "", tPrinter, "OKI", ""),
	h("title", `Zebra Technologies|ZebraNet|\bZTC\b`, "Zebra", "", tPrinter, "Zebra", ""),
	h("body", `Zebra Technologies`, "Zebra", "", tPrinter, "Zebra", ""),

	// ---- caméras, enregistreurs -----------------------------------------------------
	h("server", `Hikvision-Webs|DNVRS-Webs|DVRDVS-Webs|App-webs`, "Hikvision", "", tCamera, "Hikvision", ""),
	h("body", `doc/page/login\.asp|/doc/script/|Hikvision`, "Hikvision", "", tCamera, "Hikvision", ""),
	h("title", `^WEB SERVICE$`, "Dahua", "", tCamera, "Dahua", ""),
	h("body", `Dahua|/RPC2_Login|dhvideowhmode`, "Dahua", "", tCamera, "Dahua", ""),
	h("realm", `AXIS_\w+`, "Axis", "", tCamera, "Axis", ""),
	h("title", `\bAXIS\b`, "Axis", "", tCamera, "Axis", ""),
	h("title", `Reolink`, "Reolink", "", tCamera, "Reolink", ""),
	h("title", `Foscam|IPCam Client`, "Foscam", "", tCamera, "Foscam", ""),
	h("title", `Amcrest`, "Amcrest", "", tCamera, "Amcrest", ""),
	h("title", `VIVOTEK`, "Vivotek", "", tCamera, "Vivotek", ""),
	h("title", `MOBOTIX`, "Mobotix", "", tCamera, "Mobotix", ""),
	h("title", `Uniview|\bUNV\b`, "Uniview", "", tCamera, "Uniview", ""),
	h("title", `NETSurveillance`, "Xiongmai NETSurveillance DVR", "", tCamera, "Xiongmai", ""),
	h("server", `uc-httpd|Cross Web Server|JAWS/`, "Embedded DVR", "", tCamera, "", ""),
	h("title", `UniFi Protect|Blue Iris|ZoneMinder|motionEye|Frigate|Surveillance Station`, "Video surveillance", "", tCamera, "", ""),
	h("title", `Network Camera|IP ?Camera|\bIPCAM\b|\b[DN]VR\b|Web ?Cam`, "IP camera", "", tCamera, "", ""),

	// ---- téléphonie -------------------------------------------------------------------
	h("title", `Yealink`, "Yealink", "", tVoIP, "Yealink", ""),
	h("server", `yealink`, "Yealink", "", tVoIP, "Yealink", ""),
	h("title", `Grandstream`, "Grandstream", "", tVoIP, "Grandstream", ""),
	h("server", `Grandstream`, "Grandstream", "", tVoIP, "Grandstream", ""),
	h("server", `snom`, "Snom", "", tVoIP, "Snom", ""),
	h("title", `\bsnom\b`, "Snom", "", tVoIP, "Snom", ""),
	h("title", `Polycom|\bPoly\b`, "Polycom", "", tVoIP, "Poly", ""),
	h("title", `Cisco SPA|\bSPA\d{3}\w*`, "Cisco SPA", "", tVoIP, "Cisco", ""),
	h("title", `Gigaset`, "Gigaset", "", tVoIP, "Gigaset", ""),
	h("title", `Fanvil`, "Fanvil", "", tVoIP, "Fanvil", ""),
	h("title", `Aastra|Mitel`, "Mitel", "", tVoIP, "Mitel", ""),
	h("title", `Avaya`, "Avaya", "", tVoIP, "Avaya", ""),
	h("title", `FreePBX|Asterisk|Wazo|XiVO|Issabel|Elastix|FusionPBX`, "IP PBX", "", tVoIP, "", ""),

	// ---- onduleurs, industrie -----------------------------------------------------------
	h("title", `APC \||Network Management Card|Smart-UPS`, "APC Network Management Card", "", tUPS, "APC", ""),
	h("title", `Eaton|PowerChute|CyberPower|Riello|NetMan`, "UPS", "", tUPS, "", ""),
	h("title", `\bUPS\b|\bPDU\b`, "UPS / PDU", "", tUPS, "", ""),
	h("title", `SIMATIC|Siemens`, "Siemens", "", tIndus, "Siemens", ""),
	h("title", `Modicon|Schneider Electric`, "Schneider Electric", "", tIndus, "Schneider Electric", ""),
	h("title", `WAGO`, "WAGO", "", tIndus, "WAGO", ""),
	h("title", `Beckhoff|TwinCAT`, "Beckhoff", "", tIndus, "Beckhoff", ""),
	h("title", `Phoenix Contact`, "Phoenix Contact", "", tIndus, "Phoenix Contact", ""),
	h("title", `Rockwell|Allen-Bradley`, "Rockwell Automation", "", tIndus, "Rockwell Automation", ""),
	h("server", `MoxaHttp`, "Moxa", "", tIndus, "Moxa", ""),
	h("title", `Moxa|NPort`, "Moxa", "", tIndus, "Moxa", ""),
	h("title", `Lantronix`, "Lantronix", "", tIndus, "Lantronix", ""),
	h("server", `Niagara Web Server/([\d.]+)`, "Tridium Niagara", "$1", tIndus, "Tridium", ""),

	// ---- serveurs web génériques ----------------------------------------------------------
	h("server", `Microsoft-IIS/([\d.]+)`, "Microsoft IIS", "$1", "", "", "Windows"),
	h("server", `Microsoft-HTTPAPI/([\d.]+)`, "Microsoft HTTPAPI", "$1", "", "", "Windows"),
	h("server", `^nginx(?:/([\d.]+))?`, "nginx", "$1", "", "", ""),
	h("server", `^openresty(?:/([\d.]+))?`, "OpenResty", "$1", "", "", ""),
	h("server", `^Apache(?:/([\d.]+))?`, "Apache httpd", "$1", "", "", ""),
	h("server", `Apache-Coyote|Apache Tomcat`, "Apache Tomcat", "", "", "", ""),
	h("server", `lighttpd(?:/([\d.]+))?`, "lighttpd", "$1", "", "", ""),
	h("server", `^Caddy`, "Caddy", "", "", "", ""),
	h("server", `LiteSpeed`, "LiteSpeed", "", "", "", ""),
	h("server", `Jetty\(?([\d.]*)`, "Jetty", "$1", "", "", ""),
	h("server", `Kestrel`, "Kestrel (ASP.NET)", "", "", "", ""),
	h("server", `gunicorn(?:/([\d.]+))?`, "Gunicorn", "$1", "", "", ""),
	h("server", `Werkzeug/([\d.]+)`, "Werkzeug", "$1", "", "", ""),
	h("server", `uvicorn`, "Uvicorn", "", "", "", ""),
	h("server", `TornadoServer/([\d.]+)`, "Tornado", "$1", "", "", ""),
	h("server", `(?:BaseHTTP|SimpleHTTP)/[\d.]+ Python/([\d.]+)`, "Python http.server", "$1", "", "", ""),
	h("server", `GoAhead(?:-Webs|-http)?(?:/([\d.]+))?`, "GoAhead", "$1", "", "", ""),
	h("server", `^Boa/([\w.]+)`, "Boa", "$1", "", "", ""),
	h("server", `mini_httpd/([\d.]+)`, "mini_httpd", "$1", "", "", ""),
	h("server", `micro_httpd`, "micro_httpd", "", "", "", ""),
	h("server", `thttpd/([\w.]+)`, "thttpd", "$1", "", "", ""),
	h("server", `uhttpd`, "uHTTPd", "", "", "", ""),
	h("server", `Mongoose/([\d.]+)`, "Mongoose", "$1", "", "", ""),
	h("server", `Embedthis|Appweb|Mbedthis`, "Embedthis Appweb", "", "", "", ""),
	h("server", `RomPager/([\d.]+)`, "Allegro RomPager", "$1", "", "", ""),
	h("server", `TwistedWeb/([\d.]+)`, "Twisted Web", "$1", "", "", ""),
	h("powered", `Express`, "Node.js Express", "", "", "", ""),
	h("powered", `PHP/([\d.]+)`, "PHP", "$1", "", "", ""),
	h("powered", `ASP\.NET`, "ASP.NET", "", "", "", "Windows"),
}
