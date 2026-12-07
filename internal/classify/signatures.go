package classify

import (
	"regexp"

	m "github.com/altzone/lanterne/internal/model"
)

// signature reconnaît un type d'équipement dans un texte libre (description
// SNMP, titre de page web, modèle UPnP, bannière, nom annoncé...).
type signature struct {
	re     *regexp.Regexp
	typ    string
	score  int
	os     string // système déduit, si la signature suffit à le nommer
	vendor string // constructeur déduit
}

func sig(pattern, typ string, score int, extra ...string) signature {
	s := signature{re: regexp.MustCompile(`(?i)` + pattern), typ: typ, score: score}
	if len(extra) > 0 {
		s.os = extra[0]
	}
	if len(extra) > 1 {
		s.vendor = extra[1]
	}
	return s
}

// textSignatures : du plus spécifique au plus général. Plusieurs signatures
// peuvent correspondre ; la meilleure par type est retenue.
var textSignatures = []signature{
	// --- Pare-feu ---
	sig(`fortigate|fortios|fortiwifi`, m.TypeFirewall, 90, "FortiOS", "Fortinet"),
	sig(`pfsense`, m.TypeFirewall, 90, "pfSense"),
	sig(`opnsense`, m.TypeFirewall, 90, "OPNsense"),
	sig(`pan-os|palo alto`, m.TypeFirewall, 85, "PAN-OS", "Palo Alto"),
	sig(`sonicwall|sonicos`, m.TypeFirewall, 85, "SonicOS", "SonicWall"),
	sig(`watchguard|fireware`, m.TypeFirewall, 85, "Fireware", "WatchGuard"),
	sig(`sophos (xg|xgs|utm|firewall)|\bsfos\b`, m.TypeFirewall, 85, "", "Sophos"),
	sig(`stormshield|netasq`, m.TypeFirewall, 85, "", "Stormshield"),
	sig(`cisco adaptive security|\basa ?55\d{2}|firepower`, m.TypeFirewall, 85, "", "Cisco"),
	sig(`zywall|usg ?flex|\batp\d{3}\b`, m.TypeFirewall, 80, "", "Zyxel"),
	sig(`check ?point|\bgaia\b`, m.TypeFirewall, 75),
	sig(`untangle|endian firewall|ipfire|smoothwall|clearos`, m.TypeFirewall, 75),
	sig(`junos.*srx|\bsrx\d{3,4}`, m.TypeFirewall, 85, "Junos", "Juniper"),
	sig(`meraki mx|\bmx\d{2,3}w?\b.*meraki`, m.TypeFirewall, 80, "", "Cisco Meraki"),

	// --- Routeurs ---
	sig(`unifi security gateway|\budm\b|dream machine|unifi dream|\budr\b|cloud gateway`, m.TypeRouter, 85, "", "Ubiquiti"),
	sig(`routeros|mikrotik`, m.TypeRouter, 72, "RouterOS", "MikroTik"),
	sig(`\b(rb\d|ccr\d|hex\b|hap\b|chateau|audience|l009|ltap|rb[a-z]\d)`, m.TypeRouter, 80, "RouterOS", "MikroTik"),
	sig(`edgerouter|edgeos|vyos|vyatta`, m.TypeRouter, 85),
	sig(`openwrt|dd-wrt|\blede\b|freshtomato|asuswrt|gl\.?inet`, m.TypeRouter, 80, "OpenWrt"),
	sig(`livebox|freebox ?(server|delta|pop|revolution|mini|ultra)?$|freebox os|\bbbox\b|sfr ?box|neufbox|fritz!?box|speedport|vodafone station|home ?hub|bt hub|sky (hub|router)|sagemcom f@st|f@st ?\d|\bdsl-\d|vdsl|adsl|gpon|cable ?modem|docsis|internet ?gateway|residential gateway|wireless router|wi-?fi router|broadband router|routeur`, m.TypeRouter, 80),
	sig(`cisco ios.*(isr|asr|c8\d{2}|c1\d{3}|c29\d{2}|c39\d{2}|c88\d|c89\d|c11\d{2})|\bisr ?\d{4}|\basr ?\d{4}`, m.TypeRouter, 85, "Cisco IOS", "Cisco"),
	sig(`junos.*(mx|acx|ptx)\d`, m.TypeRouter, 85, "Junos", "Juniper"),
	sig(`archer|deco [a-z]?\d|tl-wr\d|tl-mr\d|tl-r\d|nighthawk|\borbi\b|rt-a[cx]\d|rt-n\d|gt-a[cx]|zenwifi|\bdir-\d{3}|linksys (e|ea|wrt|mr|velop)|\bwrt\d{2}|\beero\b|google wifi|nest wifi|amplifi|peplink|teltonika|\brut\d{3}|draytek|vigor ?\d`, m.TypeRouter, 80),

	// --- Commutateurs ---
	sig(`\b(crs|css)\d{3}`, m.TypeSwitch, 90, "", "MikroTik"),
	sig(`catalyst|\bc2960|\bc3560|\bc3750|\bc3850|\bc9[2-6]00|ws-c\d|nexus|\bn[3579]k-|\bsg[2-5]\d{2}\b|\bsf[2-5]\d{2}\b|\bcbs[2-3]\d{2}|\bsx[35]50`, m.TypeSwitch, 88, "", "Cisco"),
	sig(`procurve|aruba ?os-?cx|aruba \d{4}|\bj[9l]\d{3}[a-z]\b|officeconnect|comware|h3c s\d|hpe? \d{4}.*switch|\b1[89]\d{2}-\d+g`, m.TypeSwitch, 85),
	sig(`edgeswitch|unifi ?switch|\busw[- ]|\bus-\d+|\bus[- ]?(8|16|24|48)\b`, m.TypeSwitch, 88, "", "Ubiquiti"),
	sig(`junos.*(ex|qfx)\d|\bex\d{4}\b|\bqfx\d{4}`, m.TypeSwitch, 85, "Junos", "Juniper"),
	sig(`\bgs\d{3}|\bxs\d{3}|\bms\d{3}\b|\bm4[123]\d{2}\b|prosafe|\bjgs\d{3}|smart switch|managed switch|ethernet switch|gigabit switch|poe switch|layer ?[23] switch|\bl[23] switch|web smart|easy smart|commutateur`, m.TypeSwitch, 80),
	sig(`tl-sg\d|tl-sf\d|tl-sl\d|\bt[12][567]00|jetstream|\bdgs-\d|\bdes-\d|\bdxs-\d|\bgs19\d{2}|\bxgs\d{4}|\bgs22\d{2}|powerconnect|dell (emc )?networking|force10|extremexos|\bexos\b|\bicx ?\d{4}|fastiron|brocade|allied tele(sis|syn)|\bat-(gs|x|fs)\d|arista|mellanox|cumulus|ruijie|quidway|omniswitch|netonix|\beds-\d|hirschmann|scalance x|stratix`, m.TypeSwitch, 82),

	// --- Points d'accès ---
	sig(`\bcap ?(ac|ax|xl|lite|gi)?\b.*mikrotik|\bwap ?(ac|ax|lte|60g)\b|mantbox|omnitik|basebox|netmetal`, m.TypeAccessPoint, 82, "RouterOS", "MikroTik"),
	sig(`\b(lhg|sxt|ldf)\b|wireless wire|cube 60`, m.TypeAccessPoint, 72, "RouterOS", "MikroTik"),
	sig(`access ?point|point d'acc[eè]s|\bwap\d|aironet|\bair-(ap|cap|lap|sap)|\buap\b|\buap-|\bu6[- ]|\bu7[- ]|unifi ap|nanostation|nanobeam|litebeam|powerbeam|airmax|aircube|aruba ?(ap|iap|instant)|\biap-\d|\bap-\d{3}|ruckus|zoneflex|\beap\d{3}|omada eap|meraki mr|engenius|\bews\d|\bwac\d{3}|\bwax\d{3}|\bnwa\d|cambium|\bepmp\b|cnpilot|\bgwn7\d{3}|\bcpe\d{3}|wireless (ap|bridge|extender|repeater)|range extender|wi-?fi extender|r[eé]p[eé]teur|\bre\d{3}\b|mesh (node|satellite|point)|instant on ap`, m.TypeAccessPoint, 82),

	// --- Stockage réseau ---
	sig(`synology|diskstation|rackstation|\bds\d{3,4}\+?\b|\brs\d{3,4}\+?\b|\bdsm ?\d`, m.TypeNAS, 92, "DSM", "Synology"),
	sig(`qnap|\bqts\b|\bquts\b|turbo ?nas|\bts-\d{3,4}|\btvs-`, m.TypeNAS, 92, "QTS", "QNAP"),
	sig(`truenas|freenas`, m.TypeNAS, 90, "TrueNAS"),
	sig(`^netatalk`, m.TypeNAS, 60, "Linux"), // serveur AFP libre : NAS ou serveur de fichiers
	sig(`unraid|openmediavault|readynas|asustor|terramaster|my ?cloud|mybooklive|linkstation|terastation|\bdrobo\b|thecus|netapp|\bontap\b|isilon|powerstore|pure ?storage|storwize|personal cloud|\blacie\b|zyxel nas|\bnas\d{3}\b|iomega|network attached storage|time ?capsule|\bnas\b`, m.TypeNAS, 85),

	// --- Hyperviseurs ---
	sig(`vmware esx|\besxi\b|vsphere|vcenter`, m.TypeHypervisor, 92, "VMware ESXi", "VMware"),
	sig(`proxmox virtual|proxmox ve|\bpve\b|pve-manager|pveproxy`, m.TypeHypervisor, 92, "Proxmox VE"),
	sig(`xenserver|xcp-ng|citrix hypervisor`, m.TypeHypervisor, 90),
	sig(`hyper-v server|nutanix|\bahv\b|ovirt|\brhev\b|harvester`, m.TypeHypervisor, 80),

	// --- Imprimantes ---
	sig(`laserjet|officejet|deskjet|pagewide|designjet|jetdirect|hp (color )?(laser|ink|smart ?tank|envy|photosmart|neverstop)|\bnpi[0-9a-f]{6}\b`, m.TypePrinter, 90, "", "HP"),
	sig(`brother (hl|mfc|dcp|ql|pt|ads)|\b(hl|mfc|dcp)-[a-z]?\d{3,4}|\bbr[nw][0-9a-f]{12}\b`, m.TypePrinter, 90, "", "Brother"),
	sig(`canon (mf|lbp|ir|ts|tr|mg|mx|g\d|pixma|i-sensys|imagerunner|imageclass|maxify|selphy)|pixma|i-sensys|imagerunner|imageclass`, m.TypePrinter, 90, "", "Canon"),
	sig(`epson (et|wf|xp|l\d|sc|tm|aculaser|workforce|ecotank|stylus)|workforce|ecotank|\bepson[0-9a-f]{6}\b`, m.TypePrinter, 90, "", "Epson"),
	sig(`lexmark|kyocera|ecosys|taskalfa|ricoh|aficio|nashuatec|\blanier\b|gestetner|xerox|workcentre|versalink|altalink|phaser|colorqube|docucentre|apeosport|konica|minolta|bizhub|sharp (mx|ar|bp)-|\bmx-[a-z]?\d{3,4}|e-?studio|\boki (b|c|mc|es)\d|okidata|samsung (ml|clp|clx|scx|sl|xpress|proxpress|multixpress)|\b(ml|clp|clx|scx)-\d{3,4}|pantum|\bdymo\b|zebra (zd|zt|gk|gx|zq)|\bzpl\b|label ?printer|\bprinter\b|imprimante|print ?server|serveur d'impression|multifunction|multifonction|all-in-one|plotter|traceur`, m.TypePrinter, 85),

	// --- Caméras ---
	sig(`hikvision|\bds-2[a-z]{2}|\bds-[79]\d{3}`, m.TypeCamera, 88, "", "Hikvision"),
	sig(`dahua|\bdh-|ipc-h[df]w`, m.TypeCamera, 88, "", "Dahua"),
	sig(`axis (m|p|q|f|v)\d{4}|axis.*(network camera|camera)`, m.TypeCamera, 88, "", "Axis"),
	sig(`\bnvr\b|\bdvr\b|\bxvr\b|vivotek|mobotix|hanwha|wisenet|uniview|reolink|foscam|amcrest|\blorex\b|\bswann\b|annke|ezviz|\bimou\b|tapo c\d{3}|\barlo\b|ring (doorbell|cam|stick)|nest ?cam|wyze ?cam|eufy ?(cam|security)|unifi protect|\buvc[- ]|\bg[345][- ](bullet|dome|flex|pro|instant|doorbell)|ip ?cam(era)?\b|network camera|cam[eé]ra ?ip|webcam|netcam|cctv|\bonvif\b|video ?server|avigilon|geovision|blue ?iris|zoneminder|frigate|doorbell|sonnette|interphone|doorbird|akuvox`, m.TypeCamera, 82),

	// --- Téléviseurs et lecteurs multimédias ---
	sig(`apple ?tv|^appletv\d`, m.TypeTV, 92, "tvOS", "Apple"),
	sig(`chromecast|google ?tv|android ?tv|fire ?tv|firestick|\broku\b|shield (android )?tv|nvidia shield`, m.TypeTV, 88),
	sig(`smart ?tv|\btv\b|t[eé]l[eé]viseur|television|bravia|\bkd-\d{2}|\bxbr-|webos|lg ?(oled|nano|uhd|qned)|\boled\d{2}|\bqled|\[tv\]|\btizen\b|vizio|hisense|viera|aquos|\bkodi\b|libreelec|\bosmc\b|set-?top|\bstb\b|d[eé]codeur|freebox ?player|player ?(pop|devialet|mini)|\bbbox ?(tv|4k|miami)|livebox ?tv|canal ?\+|sky ?q|\btivo\b|dreambox|enigma2|media ?(player|renderer|receiver|streamer)|blu-?ray|projector|projecteur|av ?receiver`, m.TypeTV, 78),

	// --- Enceintes et audio ---
	sig(`sonos|zoneplayer`, m.TypeSpeaker, 92, "", "Sonos"),
	sig(`homepod|^audioaccessory\d`, m.TypeSpeaker, 92, "audioOS", "Apple"),
	sig(`amazon echo|\becho (dot|show|plus|studio|pop|flex|input|sub)|google ?home|nest ?(mini|audio|hub)|home ?mini|\bbose\b|soundtouch|soundbar|barre de son|\bheos\b|denon|marantz|yamaha (rx|wx|ysp|yas)|musiccast|bluesound|\bnaim\b|mu-so|\bkef (ls|lsx)|harman|jbl (link|bar|authentics)|bang ?& ?olufsen|beo(sound|play|lab)|devialet|teufel|raumfeld|libratone|wireless speaker|smart speaker|enceinte|\bspeaker\b|volumio|moode|snapcast|squeezebox|airport express|\bwiim\b|arylic|linkplay`, m.TypeSpeaker, 80),

	// --- Consoles ---
	sig(`playstation|\bps[345]\b|ps ?vita|\bxbox|nintendo|\bwii ?u?\b|steam ?deck|steam ?link|oculus|meta ?quest|game ?console|console de jeu`, m.TypeConsole, 88),

	// --- Téléphonie IP ---
	sig(`yealink|\bsip-t\d{2}|polycom|poly (vvx|ccx|edge|trio)|\bvvx ?\d{3}|soundpoint|soundstation|realpresence|grandstream|\bgxp\d{4}|\bgrp\d{4}|\bgxv\d{4}|\bht8\d{2}\b|\bucm\d{4}|\bsnom|gigaset|cisco (ip phone|cp-|spa\d{3}|unified ip)|\bcp-\d{4}|\bspa\d{3}\b|\bsep[0-9a-f]{12}\b|avaya|mitel|aastra|ip touch|fanvil|\bhtek\b|openscape|openstage|\bkx-(hdv|ut|tgp|ns)|audiocodes|sangoma|digium|asterisk|freepbx|\b3cx\b|\bwazo\b|\bxivo\b|issabel|elastix|fusionpbx|freeswitch|kamailio|opensips|ip ?pbx|\bipbx\b|\bpabx\b|\bpbx\b|\bvoip\b|sip ?(phone|gateway|server|proxy)|t[eé]l[eé]phone ip|ip ?phone|dect (base|station|ip)|analog telephone adapt|\bobi\d{3}|obihai|pap2t|door ?phone`, m.TypeVoIP, 85),

	// --- Onduleurs et énergie ---
	sig(`smart-?ups|back-?ups|\bapc\b|symmetra|powerchute|network management card|\bap9\d{3}\b|\bups\b|onduleur|eaton.*(ups|5[a-z]{1,2} ?\d|9[a-z]{1,2} ?\d)|powerware|liebert|vertiv|cyberpower|riello|socomec|tripp ?lite|powerwalker|salicru|\bpdu\b|power distribution|netbotz|raritan|servertech|network ups tools|wattbox`, m.TypeUPS, 85),

	// --- Objets connectés et domotique ---
	sig(`shelly|tasmota|sonoff|esphome|\besp(8266|32|easy)|\besp[-_][0-9a-f]{6}\b|\bwled\b|\btuya\b|smart ?life|tapo (p|l|h|s)\d|\bkasa\b|\bhs1\d{2}\b|\bkp\d{3}\b|philips hue|hue bridge|\bhue\b|tr[aå]dfri|dirigera|homekit|home ?assistant|\bhass\b|homebridge|domoticz|jeedom|openhab|iobroker|zigbee|z-?wave|deconz|conbee|smartthings|hubitat|\bhomey\b|fibaro|netatmo|\btado\b|nest (thermostat|protect)|ecobee|thermostat|smart ?plug|prise connect|smart ?(bulb|light|lock|sensor|meter)|ampoule|\blifx\b|nanoleaf|yeelight|\bwiz\b|govee|meross|switchbot|aqara|\bmiio\b|roborock|roomba|irobot|dyson|aspirateur|somfy|tahoma|connexoon|velux|legrand|bticino|delta dore|tydom|eedomus|enocean|\bknx\b|loxone|control4|crestron|lutron|broadlink|harmony hub|chamberlain|rachio|linky|teleinfo|zlinky|enphase|solaredge|fronius|sunny ?boy|victron|venus ?os|powerwall|wallbox|ev ?charger|borne de recharge|openevse|\beasee\b|weather ?station|station m[eé]t[eé]o|ecowitt|purpleair|awair|airthings|air ?purifier|opensprinkler|gardena|heat ?pump|pompe [aà] chaleur|daikin|melcloud|thinq|\bmiele\b|iotawatt|octoprint|prusa|bambu|creality|klipper|mainsail|fluidd|iot ?(gateway|hub|device)|^watch\d`, m.TypeIoT, 78),

	// --- Industriel ---
	sig(`simatic|\bs7-\d{3,4}|siemens (plc|logo|sinamics|ruggedcom)|logo! ?\d|modicon|allen-?bradley|rockwell|controllogix|compactlogix|micrologix|powerflex|\bwago\b|beckhoff|twincat|phoenix contact|omron (nj|nx|cj|cp)|melsec|codesys|\bplc\b|automate|\bhmi\b|\bscada\b|modbus|profinet|bacnet|variateur|moxa|\bnport\b|\bmgate\b|advantech|\badam-\d{4}|lantronix|\bxport\b|serial (device )?server|red lion|weidm[uü]ller|keyence|cognex|fanuc|\bkuka\b|yaskawa|danfoss|bosch rexroth|\bfesto\b|anybus|\bewon\b|netbiter`, m.TypeIndustrial, 82),

	// --- Serveurs ---
	sig(`windows server|server (2008|2012|2016|2019|2022|2025)|microsoft-iis|exchange server|active directory|domain controller|sql server|sharepoint`, m.TypeServer, 75, "Windows Server"),
	sig(`\bidrac\b|\bilo\b|integrated lights-out|\bipmi\b|\bbmc\b|supermicro|poweredge|proliant|thinksystem|primergy|\bcimc\b|xclarity|openbmc|megarac`, m.TypeServer, 80),
	sig(`ubuntu|debian|centos|rocky linux|almalinux|red hat|\brhel\b|fedora|\bsuse\b|\bsles\b|oracle linux`, m.TypeServer, 45, "Linux"),
	sig(`freebsd|openbsd|netbsd|solaris|\baix\b|hp-ux`, m.TypeServer, 50),
	sig(`cpanel|plesk|webmin|virtualmin|ispconfig|cockpit|portainer|kubernetes|\bk3s\b|rancher|openshift|nextcloud|owncloud|gitlab|gitea|jenkins|grafana|prometheus|zabbix|nagios|icinga|centreon|librenms|observium|\bcacti\b|\bprtg\b|kibana|splunk|graylog|pi-?hole|adguard|zimbra|roundcube|mailcow|plex media server|jellyfin|\bemby\b|minio|proxmox backup|unifi (controller|network)|omada controller|\buisp\b|wazuh|rabbitmq|mongodb|mariadb|postgresql|influxdb|haproxy|traefik|apache tomcat|wildfly|weblogic`, m.TypeServer, 62),

	// --- Ordinateurs ---
	sig(`^(macbook|imac|macmini|macpro|macstudio|mac\d{1,2},)`, m.TypeComputer, 92, "macOS", "Apple"),
	sig(`macbook|\bimac\b|mac ?mini|mac ?pro|mac ?studio|macos|mac os x`, m.TypeComputer, 85, "macOS", "Apple"),
	sig(`windows (10|11|7|8|xp|vista)|\bwin(10|11)\b|microsoft windows`, m.TypeComputer, 72, "Windows"),
	sig(`workstation|poste de travail|desktop|laptop|notebook|thinkpad|thinkcentre|ideapad|latitude|optiplex|inspiron|\bxps\b|vostro|elitebook|probook|zbook|elitedesk|prodesk|pavilion|\bomen\b|surface (pro|laptop|book|go|studio)|chromebook|chrome ?os|\bnuc\d|intel nuc|zenbook|vivobook|linux mint|manjaro|arch linux|pop!?_os`, m.TypeComputer, 72),
	sig(`raspberry ?pi|raspbian`, m.TypeComputer, 60, "Linux", "Raspberry Pi"),

	// --- Téléphones et tablettes ---
	sig(`iphone`, m.TypePhone, 92, "iOS", "Apple"),
	sig(`ipad`, m.TypeTablet, 92, "iPadOS", "Apple"),
	sig(`galaxy[- ]?(s|a|z|note|m|f|j)\d|galaxy[- ]?(note|z ?(fold|flip))|\bsm-[sagnfmj]\d{3}|pixel[- ]?\d|oneplus|redmi|\bpoco\b|\bmi ?\d{1,2}[a-z]?\b|huawei[-_ ](p|mate|nova|y)\d|honor[-_ ]\d|oppo[-_ ](find|reno|a\d)|realme|moto[-_ ]?[gex]\d?|xperia|fairphone|nothing phone|android[-_ ][0-9a-f]{8,}|smartphone`, m.TypePhone, 82, "Android"),
	sig(`galaxy[- ]?tab|\bsm-[tx]\d{3}|mediapad|matepad|lenovo tab|fire (hd|7|8|10|max)|kindle|android tablet|tablette|\btablet\b`, m.TypeTablet, 82, "Android"),
}

// hostSignatures : motifs appliqués aux noms d'hôte uniquement.
var hostSignatures = []signature{
	sig(`^(desktop|laptop)-[a-z0-9]{7}$`, m.TypeComputer, 88, "Windows"),
	sig(`^win-[a-z0-9]{11}$`, m.TypeServer, 60, "Windows Server"),
	sig(`^(pc|poste|ws|wks)[-_]?[a-z0-9]`, m.TypeComputer, 55),
	sig(`^(srv|server|serveur|dc|ad|sql|exch|mail|web|app|db|file|fs|backup|vm|esx|pve|k8s|docker|nas)[-_]?\d*([-_.]|$)`, m.TypeServer, 55),
	sig(`^(sw|switch|commut)[-_]?[a-z0-9]`, m.TypeSwitch, 65),
	sig(`^(ap|wap|wifi|borne)[-_]?[a-z0-9]`, m.TypeAccessPoint, 60),
	sig(`^(rtr|router|routeur|gw|gateway|fw|firewall)[-_]?[a-z0-9]*`, m.TypeRouter, 60),
	sig(`^(cam|camera|ipcam|nvr|dvr)[-_]?[a-z0-9]*`, m.TypeCamera, 70),
	sig(`^(imp|imprimante|printer|print|copieur|mfp)[-_]?[a-z0-9]*`, m.TypePrinter, 70),
	sig(`^(ups|onduleur|pdu)[-_]?[a-z0-9]*`, m.TypeUPS, 70),
	sig(`^(tel|phone|sip|voip|ipbx|pbx)[-_]?\d`, m.TypeVoIP, 60),
	sig(`^(hp|npi|brn|brw|epson|canon|km|rnp|xrx|lxk|et00|sec)[0-9a-f]{6,12}$`, m.TypePrinter, 88),
	sig(`^sep[0-9a-f]{12}$`, m.TypeVoIP, 90, "", "Cisco"),
	sig(`^(esp|shelly|tasmota|sonoff|wled|tuya|tapo|kasa|hue|ring|nest|echo|amazon|lwip|wiz|meross|yeelink|zhimi|chuangmi|roborock)[-_]`, m.TypeIoT, 75),
	sig(`^(lgwebostv|samsung-tv|bravia|roku|chromecast|firetv|androidtv|shield)`, m.TypeTV, 85),
	sig(`^(diskstation|synology|qnap|truenas|freenas|unraid|omv|mycloud|readynas)`, m.TypeNAS, 85),
	sig(`^(unifi|ubnt|uap|usw|udm)`, m.TypeAccessPoint, 40, "", "Ubiquiti"),
	sig(`^(mikrotik|routerboard)`, m.TypeRouter, 70, "RouterOS", "MikroTik"),
	sig(`^(livebox|freebox|bbox|sfr|fritz|speedport|openwrt|pfsense|opnsense|edgerouter)`, m.TypeRouter, 80),
	sig(`^(ps[345]|playstation|xbox|nintendo)`, m.TypeConsole, 88),
}

// vendorPrior associe un constructeur (nom court) à un type probable. Le
// score reste modéré : c'est un indice, pas une preuve.
type vendorPrior struct {
	re    *regexp.Regexp
	typ   string
	score int
}

func vp(pattern, typ string, score int) vendorPrior {
	return vendorPrior{regexp.MustCompile(`(?i)` + pattern), typ, score}
}

var vendorPriors = []vendorPrior{
	vp(`^(hikvision|dahua|axis|reolink|amcrest|vivotek|mobotix|hanwha|uniview|foscam|ezviz|arlo)`, m.TypeCamera, 80),
	vp(`^ring\b`, m.TypeCamera, 55),
	vp(`^(sonos)`, m.TypeSpeaker, 90),
	vp(`^(bose|devialet|bluesound|denon|marantz|harman|libratone)`, m.TypeSpeaker, 72),
	vp(`^(roku|vizio|hisense|tcl|skyworth|vestel)`, m.TypeTV, 70),
	vp(`^(sony playstation|nintendo)`, m.TypeConsole, 88),
	vp(`^(synology|qnap|asustor|terramaster|drobo)`, m.TypeNAS, 85),
	vp(`^(western digital|buffalo|seagate|netapp)`, m.TypeNAS, 50),
	vp(`^(brother|lexmark|kyocera|ricoh|xerox|konica minolta|oki|zebra|sharp|toshiba tec|riso|pantum)`, m.TypePrinter, 68),
	vp(`^(canon|epson)`, m.TypePrinter, 55),
	vp(`^(yealink|polycom|poly|grandstream|snom|gigaset|mitel|aastra|avaya|fanvil|htek|audiocodes|sangoma|digium|obihai|akuvox)`, m.TypeVoIP, 80),
	vp(`^(apc|eaton|riello|socomec|cyberpower|vertiv|liebert|tripp)`, m.TypeUPS, 65),
	vp(`^(fortinet|palo alto|sophos|watchguard|sonicwall|stormshield|check point|barracuda)`, m.TypeFirewall, 72),
	vp(`^(mikrotik|draytek|teltonika|peplink|avm|freebox|sagemcom|arcadyan|technicolor|askey|sercomm|zte|vantiva|compal|kaon|bouygues|iliad|sfr|orange)`, m.TypeRouter, 55),
	vp(`^(tp-link|netgear|d-link|zyxel|linksys|belkin|asus|tenda|mercusys|actiontec|eero|huawei)`, m.TypeRouter, 28),
	vp(`^(ruckus|aruba|cambium|engenius|mist|aerohive|extreme|ubiquiti|cisco meraki)`, m.TypeAccessPoint, 45),
	vp(`^(juniper|arista|brocade|mellanox|allied|netonix|hpe)`, m.TypeSwitch, 40),
	vp(`^cisco`, m.TypeSwitch, 30),
	vp(`^(espressif|tuya|shelly|itead|hi-flying|bouffalo|beken|ai-thinker|philips hue|nest|ecobee|netatmo|tado|lifx|nanoleaf|meross|wyze|switchbot|aqara|lumi|xiaomi|yeelight|roborock|irobot|dyson|somfy|legrand|withings|fitbit|garmin|sonoff|broadlink|tesla|enphase|solaredge|silicon lab|telink|nordic|particle|rachio|chamberlain|ikea|signify|lutron|wiz)`, m.TypeIoT, 62),
	vp(`^(texas instruments|microchip|realtek semi|azurewave|murata|lite-on|quectel|fn-link|shenzhen)`, m.TypeIoT, 22),
	vp(`^(oneplus|oppo|vivo|motorola|hmd|fairphone|nothing|realme|tecno|infinix|honor|zte mobile)`, m.TypePhone, 62),
	vp(`^(samsung)`, m.TypePhone, 25),
	vp(`^(amazon)`, m.TypeSpeaker, 35),
	vp(`^(google)`, m.TypeTV, 28),
	vp(`^(lg)`, m.TypeTV, 30),
	vp(`^(nvidia)`, m.TypeTV, 30),
	vp(`^(dell|lenovo|intel|asus|msi|gigabyte|acer|micro-star|asrock|pegatron|wistron|quanta|compal|clevo|framework|razer|elitegroup|biostar|hp$|microsoft)`, m.TypeComputer, 38),
	vp(`^(raspberry pi)`, m.TypeComputer, 55),
	vp(`^(supermicro|inspur|hpe$|fujitsu)`, m.TypeServer, 50),
	vp(`^(siemens|rockwell|beckhoff|wago|phoenix contact|moxa|schneider electric|omron|advantech|lantronix|b&r|pilz|sick|keyence|abb|mitsubishi electric)`, m.TypeIndustrial, 62),
	vp(`^(vmware|proxmox|xensource|parallels|nutanix)`, m.TypeVM, 60),
}

// mdnsTypes associe un type de service DNS-SD à un type d'équipement.
var mdnsTypes = map[string]struct {
	typ   string
	score int
}{
	"_ipp._tcp": {m.TypePrinter, 88}, "_ipps._tcp": {m.TypePrinter, 88}, "_printer._tcp": {m.TypePrinter, 85},
	"_pdl-datastream._tcp": {m.TypePrinter, 85}, "_scanner._tcp": {m.TypePrinter, 70}, "_uscan._tcp": {m.TypePrinter, 75},
	"_uscans._tcp": {m.TypePrinter, 75}, "_privet._tcp": {m.TypePrinter, 60}, "_ipp-usb._tcp": {m.TypePrinter, 80},
	"_airplay._tcp": {m.TypeTV, 40}, "_raop._tcp": {m.TypeSpeaker, 40},
	"_googlecast._tcp": {m.TypeTV, 55}, "_androidtvremote2._tcp": {m.TypeTV, 88}, "_amzn-wplay._tcp": {m.TypeTV, 60},
	"_viziocast._tcp": {m.TypeTV, 85}, "_mediaremotetv._tcp": {m.TypeTV, 85}, "_nvstream._tcp": {m.TypeComputer, 50},
	"_sonos._tcp": {m.TypeSpeaker, 92}, "_spotify-connect._tcp": {m.TypeSpeaker, 50}, "_soundtouch._tcp": {m.TypeSpeaker, 88},
	"_bose._tcp": {m.TypeSpeaker, 85}, "_heos-audio._tcp": {m.TypeSpeaker, 85}, "_musc._tcp": {m.TypeSpeaker, 75},
	"_apple-mobdev2._tcp": {m.TypePhone, 80}, "_apple-mobdev._tcp": {m.TypePhone, 80}, "_rdlink._tcp": {m.TypePhone, 55},
	"_workstation._tcp": {m.TypeComputer, 60}, "_rfb._tcp": {m.TypeComputer, 55}, "_teamviewer._tcp": {m.TypeComputer, 55},
	"_afpovertcp._tcp": {m.TypeComputer, 35}, "_smb._tcp": {m.TypeComputer, 25}, "_sftp-ssh._tcp": {m.TypeComputer, 30},
	"_ssh._tcp": {m.TypeComputer, 25}, "_adisk._tcp": {m.TypeNAS, 55}, "_nfs._tcp": {m.TypeNAS, 40},
	"_hap._tcp": {m.TypeIoT, 70}, "_hap._udp": {m.TypeIoT, 70}, "_homekit._tcp": {m.TypeIoT, 65}, "_matter._tcp": {m.TypeIoT, 75},
	"_matterc._udp": {m.TypeIoT, 75}, "_meshcop._udp": {m.TypeIoT, 55}, "_hue._tcp": {m.TypeIoT, 90},
	"_esphomelib._tcp": {m.TypeIoT, 90}, "_shelly._tcp": {m.TypeIoT, 90}, "_miio._udp": {m.TypeIoT, 85},
	"_ewelink._tcp": {m.TypeIoT, 85}, "_wled._tcp": {m.TypeIoT, 90}, "_elg._tcp": {m.TypeIoT, 80},
	"_home-assistant._tcp": {m.TypeIoT, 70}, "_mqtt._tcp": {m.TypeIoT, 45}, "_tplink._tcp": {m.TypeIoT, 45},
	"_octoprint._tcp": {m.TypeIoT, 80}, "_dyson_mqtt._tcp": {m.TypeIoT, 88}, "_aqara._tcp": {m.TypeIoT, 85},
	"_aqara-setup._tcp": {m.TypeIoT, 85}, "_leap._tcp": {m.TypeIoT, 70}, "_lutron._tcp": {m.TypeIoT, 80},
	"_axis-video._tcp": {m.TypeCamera, 92}, "_rtsp._tcp": {m.TypeCamera, 55}, "_psia._tcp": {m.TypeCamera, 85},
	"_nut._tcp": {m.TypeUPS, 70}, "_sip._udp": {m.TypeVoIP, 60}, "_sip._tcp": {m.TypeVoIP, 60},
	"_xbox._tcp": {m.TypeConsole, 85},
}

// upnpTypes : fragments de deviceType UPnP (comparaison en minuscules).
var upnpTypes = []struct {
	contains string
	typ      string
	score    int
}{
	{"internetgatewaydevice", m.TypeRouter, 90},
	{"wandevice", m.TypeRouter, 85},
	{"wanconnectiondevice", m.TypeRouter, 85},
	{"wlanaccesspointdevice", m.TypeAccessPoint, 85},
	{"wfadevice", m.TypeAccessPoint, 50},
	{"zoneplayer", m.TypeSpeaker, 92},
	{"mediarenderer", m.TypeTV, 55},
	{"dial", m.TypeTV, 70},
	{"roku", m.TypeTV, 90},
	{"remotecontrolreceiver", m.TypeTV, 80},
	{"tvdevice", m.TypeTV, 85},
	{"mediaserver", m.TypeNAS, 35},
	{"printer", m.TypePrinter, 88},
	{"scanner", m.TypePrinter, 70},
	{"digitalsecuritycamera", m.TypeCamera, 88},
	{"networkcamera", m.TypeCamera, 88},
	{"controllee", m.TypeIoT, 85},
	{"lighting", m.TypeIoT, 75},
	{"hvac", m.TypeIoT, 75},
	{"binarylight", m.TypeIoT, 75},
	{"dimmablelight", m.TypeIoT, 75},
	{"x_ms_mediareceiver", m.TypeConsole, 50},
}
