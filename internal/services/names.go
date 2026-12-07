package services

import "github.com/altzone/lanterne/internal/model"

// ServiceName retourne le nom usuel du service pour un port ("" si inconnu).
func ServiceName(port int) string { return portNames[port] }

// portNames : noms usuels par port TCP. Les noms sont ceux que Identify
// retourne aussi quand il confirme le service.
var portNames = map[int]string{
	7: "echo", 9: "discard", 13: "daytime", 19: "chargen",
	20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 26: "smtp",
	37: "time", 43: "whois", 49: "tacacs", 53: "dns", 79: "finger",
	80: "http", 81: "http", 82: "http", 83: "http", 84: "http", 85: "http",
	88: "kerberos", 102: "s7comm", 106: "pop3pw", 110: "pop3", 111: "rpcbind",
	113: "ident", 119: "nntp", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
	179: "bgp", 199: "smux", 264: "bgmp", 389: "ldap", 427: "slp",
	443: "https", 444: "https", 445: "smb", 464: "kpasswd", 465: "smtps",
	502: "modbus", 512: "exec", 513: "login", 514: "shell", 515: "lpd",
	543: "klogin", 544: "kshell", 548: "afp", 554: "rtsp", 587: "smtp",
	593: "http-rpc-epmap", 623: "ipmi", 631: "ipp", 636: "ldaps", 646: "ldp",
	789: "redlion", 873: "rsync", 902: "vmware-auth", 990: "ftps", 992: "telnets",
	993: "imaps", 995: "pop3s",
	1080: "socks", 1099: "rmiregistry", 1194: "openvpn", 1433: "mssql",
	1434: "mssql-monitor", 1521: "oracle", 1720: "h323", 1723: "pptp",
	1755: "wms", 1801: "msmq", 1880: "http", 1883: "mqtt", 1900: "upnp",
	1911: "niagara-fox", 1935: "rtmp", 2000: "cisco-sccp", 2049: "nfs",
	2082: "http", 2083: "https", 2086: "http", 2087: "https", 2121: "ftp",
	2181: "zookeeper", 2222: "ssh", 2323: "telnet", 2375: "docker", 2376: "docker",
	2379: "etcd", 2404: "iec-104", 2525: "smtp",
	3000: "http", 3128: "http-proxy", 3260: "iscsi", 3268: "ldap", 3269: "ldaps",
	3283: "apple-remote-desktop", 3306: "mysql", 3389: "rdp", 3493: "nut",
	3689: "daap", 4369: "epmd", 4443: "https", 4786: "cisco-smart-install",
	4840: "opcua", 4899: "radmin", 4911: "niagara-fox",
	5000: "http", 5001: "https", 5009: "airport-admin", 5060: "sip", 5061: "sips",
	5222: "xmpp", 5269: "xmpp-server", 5357: "wsdapi", 5432: "postgresql",
	5555: "adb", 5601: "http", 5631: "pcanywhere", 5666: "nrpe", 5672: "amqp",
	5800: "vnc-http", 5801: "vnc-http", 5900: "vnc", 5901: "vnc", 5902: "vnc",
	5984: "couchdb", 5985: "winrm", 5986: "winrm",
	6000: "x11", 6379: "redis", 6443: "https", 6667: "irc",
	7000: "airplay", 7001: "http", 7070: "http", 7443: "https", 7547: "tr-069",
	8000: "http", 8001: "http", 8002: "https", 8006: "https", 8008: "http",
	8009: "ajp13", 8010: "http", 8043: "https", 8080: "http", 8081: "http",
	8082: "http", 8083: "http", 8084: "http", 8085: "http", 8086: "http",
	8087: "http", 8088: "http", 8089: "http", 8090: "http", 8096: "http",
	8123: "http", 8181: "http", 8200: "http", 8291: "winbox", 8443: "https",
	8554: "rtsp", 8728: "mikrotik-api", 8729: "mikrotik-api-ssl", 8834: "https",
	8880: "http", 8883: "mqtts", 8888: "http",
	9000: "http", 9001: "http", 9080: "http", 9090: "http", 9091: "http",
	9092: "kafka", 9100: "jetdirect", 9101: "jetdirect", 9102: "jetdirect",
	9103: "jetdirect", 9200: "http", 9300: "elasticsearch", 9418: "git",
	9443: "https", 9600: "omron-fins", 9999: "http",
	10000: "http", 10001: "ubnt-discovery", 10050: "zabbix-agent",
	10051: "zabbix-server", 10250: "https", 10443: "https", 11211: "memcached",
	15672: "http", 16992: "http", 16993: "https", 17988: "ilo-virtual-media",
	20000: "dnp3", 27017: "mongodb", 32400: "http", 34567: "dvr-xm",
	37777: "dahua-dvr", 44818: "ethernet-ip", 49152: "upnp", 49153: "upnp",
	49154: "upnp", 61616: "activemq", 62078: "iphone-sync",
}

// staticInfo décrit un port reconnu sans rien lui envoyer.
type staticInfo struct {
	service, product string
	typ, vendor, os  string
}

// passivePorts : services binaires qui ne parlent pas en premier et pour
// lesquels une requête générique n'apprendrait rien.
var passivePorts = map[int]staticInfo{
	135:   {service: "msrpc", product: "Microsoft RPC", os: "Windows"},
	593:   {service: "http-rpc-epmap", product: "Microsoft RPC over HTTP", os: "Windows"},
	8291:  {service: "winbox", product: "MikroTik Winbox", typ: model.TypeRouter, vendor: "MikroTik", os: "RouterOS"},
	62078: {service: "iphone-sync", product: "Apple lockdownd", vendor: "Apple", os: "iOS"},
	37777: {service: "dahua-dvr", product: "Dahua DVR/NVR", typ: model.TypeCamera, vendor: "Dahua"},
	34567: {service: "dvr-xm", product: "Xiongmai DVR", typ: model.TypeCamera},
}

// httpFirstPorts : ports où l'on tente HTTP en clair sans attendre de bannière.
var httpFirstPorts = map[int]bool{
	80: true, 81: true, 82: true, 83: true, 84: true, 85: true,
	591: true, 1880: true, 2082: true, 2086: true, 3000: true, 3128: true,
	5000: true, 5357: true, 5601: true, 5800: true, 5801: true, 5984: true,
	5985: true, 7000: true, 7001: true, 7070: true, 7080: true, 7547: true,
	8000: true, 8001: true, 8008: true, 8010: true, 8080: true, 8081: true,
	8082: true, 8083: true, 8084: true, 8085: true, 8086: true, 8087: true,
	8088: true, 8089: true, 8090: true, 8096: true, 8099: true, 8100: true,
	8123: true, 8181: true, 8200: true, 8222: true, 8500: true, 8800: true,
	8880: true, 8888: true, 8899: true, 9000: true, 9001: true, 9080: true,
	9090: true, 9091: true, 9200: true, 9981: true, 9999: true, 10000: true,
	15672: true, 16992: true, 18080: true, 32400: true, 49152: true,
	49153: true, 49154: true,
}

// tlsFirstPorts : ports où l'on tente d'abord une poignée de main TLS.
var tlsFirstPorts = map[int]bool{
	443: true, 444: true, 465: true, 990: true, 992: true, 993: true, 995: true,
	2083: true, 2087: true, 2376: true, 4343: true, 4443: true, 5001: true,
	5986: true, 6443: true, 7443: true, 8002: true, 8006: true, 8043: true,
	8443: true, 8834: true, 9443: true, 10250: true, 10443: true, 16993: true,
	55443: true,
}

// bannerOverTLSPorts : ports TLS où le serveur parle en premier.
var bannerOverTLSPorts = map[int]bool{465: true, 990: true, 992: true, 993: true, 995: true}

// tlsServiceNames : nom du service quand le protocole est encapsulé dans TLS.
var tlsServiceNames = map[string]string{
	"pop3": "pop3s", "imap": "imaps", "smtp": "smtps", "ftp": "ftps",
	"telnet": "telnets", "ldap": "ldaps", "mqtt": "mqtts", "sip": "sips",
	"http": "https",
}
