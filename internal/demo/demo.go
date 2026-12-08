// Package demo fabrique un réseau fictif mais réaliste, pour découvrir
// l'interface sans lancer de scan (et pour les captures d'écran).
package demo

import (
	"fmt"
	"time"

	"github.com/altzone/lanterne/internal/classify"
	m "github.com/altzone/lanterne/internal/model"
)

func tcp(n int, service string) m.Port { return m.Port{Number: n, Proto: "tcp", Service: service} }

func web(n int, secure bool, title, server string) m.Port {
	p := m.Port{Number: n, Proto: "tcp", Service: "http", TLS: secure, HTTP: &m.HTTPInfo{Status: 200, Title: title, Server: server}}
	if secure {
		p.Service = "https"
	}
	return p
}

func ssh(banner string) m.Port {
	return m.Port{Number: 22, Proto: "tcp", Service: "ssh", Product: "OpenSSH", Banner: banner}
}

func cert(cn, issuer string, sans []string, from, to time.Time, selfSigned bool, sig string, bits int) *m.CertInfo {
	now := time.Now()
	return &m.CertInfo{
		Subject: "CN=" + cn, CommonName: cn, Issuer: "CN=" + issuer, IssuerCN: issuer, SANs: sans,
		NotBefore: from, NotAfter: to, DaysLeft: int(to.Sub(now).Hours() / 24), Expired: to.Before(now),
		SelfSigned: selfSigned, SigAlg: sig, KeyType: "RSA", KeyBits: bits,
		Serial: "4A:1F:9C:02:7E:55:D0:13", SHA256: "9F2C61A07B5E4D18C3A2F06E7D914B5C8A3E2F1D0B9C8A7F6E5D4C3B2A190817",
	}
}

func versions(ssl3, tls10, tls11, tls12, tls13 bool) []m.TLSVersion {
	return []m.TLSVersion{
		{Name: "SSL 2.0", Supported: false, Tested: true},
		{Name: "SSL 3.0", Supported: ssl3, Tested: true},
		{Name: "TLS 1.0", Supported: tls10, Tested: true},
		{Name: "TLS 1.1", Supported: tls11, Tested: true},
		{Name: "TLS 1.2", Supported: tls12, Tested: true},
		{Name: "TLS 1.3", Supported: tls13, Tested: true},
	}
}

func port(sw, name string, idx, macs int) *m.SwitchPort {
	return &m.SwitchPort{SwitchID: "mac:48:A9:8A:2C:10:02", SwitchIP: "192.168.1.2", SwitchName: sw, IfIndex: idx, IfName: name, VLAN: 1, MACCount: macs}
}

// gateway décrit ce qu'un routeur dont l'UPnP est activé laisse lire.
func gateway(now time.Time) *m.GatewayInfo {
	yes := true
	return &m.GatewayInfo{
		Source: "upnp+nat-pmp", ExternalIP: "82.64.12.190", ConnectionStatus: "Connected", ConnectionType: "IP_Routed",
		WANAccessType: "Ethernet", LinkStatus: "Up", UptimeSeconds: 3564000, NATEnabled: &yes,
		UpstreamBps: 700_000_000, DownstreamBps: 2_000_000_000, BytesSent: 91277431002, BytesReceived: 884213377121,
		DNSServers:        []string{"9.9.9.9", "149.112.112.112"},
		AllowsPortMapping: true,
		PortMappings: []m.PortMapping{
			{Protocol: "TCP", ExternalPort: 443, InternalClient: "192.168.1.8", InternalPort: 443, Description: "traefik", Enabled: true},
			{Protocol: "UDP", ExternalPort: 51820, InternalClient: "192.168.1.8", InternalPort: 51820, Description: "WireGuard", Enabled: true},
			{Protocol: "TCP", ExternalPort: 32400, InternalClient: "192.168.1.5", InternalPort: 32400, Description: "Plex Media Server", Enabled: true},
			{Protocol: "TCP", ExternalPort: 6881, InternalClient: "192.168.1.20", InternalPort: 6881, Description: "qBittorrent/4.6.5", Enabled: true, LeaseSeconds: 3600},
			{Protocol: "UDP", ExternalPort: 6881, InternalClient: "192.168.1.20", InternalPort: 6881, Description: "qBittorrent/4.6.5", Enabled: true, LeaseSeconds: 3600},
			{Protocol: "TCP", ExternalPort: 5001, InternalClient: "192.168.1.5", InternalPort: 5001, Description: "DSM", Enabled: false},
		},
		Services: []m.UPnPService{
			{Type: "urn:schemas-upnp-org:service:WANIPConnection:1", ID: "urn:upnp-org:serviceId:WANIPConn1", Device: "WANConnectionDevice",
				Actions: []string{"AddPortMapping", "DeletePortMapping", "ForceTermination", "GetConnectionTypeInfo", "GetExternalIPAddress", "GetGenericPortMappingEntry", "GetNATRSIPStatus", "GetSpecificPortMappingEntry", "GetStatusInfo", "RequestConnection", "SetConnectionType"},
				Values: []m.UPnPValue{
					{Action: "GetStatusInfo", Name: "NewConnectionStatus", Value: "Connected"},
					{Action: "GetStatusInfo", Name: "NewLastConnectionError", Value: "ERROR_NONE"},
					{Action: "GetStatusInfo", Name: "NewUptime", Value: "3564000"},
					{Action: "GetConnectionTypeInfo", Name: "NewConnectionType", Value: "IP_Routed"},
					{Action: "GetConnectionTypeInfo", Name: "NewPossibleConnectionTypes", Value: "IP_Routed"},
					{Action: "GetNATRSIPStatus", Name: "NewRSIPAvailable", Value: "0"},
					{Action: "GetNATRSIPStatus", Name: "NewNATEnabled", Value: "1"},
					{Action: "GetExternalIPAddress", Name: "NewExternalIPAddress", Value: "82.64.12.190"},
				}},
			{Type: "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1", ID: "urn:upnp-org:serviceId:WANCommonIFC1", Device: "WANDevice",
				Actions: []string{"GetCommonLinkProperties", "GetTotalBytesReceived", "GetTotalBytesSent", "GetTotalPacketsReceived", "GetTotalPacketsSent"},
				Values: []m.UPnPValue{
					{Action: "GetCommonLinkProperties", Name: "NewWANAccessType", Value: "Ethernet"},
					{Action: "GetCommonLinkProperties", Name: "NewLayer1UpstreamMaxBitRate", Value: "700000000"},
					{Action: "GetCommonLinkProperties", Name: "NewLayer1DownstreamMaxBitRate", Value: "2000000000"},
					{Action: "GetCommonLinkProperties", Name: "NewPhysicalLinkStatus", Value: "Up"},
					{Action: "GetTotalBytesSent", Name: "NewTotalBytesSent", Value: "91277431002"},
					{Action: "GetTotalBytesReceived", Name: "NewTotalBytesReceived", Value: "884213377121"},
					{Action: "GetTotalPacketsSent", Name: "NewTotalPacketsSent", Value: "311904512"},
					{Action: "GetTotalPacketsReceived", Name: "NewTotalPacketsReceived", Value: "702113877"},
				}},
		},
		NATPMP:      &m.NATPMPInfo{ExternalIP: "82.64.12.190", EpochSeconds: 3564012},
		CollectedAt: now,
	}
}

// routing décrit le routage du routeur de démonstration : une passerelle
// virtuelle VRRP, OSPF vers le commutateur et le site distant, deux sessions
// BGP dont une tombée, et la table de routage qui en résulte.
func routing() *m.SNMPRouting {
	return &m.SNMPRouting{
		Redundancy: []m.FHRPGroup{{
			Protocol: "VRRP", Group: 1, IfIndex: 10, IfName: "bridge", State: "Master", Priority: 200, Preempt: true,
			VirtualIPs: []string{"192.168.1.254"}, VirtualMAC: "00:00:5E:00:01:01", MasterIP: "192.168.1.1", UptimeSeconds: 3563400,
		}},
		OSPF: &m.OSPFInfo{
			RouterID: "10.255.255.1", Enabled: true, ASBorder: true,
			Areas: []m.OSPFArea{{ID: "0.0.0.0", Kind: "normal", SPFRuns: 37, LSACount: 14}},
			Interfaces: []m.OSPFInterface{
				{IP: "10.255.0.1", IfIndex: 12, Area: "0.0.0.0", Kind: "point-to-point", State: "Point-to-Point", Cost: 100, Priority: 1, HelloSeconds: 10, DeadSeconds: 40},
				{IP: "192.168.1.1", IfIndex: 10, Area: "0.0.0.0", Kind: "broadcast", State: "DR", Cost: 10, Priority: 100, HelloSeconds: 10, DeadSeconds: 40, DesignatedIP: "192.168.1.1", BackupIP: "192.168.1.2"},
			},
			Neighbors: []m.OSPFNeighbor{
				{IP: "10.255.0.2", RouterID: "10.255.255.10", State: "Full", Priority: 1, Events: 12},
				{IP: "192.168.1.2", RouterID: "10.255.255.2", State: "Full", Priority: 1, Events: 6},
			},
		},
		BGP: &m.BGPInfo{
			LocalAS: 65001, RouterID: "10.255.255.1",
			Peers: []m.BGPPeer{
				{IP: "10.255.0.2", RemoteAS: 65010, RouterID: "10.255.255.10", State: "Established", EstablishedSeconds: 1047600, InUpdates: 214, OutUpdates: 187, LocalIP: "10.255.0.1"},
				{IP: "10.255.4.2", RemoteAS: 65020, State: "Active", LocalIP: "10.255.4.1"},
			},
		},
		Routes: []m.SNMPRoute{
			{Dest: "0.0.0.0/0", NextHop: "82.64.12.254", IfIndex: 1, IfName: "ether1", Proto: "static", Kind: "remote", Metric: 1},
			{Dest: "10.20.0.0/24", NextHop: "10.255.0.2", IfIndex: 12, IfName: "wg-lyon", Proto: "ospf", Kind: "remote", Metric: 110, AgeSeconds: 1047500},
			{Dest: "10.30.0.0/24", NextHop: "10.255.0.2", IfIndex: 12, IfName: "wg-lyon", Proto: "bgp", Kind: "remote", Metric: 20, AgeSeconds: 1047300},
			{Dest: "10.255.0.0/30", IfIndex: 12, IfName: "wg-lyon", Proto: "local", Kind: "local"},
			{Dest: "82.64.12.0/24", IfIndex: 1, IfName: "ether1", Proto: "local", Kind: "local"},
			{Dest: "192.168.1.0/24", IfIndex: 10, IfName: "bridge", Proto: "local", Kind: "local"},
			{Dest: "192.168.50.0/24", NextHop: "192.168.1.2", IfIndex: 10, IfName: "bridge", Proto: "ospf", Kind: "remote", Metric: 20, AgeSeconds: 3562000},
		},
	}
}

// Snapshot retourne le réseau de démonstration, classé et prêt à afficher.
func Snapshot() m.Snapshot {
	now := time.Now()
	day := 24 * time.Hour
	started := now.Add(-42 * time.Second)

	ifaces := func(n int, up map[int]bool, uplink int) []m.SNMPInterface {
		out := make([]m.SNMPInterface, 0, n)
		for i := 1; i <= n; i++ {
			ifc := m.SNMPInterface{
				Index: i, Name: fmt.Sprintf("ether%d", i), Type: 6, TypeName: "ethernetCsmacd", MTU: 1500,
				AdminUp: true, OperUp: up[i], MAC: fmt.Sprintf("48:A9:8A:2C:10:%02X", i+1),
			}
			if up[i] {
				ifc.SpeedMbps = 1000
				ifc.InOctets = uint64(i) * 918273645
				ifc.OutOctets = uint64(i) * 1827364554
			}
			if i == uplink {
				ifc.Alias = "Liaison routeur"
				ifc.SpeedMbps = 10000
			}
			out = append(out, ifc)
		}
		return out
	}

	devices := []m.Device{
		{
			IP: "192.168.1.1", MAC: "48:A9:8A:2C:10:01", IsGateway: true, RTTMs: 0.6, TTL: 64,
			Sources: []string{"arp", "icmp", "igd", "mndp", "nat-pmp", "snmp", "ssdp", "tcp"},
			Names:   []m.NameRecord{{Source: "snmp", Name: "gw-bureau"}, {Source: "mndp", Name: "gw-bureau"}, {Source: "dns", Name: "router.lan"}},
			Model:   "RB5009UG+S+", Firmware: "7.16.1", Serial: "HEX09A7KQ2M",
			Announcements: []m.VendorDiscovery{{Protocol: "mndp", Name: "gw-bureau", Model: "RB5009UG+S+", Platform: "MikroTik", Version: "7.16.1 (stable)", MAC: "48:A9:8A:2C:10:01",
				Fields: map[string]string{"uptime": "41d 6h", "interface": "bridge", "software-id": "QX7B-M1RL"}}},
			Ports: []m.Port{
				{Number: 22, Proto: "tcp", Service: "ssh", Product: "MikroTik RouterOS sshd", Banner: "SSH-2.0-ROSSSH"},
				tcp(53, "dns"), web(80, false, "RouterOS router configuration page", ""), web(443, true, "RouterOS router configuration page", ""),
				tcp(8291, "winbox"),
			},
			TLS: []m.TLSReport{{
				Port: 443, NegotiatedVersion: "TLS 1.3", NegotiatedCipher: "TLS_AES_256_GCM_SHA384",
				Cert:     cert("192.168.1.1", "192.168.1.1", []string{"192.168.1.1"}, now.Add(-200*day), now.Add(165*day), true, "SHA256-RSA", 2048),
				Versions: versions(false, false, false, true, true), HostnameOK: true, Deep: true, Grade: "B", CheckedAt: now,
				TrustError: "certificat auto-signé",
				Issues:     []m.TLSIssue{{Severity: m.SeverityWarning, Code: "self_signed"}},
			}},
			SNMP: &m.SNMPInfo{
				Version: "2c", Community: "public", Port: 161, SysName: "gw-bureau", SysDescr: "RouterOS RB5009UG+S+",
				SysObjectID: "1.3.6.1.4.1.14988.1", SysLocation: "Baie technique", SysContact: "admin@exemple.fr",
				UptimeSeconds: 3564000, EnterpriseID: 14988, EnterpriseName: "MikroTik", Model: "RB5009UG+S+",
				Serial: "HEX09A7KQ2M", Firmware: "7.16.1", IPForwarding: true, BridgePorts: 8,
				Interfaces: []m.SNMPInterface{
					{Index: 1, Name: "ether1", Alias: "WAN fibre", Type: 6, TypeName: "ethernetCsmacd", MTU: 1500, SpeedMbps: 2500, AdminUp: true, OperUp: true, MAC: "48:A9:8A:2C:10:00", InOctets: 884213377121, OutOctets: 91277431002, IPs: []string{"82.64.12.190/24"}},
					{Index: 2, Name: "ether2", Alias: "Vers sw-baie", Type: 6, TypeName: "ethernetCsmacd", MTU: 1500, SpeedMbps: 1000, AdminUp: true, OperUp: true, MAC: "48:A9:8A:2C:10:01", InOctets: 71277431002, OutOctets: 804213377121},
					{Index: 3, Name: "ether3", Type: 6, TypeName: "ethernetCsmacd", MTU: 1500, AdminUp: true, OperUp: false},
					{Index: 9, Name: "sfp-sfpplus1", Type: 6, TypeName: "ethernetCsmacd", MTU: 1500, AdminUp: true, OperUp: false},
					{Index: 10, Name: "bridge", Type: 209, TypeName: "bridge", MTU: 1500, AdminUp: true, OperUp: true, IPs: []string{"192.168.1.1/24"}},
					{Index: 12, Name: "wg-lyon", Alias: "Site de Lyon", Type: 131, TypeName: "tunnel", MTU: 1420, AdminUp: true, OperUp: true, InOctets: 9127743100, OutOctets: 4213377121, IPs: []string{"10.255.0.1/30"}},
				},
				Routing:     routing(),
				Topology:    &m.SNMPTopology{CollectedAt: now},
				CollectedAt: now,
			},
			UPnP: []m.UPnPDevice{{Location: "http://192.168.1.1:2828/gateway_description.xml", Server: "MikroTik UPnP/1.0 MiniUPnPd/1.3", DeviceType: "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
				FriendlyName: "MikroTik Router", Manufacturer: "MikroTik", ModelName: "Router OS", UDN: "uuid:UUID-MIKROTIK-INTERNET-GATEWAY-DEVICE-"}},
			Gateway:   gateway(now),
			Neighbors: []m.Neighbor{{Protocol: "lldp", Source: "snmp", LocalPort: "ether2", LocalIfIndex: 2, ChassisID: "48:A9:8A:2C:10:02", PortID: "ether24", SysName: "sw-baie", SysDescr: "MikroTik RouterOS 7.16.1 CRS328-24P-4S+", Platform: "CRS328-24P-4S+", MgmtIPs: []string{"192.168.1.2"}, Capabilities: []string{"bridge", "router"}}},
			FirstSeen: now.Add(-212 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.2", MAC: "48:A9:8A:2C:10:02", RTTMs: 0.8, TTL: 64,
			Sources: []string{"arp", "icmp", "mndp", "snmp", "tcp"},
			Names:   []m.NameRecord{{Source: "snmp", Name: "sw-baie"}},
			Model:   "CRS328-24P-4S+", Firmware: "7.16.1", Serial: "D5440F8A21C7",
			Announcements: []m.VendorDiscovery{{Protocol: "mndp", Name: "sw-baie", Model: "CRS328-24P-4S+", Platform: "MikroTik", Version: "7.16.1 (stable)"}},
			Ports:         []m.Port{{Number: 22, Proto: "tcp", Service: "ssh", Banner: "SSH-2.0-ROSSSH"}, web(80, false, "RouterOS router configuration page", ""), tcp(8291, "winbox")},
			SNMP: &m.SNMPInfo{
				Version: "2c", Community: "public", Port: 161, SysName: "sw-baie", SysDescr: "RouterOS CRS328-24P-4S+",
				SysObjectID: "1.3.6.1.4.1.14988.1", SysLocation: "Baie technique", UptimeSeconds: 7689600, EnterpriseID: 14988,
				EnterpriseName: "MikroTik", Model: "CRS328-24P-4S+", Serial: "D5440F8A21C7", Firmware: "7.16.1", BridgePorts: 28,
				Interfaces: ifaces(24, map[int]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true, 7: true, 8: true, 9: true, 10: true, 12: true, 13: true, 14: true, 17: true, 18: true, 21: true, 24: true}, 24),
				Topology: &m.SNMPTopology{CollectedAt: now, FDB: []m.FDBEntry{
					{MAC: "00:11:32:C4:7A:1E", IfIndex: 2, IfName: "ether2", VLAN: 1}, {MAC: "3C:EC:EF:5B:20:A4", IfIndex: 3, IfName: "ether3", VLAN: 1},
					{MAC: "F4:39:09:8D:11:C2", IfIndex: 7, IfName: "ether7", VLAN: 1}, {MAC: "80:5E:C0:3A:9B:F1", IfIndex: 12, IfName: "ether12", VLAN: 20},
				}},
				CollectedAt: now,
			},
			Neighbors: []m.Neighbor{
				{Protocol: "lldp", Source: "snmp", LocalPort: "ether24", LocalIfIndex: 24, ChassisID: "48:A9:8A:2C:10:01", PortID: "ether2", SysName: "gw-bureau", Platform: "RB5009UG+S+", MgmtIPs: []string{"192.168.1.1"}, Capabilities: []string{"bridge", "router"}},
				{Protocol: "lldp", Source: "snmp", LocalPort: "ether5", LocalIfIndex: 5, ChassisID: "F4:92:BF:71:0C:3D", PortID: "eth0", SysName: "ap-etage", SysDescr: "U6-Pro, 6.6.77", MgmtIPs: []string{"192.168.1.3"}, Capabilities: []string{"bridge", "wlan-ap"}},
				{Protocol: "lldp", Source: "snmp", LocalPort: "ether12", LocalIfIndex: 12, ChassisID: "192.168.1.70", PortID: "80:5E:C0:3A:9B:F1", SysName: "SIP-T46S", SysDescr: "Yealink SIP-T46S 66.86.0.15", MgmtIPs: []string{"192.168.1.70"}, Capabilities: []string{"phone", "bridge"}, VLAN: 20},
			},
			Attachment: &m.SwitchPort{SwitchID: "mac:48:A9:8A:2C:10:01", SwitchIP: "192.168.1.1", SwitchName: "gw-bureau", IfIndex: 2, IfName: "ether2", MACCount: 1},
			FirstSeen:  now.Add(-212 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.3", MAC: "F4:92:BF:71:0C:3D", RTTMs: 1.1, TTL: 64,
			Sources: []string{"arp", "icmp", "ubnt", "tcp"},
			Names:   []m.NameRecord{{Source: "ubnt", Name: "ap-etage"}},
			Model:   "U6-Pro", Firmware: "6.6.77",
			Announcements: []m.VendorDiscovery{{Protocol: "ubnt", Name: "ap-etage", Model: "U6-Pro", Platform: "UniFi", Version: "6.6.77.15402", MAC: "F4:92:BF:71:0C:3D", Fields: map[string]string{"essid": "Bureau, Bureau-Invites"}}},
			Ports:         []m.Port{ssh("SSH-2.0-dropbear_2020.81")},
			Attachment:    port("sw-baie", "ether5", 5, 1),
			FirstSeen:     now.Add(-180 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.5", MAC: "00:11:32:C4:7A:1E", RTTMs: 0.4, TTL: 64,
			Sources: []string{"arp", "icmp", "mdns", "netbios", "ssdp", "tcp"},
			Names:   []m.NameRecord{{Source: "netbios", Name: "NAS-BUREAU"}, {Source: "mdns", Name: "nas-bureau.local"}},
			NetBIOS: &m.NetBIOSInfo{Name: "NAS-BUREAU", Workgroup: "WORKGROUP", FileServer: true, MAC: "00:11:32:C4:7A:1E"},
			MDNS: []m.MDNSService{
				{Instance: "NAS-BUREAU", Type: "_smb._tcp", Host: "nas-bureau.local", Port: 445},
				{Instance: "NAS-BUREAU", Type: "_afpovertcp._tcp", Host: "nas-bureau.local", Port: 548},
				{Instance: "NAS-BUREAU", Type: "_adisk._tcp", Host: "nas-bureau.local", Port: 9, TXT: map[string]string{"sys": "adVF=0x100"}},
				{Instance: "NAS-BUREAU", Type: "_http._tcp", Host: "nas-bureau.local", Port: 5000, TXT: map[string]string{"vendor": "Synology", "model": "DS923+"}},
			},
			UPnP:  []m.UPnPDevice{{Location: "http://192.168.1.5:5000/ssdp/desc-DSM-eth0.xml", Server: "Synology/DSM/192.168.1.5", DeviceType: "urn:schemas-upnp-org:device:Basic:1", FriendlyName: "NAS-BUREAU (DS923+)", Manufacturer: "Synology", ModelName: "DS923+", SerialNumber: "2280TQR4X91K2"}},
			Model: "DS923+", Serial: "2280TQR4X91K2",
			Ports: []m.Port{
				ssh("SSH-2.0-OpenSSH_8.2"), web(80, false, "", "nginx"), tcp(139, "netbios-ssn"), web(443, true, "", "nginx"),
				{Number: 445, Proto: "tcp", Service: "smb", Extra: map[string]string{"smb.dialect": "3.1.1", "smb.signing": "enabled"}},
				tcp(548, "afp"), web(5000, false, "Synology DiskStation - NAS-BUREAU", "nginx"), web(5001, true, "Synology DiskStation - NAS-BUREAU", "nginx"),
			},
			TLS: []m.TLSReport{{
				Port: 5001, NegotiatedVersion: "TLS 1.3", NegotiatedCipher: "TLS_AES_256_GCM_SHA384", ALPN: "h2",
				Cert:     cert("nas.exemple.fr", "R11", []string{"nas.exemple.fr"}, now.Add(-28*day), now.Add(62*day), false, "SHA256-RSA", 2048),
				Versions: versions(false, false, false, true, true), Trusted: true, HostnameOK: false, NamesTested: []string{"192.168.1.5", "NAS-BUREAU", "nas-bureau.local"},
				Deep: true, Grade: "B", CheckedAt: now,
				Issues: []m.TLSIssue{{Severity: m.SeverityWarning, Code: "hostname_mismatch", Detail: "nas.exemple.fr"}},
			}},
			Shares: &m.ShareScan{Auth: m.ShareAuthGuest, Server: "NAS-BUREAU", CollectedAt: now, Shares: []m.Share{
				{Protocol: m.ShareSMB, Name: "public", Kind: m.ShareKindDisk, Comment: "Dépôt commun", Access: m.ShareAccessRead},
				{Protocol: m.ShareSMB, Name: "video", Kind: m.ShareKindDisk, Access: m.ShareAccessRead},
				{Protocol: m.ShareSMB, Name: "photo", Kind: m.ShareKindDisk, Access: m.ShareAccessDenied},
				{Protocol: m.ShareSMB, Name: "homes", Kind: m.ShareKindDisk, Comment: "user home", Access: m.ShareAccessDenied},
				{Protocol: m.ShareSMB, Name: "sauvegardes", Kind: m.ShareKindDisk, Comment: "Sauvegardes des postes", Access: m.ShareAccessDenied},
				{Protocol: m.ShareSMB, Name: "IPC$", Kind: m.ShareKindIPC, Comment: "IPC Service ()", Hidden: true},
				{Protocol: m.ShareAFP, Name: "TimeMachine", Kind: m.ShareKindDisk},
				{Protocol: m.ShareADisk, Name: "TimeMachine", Kind: m.ShareKindTimeMachine},
			}},
			Attachment: port("sw-baie", "ether2", 2, 1),
			FirstSeen:  now.Add(-340 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.6", MAC: "3C:EC:EF:5B:20:A4", RTTMs: 0.5, TTL: 64,
			Sources: []string{"arp", "icmp", "tcp"},
			Names:   []m.NameRecord{{Source: "dns", Name: "pve1.lan"}},
			Ports: []m.Port{
				ssh("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"),
				{Number: 8006, Proto: "tcp", Service: "https", Product: "Proxmox VE", TLS: true, HTTP: &m.HTTPInfo{Status: 200, Title: "pve1 - Proxmox Virtual Environment", Server: "pve-api-daemon/3.0"}},
			},
			TLS: []m.TLSReport{{
				Port: 8006, NegotiatedVersion: "TLS 1.3", NegotiatedCipher: "TLS_AES_256_GCM_SHA384",
				Cert:     cert("pve1.lan", "Proxmox Virtual Environment", []string{"pve1.lan", "192.168.1.6"}, now.Add(-400*day), now.Add(330*day), false, "SHA256-RSA", 2048),
				Versions: versions(false, false, false, true, true), HostnameOK: true, Deep: true, Grade: "B", CheckedAt: now,
				TrustError: "autorité de certification inconnue",
				Issues:     []m.TLSIssue{{Severity: m.SeverityWarning, Code: "untrusted_chain", Detail: "Proxmox Virtual Environment"}},
			}},
			Attachment: port("sw-baie", "ether3", 3, 4),
			FirstSeen:  now.Add(-300 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.7", MAC: "BC:24:11:3A:5E:07", RTTMs: 0.7, TTL: 128,
			Sources: []string{"arp", "icmp", "netbios", "tcp"},
			Names:   []m.NameRecord{{Source: "netbios", Name: "SRV-AD01"}, {Source: "dns", Name: "srv-ad01.bureau.lan"}},
			NetBIOS: &m.NetBIOSInfo{Name: "SRV-AD01", Workgroup: "BUREAU", DomainController: true, FileServer: true},
			Ports: []m.Port{
				tcp(53, "dns"), tcp(88, "kerberos"), tcp(135, "msrpc"), tcp(139, "netbios-ssn"),
				{Number: 389, Proto: "tcp", Service: "ldap", Product: "Active Directory", Extra: map[string]string{"ldap.domain": "bureau.lan"}},
				{Number: 445, Proto: "tcp", Service: "smb", Extra: map[string]string{"smb.dialect": "3.1.1", "smb.signing": "required", "ntlm.computer": "SRV-AD01", "ntlm.domain": "BUREAU", "ntlm.dnsDomain": "bureau.lan", "ntlm.osBuild": "10.0.20348"}},
				{Number: 636, Proto: "tcp", Service: "ldaps", TLS: true},
				{Number: 3389, Proto: "tcp", Service: "rdp", TLS: true, Extra: map[string]string{"rdp.nla": "required"}},
			},
			TLS: []m.TLSReport{{
				Port: 636, NegotiatedVersion: "TLS 1.2", NegotiatedCipher: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
				Cert:     cert("srv-ad01.bureau.lan", "bureau-SRV-AD01-CA", []string{"srv-ad01.bureau.lan"}, now.Add(-390*day), now.Add(-25*day), false, "SHA256-RSA", 2048),
				Versions: versions(false, true, true, true, false), HostnameOK: true, Deep: true, Grade: "F", CheckedAt: now,
				TrustError: "certificat expiré",
				Issues: []m.TLSIssue{
					{Severity: m.SeverityCritical, Code: "cert_expired", Detail: now.Add(-25 * day).Format("2006-01-02")},
					{Severity: m.SeverityWarning, Code: "tls10_enabled"}, {Severity: m.SeverityWarning, Code: "tls11_enabled"},
					{Severity: m.SeverityWarning, Code: "untrusted_chain", Detail: "bureau-SRV-AD01-CA"},
					{Severity: m.SeverityInfo, Code: "no_tls13"},
				},
			}},
			Shares: &m.ShareScan{Auth: m.ShareAuthSession, User: `BUREAU\j.martin`, Server: "SRV-AD01", CollectedAt: now, Shares: []m.Share{
				{Protocol: m.ShareSMB, Name: "ADMIN$", Kind: m.ShareKindDisk, Comment: "Administration à distance", Hidden: true, Access: m.ShareAccessDenied},
				{Protocol: m.ShareSMB, Name: "C$", Kind: m.ShareKindDisk, Comment: "Partage par défaut", Hidden: true, Access: m.ShareAccessDenied},
				{Protocol: m.ShareSMB, Name: "Commun", Kind: m.ShareKindDisk, Comment: "Documents partagés du bureau", Access: m.ShareAccessRead},
				{Protocol: m.ShareSMB, Name: "Compta", Kind: m.ShareKindDisk, Access: m.ShareAccessDenied},
				{Protocol: m.ShareSMB, Name: "IPC$", Kind: m.ShareKindIPC, Comment: "IPC distant", Hidden: true},
				{Protocol: m.ShareSMB, Name: "NETLOGON", Kind: m.ShareKindDisk, Comment: "Partage de serveur d'accès", Access: m.ShareAccessRead},
				{Protocol: m.ShareSMB, Name: "Scans", Kind: m.ShareKindDisk, Comment: "Numérisations des copieurs", Access: m.ShareAccessRead},
				{Protocol: m.ShareSMB, Name: "SYSVOL", Kind: m.ShareKindDisk, Comment: "Partage de serveur d'accès", Access: m.ShareAccessRead},
			}},
			FirstSeen: now.Add(-290 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.8", MAC: "BC:24:11:9F:02:D3", RTTMs: 0.6, TTL: 64,
			Sources: []string{"arp", "icmp", "tcp"},
			Names:   []m.NameRecord{{Source: "dns", Name: "docker01.lan"}},
			Ports: []m.Port{
				ssh("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"), web(80, false, "301 Moved Permanently", "nginx/1.24.0"),
				{Number: 443, Proto: "tcp", Service: "https", Product: "nginx", Version: "1.24.0", TLS: true, HTTP: &m.HTTPInfo{Status: 200, Title: "Nextcloud", Server: "nginx/1.24.0"}},
				{Number: 9443, Proto: "tcp", Service: "https", Product: "Portainer", TLS: true, HTTP: &m.HTTPInfo{Status: 200, Title: "Portainer"}},
			},
			TLS: []m.TLSReport{{
				Port: 443, ServerName: "docker01.lan", NegotiatedVersion: "TLS 1.3", NegotiatedCipher: "TLS_AES_128_GCM_SHA256", ALPN: "h2",
				Cert:     cert("cloud.exemple.fr", "R10", []string{"cloud.exemple.fr"}, now.Add(-78*day), now.Add(12*day), false, "SHA256-RSA", 2048),
				Versions: versions(false, false, false, true, true), Trusted: true, HostnameOK: false, Deep: true, Grade: "C", CheckedAt: now,
				Issues: []m.TLSIssue{
					{Severity: m.SeverityWarning, Code: "cert_expiring_soon", Detail: "12"},
					{Severity: m.SeverityWarning, Code: "hostname_mismatch", Detail: "cloud.exemple.fr"},
				},
			}},
			FirstSeen: now.Add(-120 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.10", MAC: "F4:39:09:8D:11:C2", RTTMs: 2.3, TTL: 64,
			Sources: []string{"arp", "icmp", "mdns", "snmp", "wsd", "tcp"},
			Names:   []m.NameRecord{{Source: "snmp", Name: "NPI8D11C2"}, {Source: "mdns", Name: "NPI8D11C2.local"}},
			MDNS: []m.MDNSService{
				{Instance: "HP LaserJet Pro M404dn [8D11C2]", Type: "_ipp._tcp", Host: "NPI8D11C2.local", Port: 631, TXT: map[string]string{"ty": "HP LaserJet Pro M404dn", "usb_mfg": "HP", "usb_mdl": "HP LaserJet Pro M404dn", "pdl": "application/pdf,application/postscript", "color": "F", "duplex": "T"}},
				{Instance: "HP LaserJet Pro M404dn [8D11C2]", Type: "_pdl-datastream._tcp", Host: "NPI8D11C2.local", Port: 9100},
			},
			WSD:   &m.WSDInfo{Types: []string{"PrintDeviceType", "ScanDeviceType"}, XAddrs: []string{"http://192.168.1.10:3911/"}, Manufacturer: "HP", ModelName: "HP LaserJet Pro M404dn"},
			Model: "HP LaserJet Pro M404dn", Serial: "PHCB412345", Firmware: "002_2310A",
			Ports: []m.Port{
				web(80, false, "HP LaserJet Pro M404dn", "HP HTTP Server; HP LaserJet Pro M404dn"),
				web(443, true, "HP LaserJet Pro M404dn", "HP HTTP Server; HP LaserJet Pro M404dn"),
				tcp(515, "lpd"), {Number: 631, Proto: "tcp", Service: "ipp", Extra: map[string]string{"ipp.model": "HP LaserJet Pro M404dn"}},
				{Number: 9100, Proto: "tcp", Service: "jetdirect", Extra: map[string]string{"pjl.id": "HP LaserJet Pro M404dn"}},
			},
			TLS: []m.TLSReport{{
				Port: 443, NegotiatedVersion: "TLS 1.2", NegotiatedCipher: "TLS_RSA_WITH_AES_128_CBC_SHA",
				Cert:     cert("NPI8D11C2", "NPI8D11C2", []string{"NPI8D11C2", "192.168.1.10"}, now.Add(-900*day), now.Add(2750*day), true, "SHA256-RSA", 2048),
				Versions: versions(false, true, true, true, false), HostnameOK: true, Deep: true, Grade: "C", CheckedAt: now,
				WeakCiphers: []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA"},
				TrustError:  "certificat auto-signé",
				Issues: []m.TLSIssue{
					{Severity: m.SeverityWarning, Code: "self_signed"}, {Severity: m.SeverityWarning, Code: "tls10_enabled"},
					{Severity: m.SeverityWarning, Code: "tls11_enabled"}, {Severity: m.SeverityWarning, Code: "weak_cipher", Detail: "TLS_RSA_WITH_3DES_EDE_CBC_SHA"},
					{Severity: m.SeverityInfo, Code: "long_validity", Detail: "3650"}, {Severity: m.SeverityInfo, Code: "no_tls13"},
				},
			}},
			SNMP: &m.SNMPInfo{
				Version: "2c", Community: "public", Port: 161, SysName: "NPI8D11C2", SysDescr: "HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM JSI24090012",
				SysObjectID: "1.3.6.1.4.1.11.2.3.9.1", UptimeSeconds: 932000, EnterpriseID: 11, EnterpriseName: "HP", Model: "HP LaserJet Pro M404dn", Serial: "PHCB412345",
				Printer: &m.PrinterInfo{Model: "HP LaserJet Pro M404dn", Status: "idle", PageCount: 48213,
					Supplies: []m.PrinterSupply{{Name: "Cartouche noire HP CF259X", Type: "toner", Color: "black", Level: 34, Max: 100, Percent: 34}}},
				CollectedAt: now,
			},
			Attachment: port("sw-baie", "ether7", 7, 1),
			FirstSeen:  now.Add(-260 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.11", MAC: "30:05:5C:A7:44:19", RTTMs: 3.8, TTL: 64,
			Sources: []string{"arp", "icmp", "mdns", "snmp", "tcp"},
			Names:   []m.NameRecord{{Source: "mdns", Name: "BRW30055CA74419.local"}},
			MDNS:    []m.MDNSService{{Instance: "Brother MFC-L3770CDW series", Type: "_ipp._tcp", Host: "BRW30055CA74419.local", Port: 631, TXT: map[string]string{"ty": "Brother MFC-L3770CDW series", "color": "T", "duplex": "T"}}, {Instance: "Brother MFC-L3770CDW series", Type: "_uscan._tcp", Port: 80}},
			Model:   "Brother MFC-L3770CDW",
			Ports:   []m.Port{web(80, false, "Brother MFC-L3770CDW series", "debut/1.30"), tcp(515, "lpd"), tcp(631, "ipp"), tcp(9100, "jetdirect")},
			SNMP: &m.SNMPInfo{
				Version: "2c", Community: "public", Port: 161, SysName: "BRW30055CA74419", SysDescr: "Brother NC-8900w, Firmware Ver.1.52",
				EnterpriseID: 2435, EnterpriseName: "Brother", Model: "Brother MFC-L3770CDW series", UptimeSeconds: 211000,
				Printer: &m.PrinterInfo{Model: "Brother MFC-L3770CDW series", Status: "idle", PageCount: 9120, Alerts: []string{"Toner jaune faible"},
					Supplies: []m.PrinterSupply{
						{Name: "Toner noir", Type: "toner", Color: "black", Level: 71, Max: 100, Percent: 71},
						{Name: "Toner cyan", Type: "toner", Color: "cyan", Level: 48, Max: 100, Percent: 48},
						{Name: "Toner magenta", Type: "toner", Color: "magenta", Level: 52, Max: 100, Percent: 52},
						{Name: "Toner jaune", Type: "toner", Color: "yellow", Level: 8, Max: 100, Percent: 8},
						{Name: "Tambour", Type: "drum", Level: 83, Max: 100, Percent: 83},
					}},
				CollectedAt: now,
			},
			FirstSeen: now.Add(-95 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.20", MAC: "A4:BB:6D:52:E8:0B", RTTMs: 0.9, TTL: 128,
			Sources: []string{"arp", "icmp", "netbios", "wsd", "tcp"},
			Names:   []m.NameRecord{{Source: "netbios", Name: "DESKTOP-7K2QH1P"}, {Source: "dns", Name: "DESKTOP-7K2QH1P.bureau.lan"}},
			NetBIOS: &m.NetBIOSInfo{Name: "DESKTOP-7K2QH1P", Workgroup: "BUREAU", FileServer: true},
			WSD:     &m.WSDInfo{Types: []string{"Computer"}},
			Ports: []m.Port{tcp(135, "msrpc"), tcp(139, "netbios-ssn"),
				{Number: 445, Proto: "tcp", Service: "smb", Extra: map[string]string{"smb.dialect": "3.1.1", "ntlm.computer": "DESKTOP-7K2QH1P", "ntlm.domain": "BUREAU", "ntlm.osBuild": "10.0.22631"}},
				{Number: 3389, Proto: "tcp", Service: "rdp", TLS: true, Extra: map[string]string{"rdp.nla": "required"}}},
			Shares: &m.ShareScan{Auth: m.ShareAuthSession, User: `BUREAU\j.martin`, Server: "DESKTOP-7K2QH1P", CollectedAt: now, Shares: []m.Share{
				{Protocol: m.ShareSMB, Name: "ADMIN$", Kind: m.ShareKindDisk, Comment: "Administration à distance", Hidden: true, Access: m.ShareAccessDenied},
				{Protocol: m.ShareSMB, Name: "C$", Kind: m.ShareKindDisk, Comment: "Partage par défaut", Hidden: true, Access: m.ShareAccessDenied},
				{Protocol: m.ShareSMB, Name: "HP LaserJet Pro M404dn", Kind: m.ShareKindPrinter, Comment: "Imprimante de l'accueil"},
				{Protocol: m.ShareSMB, Name: "IPC$", Kind: m.ShareKindIPC, Comment: "IPC distant", Hidden: true},
				{Protocol: m.ShareSMB, Name: "Users", Kind: m.ShareKindDisk, Access: m.ShareAccessRead},
			}},
			Attachment: port("sw-baie", "ether9", 9, 1),
			FirstSeen:  now.Add(-150 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.21", MAC: "8C:17:59:D0:6A:F2", RTTMs: 4.2, TTL: 128,
			Sources:   []string{"arp", "icmp", "netbios", "tcp"},
			Names:     []m.NameRecord{{Source: "netbios", Name: "LAPTOP-R3M9XQ2"}},
			NetBIOS:   &m.NetBIOSInfo{Name: "LAPTOP-R3M9XQ2", Workgroup: "BUREAU"},
			Ports:     []m.Port{tcp(135, "msrpc"), {Number: 445, Proto: "tcp", Service: "smb", Extra: map[string]string{"ntlm.computer": "LAPTOP-R3M9XQ2", "ntlm.osBuild": "10.0.26100"}}},
			FirstSeen: now.Add(-60 * day), Status: m.StatusChanged, Changes: []string{"ip:192.168.1.27→192.168.1.21"},
		},
		{
			IP: "192.168.1.22", MAC: "F0:18:98:4C:B1:7A", RTTMs: 5.1, TTL: 64,
			Sources: []string{"arp", "icmp", "mdns", "tcp"},
			Names:   []m.NameRecord{{Source: "mdns", Name: "MacBook-Pro-de-Claire.local"}},
			MDNS: []m.MDNSService{
				{Instance: "MacBook Pro de Claire", Type: "_device-info._tcp", TXT: map[string]string{"model": "MacBookPro18,3", "osxvers": "23"}},
				{Instance: "MacBook Pro de Claire", Type: "_airplay._tcp", Port: 7000, TXT: map[string]string{"model": "MacBookPro18,3"}},
				{Instance: "MacBook Pro de Claire", Type: "_ssh._tcp", Port: 22},
				{Instance: "MacBook Pro de Claire", Type: "_smb._tcp", Port: 445},
				{Instance: "MacBook Pro de Claire", Type: "_companion-link._tcp", Port: 49152},
			},
			Ports: []m.Port{ssh("SSH-2.0-OpenSSH_9.6"), {Number: 445, Proto: "tcp", Service: "smb", Extra: map[string]string{"smb.dialect": "3.1.1", "smb.signing": "enabled"}},
				tcp(5000, "airplay"), tcp(7000, "airplay")},
			Shares: &m.ShareScan{Auth: m.ShareAuthGuest, Server: "MacBook-Pro-de-Claire", CollectedAt: now, Shares: []m.Share{
				{Protocol: m.ShareSMB, Name: "Dossier public de Claire", Kind: m.ShareKindDisk, Access: m.ShareAccessRead},
				{Protocol: m.ShareSMB, Name: "IPC$", Kind: m.ShareKindIPC, Hidden: true},
			}},
			FirstSeen: now.Add(-88 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.30", MAC: "DA:A1:19:5C:33:07", RTTMs: 18.4, TTL: 64,
			Sources:   []string{"arp", "icmp", "tcp"},
			Names:     []m.NameRecord{{Source: "dns", Name: "iPhone-de-Marie.lan"}},
			Ports:     []m.Port{tcp(62078, "iphone-sync")},
			FirstSeen: now.Add(-45 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.31", MAC: "5E:7B:42:0D:9A:C6", RTTMs: 24.9, TTL: 64,
			Sources:   []string{"arp", "icmp"},
			Names:     []m.NameRecord{{Source: "dns", Name: "Galaxy-S23.lan"}},
			FirstSeen: now.Add(-31 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.32", MAC: "A6:3F:D8:71:2E:54", RTTMs: 11.2, TTL: 64,
			Sources:   []string{"arp", "icmp", "mdns", "tcp"},
			Names:     []m.NameRecord{{Source: "mdns", Name: "iPad-Salon.local"}},
			MDNS:      []m.MDNSService{{Instance: "iPad Salon", Type: "_companion-link._tcp", Port: 49153, TXT: map[string]string{"rpmd": "iPad13,4"}}},
			Ports:     []m.Port{tcp(62078, "iphone-sync")},
			FirstSeen: now.Add(-70 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.33", MAC: "7A:C4:0E:B9:63:1D", RTTMs: 31.0, TTL: 64,
			Sources:   []string{"arp"},
			FirstSeen: now.Add(-3 * time.Minute), Status: m.StatusNew,
		},
		{
			IP: "192.168.1.40", MAC: "64:95:6C:2B:D4:8E", RTTMs: 2.9, TTL: 64,
			Sources:   []string{"arp", "icmp", "ssdp", "mdns", "tcp"},
			Names:     []m.NameRecord{{Source: "upnp", Name: "[LG] webOS TV OLED55C3"}, {Source: "dns", Name: "LGwebOSTV.lan"}},
			UPnP:      []m.UPnPDevice{{Server: "WebOS/1.5 UPnP/1.0", DeviceType: "urn:schemas-upnp-org:device:MediaRenderer:1", FriendlyName: "[LG] webOS TV OLED55C3", Manufacturer: "LG Electronics", ModelName: "OLED55C36LC", ST: []string{"urn:dial-multiscreen-org:service:dial:1"}}},
			MDNS:      []m.MDNSService{{Instance: "[LG] webOS TV OLED55C3", Type: "_airplay._tcp", Port: 7000, TXT: map[string]string{"model": "OLED55C36LC", "manufacturer": "LG"}}},
			Ports:     []m.Port{tcp(3000, "webos"), tcp(3001, "webos-ssl"), tcp(7000, "airplay"), tcp(9998, "")},
			FirstSeen: now.Add(-200 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.41", MAC: "F4:F5:D8:A2:07:C5", RTTMs: 6.4, TTL: 64,
			Sources:   []string{"arp", "icmp", "mdns", "tcp"},
			Names:     []m.NameRecord{{Source: "mdns", Name: "Chromecast-Ultra-2f1a.local"}},
			MDNS:      []m.MDNSService{{Instance: "Chromecast-Ultra-2f1a", Type: "_googlecast._tcp", Port: 8009, TXT: map[string]string{"md": "Chromecast Ultra", "fn": "TV Réunion"}}},
			Ports:     []m.Port{tcp(8008, "http"), tcp(8009, "castv2"), tcp(8443, "https")},
			FirstSeen: now.Add(-190 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.42", MAC: "48:A6:B8:E1:90:3F", RTTMs: 7.8, TTL: 64,
			Sources:   []string{"arp", "icmp", "ssdp", "mdns", "tcp"},
			Names:     []m.NameRecord{{Source: "upnp", Name: "Accueil"}},
			UPnP:      []m.UPnPDevice{{Server: "Linux UPnP/1.0 Sonos/79.1-52290 (ZPS23)", DeviceType: "urn:schemas-upnp-org:device:ZonePlayer:1", FriendlyName: "Accueil", Manufacturer: "Sonos, Inc.", ModelName: "Sonos One SL", ModelNumber: "S22"}},
			MDNS:      []m.MDNSService{{Instance: "Sonos-48A6B8E1903F", Type: "_sonos._tcp", Port: 1443}, {Instance: "Accueil", Type: "_spotify-connect._tcp", Port: 1400}},
			Ports:     []m.Port{tcp(1400, "sonos"), tcp(1443, "sonos-ssl")},
			FirstSeen: now.Add(-170 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.43", MAC: "BC:60:A7:38:5D:E9", RTTMs: 3.3, TTL: 64,
			Sources:   []string{"arp", "icmp", "tcp"},
			Names:     []m.NameRecord{{Source: "dns", Name: "PS5-4E1.lan"}},
			Ports:     []m.Port{tcp(9295, "ps-remoteplay")},
			FirstSeen: now.Add(-20 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.50", MAC: "C0:56:E3:7F:41:B8", RTTMs: 1.9, TTL: 64,
			Sources:       []string{"arp", "icmp", "sadp", "wsd", "tcp"},
			Names:         []m.NameRecord{{Source: "sadp", Name: "cam-entree"}},
			Announcements: []m.VendorDiscovery{{Protocol: "sadp", Name: "cam-entree", Model: "DS-2CD2143G2-I", Platform: "Hikvision", Version: "V5.7.15 build 230313", MAC: "C0:56:E3:7F:41:B8", Fields: map[string]string{"serial": "DS-2CD2143G2-I20220817AAWRK12345678", "activated": "true"}}},
			WSD:           &m.WSDInfo{Types: []string{"NetworkVideoTransmitter"}, Scopes: []string{"onvif://www.onvif.org/type/video_encoder", "onvif://www.onvif.org/name/HIKVISION%20DS-2CD2143G2-I"}},
			Model:         "DS-2CD2143G2-I",
			Ports: []m.Port{web(80, false, "", "webserver"), web(443, true, "", "webserver"),
				{Number: 554, Proto: "tcp", Service: "rtsp", Product: "Hikvision RTSP", Extra: map[string]string{"rtsp.server": "Hikvision"}}, tcp(8000, "hikvision-sdk")},
			TLS: []m.TLSReport{{
				Port: 443, NegotiatedVersion: "TLS 1.2", NegotiatedCipher: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
				Cert:     cert("192.168.1.64", "192.168.1.64", nil, now.Add(-700*day), now.Add(2950*day), true, "SHA1-RSA", 1024),
				Versions: versions(false, true, true, true, false), HostnameOK: false, Deep: true, Grade: "F", CheckedAt: now,
				TrustError: "certificat auto-signé",
				Issues: []m.TLSIssue{
					{Severity: m.SeverityCritical, Code: "weak_key", Detail: "RSA 1024"}, {Severity: m.SeverityCritical, Code: "weak_signature", Detail: "SHA1-RSA"},
					{Severity: m.SeverityWarning, Code: "self_signed"}, {Severity: m.SeverityWarning, Code: "hostname_mismatch", Detail: "192.168.1.64"},
					{Severity: m.SeverityWarning, Code: "tls10_enabled"}, {Severity: m.SeverityWarning, Code: "tls11_enabled"},
				},
			}},
			Attachment: port("sw-baie", "ether17", 17, 1),
			FirstSeen:  now.Add(-230 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.51", MAC: "EC:71:DB:40:AA:13", RTTMs: 2.2, TTL: 64,
			Sources:    []string{"arp", "icmp", "wsd", "tcp"},
			Names:      []m.NameRecord{{Source: "dns", Name: "cam-parking.lan"}},
			WSD:        &m.WSDInfo{Types: []string{"NetworkVideoTransmitter"}, Manufacturer: "Reolink", ModelName: "RLC-810A"},
			Ports:      []m.Port{web(80, false, "Reolink", "nginx"), web(443, true, "Reolink", "nginx"), tcp(554, "rtsp"), tcp(9000, "")},
			Attachment: port("sw-baie", "ether18", 18, 1),
			FirstSeen:  now.Add(-110 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.60", MAC: "A8:03:2A:B7:1C:40", RTTMs: 9.6, TTL: 255,
			Sources:   []string{"arp", "icmp", "mdns", "tcp"},
			Names:     []m.NameRecord{{Source: "mdns", Name: "shellyplus1pm-a8032ab71c40.local"}},
			MDNS:      []m.MDNSService{{Instance: "shellyplus1pm-a8032ab71c40", Type: "_shelly._tcp", Port: 80, TXT: map[string]string{"app": "Plus1PM", "ver": "1.4.4", "gen": "2"}}, {Instance: "shellyplus1pm-a8032ab71c40", Type: "_http._tcp", Port: 80}},
			Ports:     []m.Port{web(80, false, "Shelly Plus 1PM", "")},
			FirstSeen: now.Add(-75 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.61", MAC: "EC:B5:FA:29:83:D7", RTTMs: 1.4, TTL: 64,
			Sources:   []string{"arp", "icmp", "mdns", "ssdp", "tcp"},
			Names:     []m.NameRecord{{Source: "upnp", Name: "Hue Bridge (192.168.1.61)"}},
			MDNS:      []m.MDNSService{{Instance: "Hue Bridge - 2983D7", Type: "_hue._tcp", Port: 443, TXT: map[string]string{"bridgeid": "ecb5fafffe2983d7", "modelid": "BSB002"}}},
			UPnP:      []m.UPnPDevice{{DeviceType: "urn:schemas-upnp-org:device:Basic:1", FriendlyName: "Hue Bridge (192.168.1.61)", Manufacturer: "Signify", ModelName: "Philips hue bridge 2015", ModelNumber: "BSB002"}},
			Ports:     []m.Port{web(80, false, "hue personal wireless lighting", "nginx"), web(443, true, "hue personal wireless lighting", "nginx")},
			FirstSeen: now.Add(-400 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.62", MAC: "84:F3:EB:6D:05:9C", RTTMs: 14.7, TTL: 255,
			Sources:   []string{"arp", "icmp", "tcp"},
			Names:     []m.NameRecord{{Source: "dns", Name: "tasmota-6D059C-1436.lan"}},
			Ports:     []m.Port{web(80, false, "Tasmota - Main Menu", "")},
			FirstSeen: now.Add(-2 * day), Status: m.StatusNew,
		},
		{
			IP: "192.168.1.70", MAC: "80:5E:C0:3A:9B:F1", RTTMs: 1.6, TTL: 64,
			Sources: []string{"arp", "icmp", "tcp"},
			Names:   []m.NameRecord{{Source: "lldp", Name: "SIP-T46S"}},
			Model:   "SIP-T46S", Firmware: "66.86.0.15",
			Ports:      []m.Port{web(80, false, "Yealink T46S Phone", ""), web(443, true, "Yealink T46S Phone", ""), tcp(5060, "sip")},
			Attachment: &m.SwitchPort{SwitchID: "mac:48:A9:8A:2C:10:02", SwitchIP: "192.168.1.2", SwitchName: "sw-baie", IfIndex: 12, IfName: "ether12", VLAN: 20, MACCount: 2},
			FirstSeen:  now.Add(-140 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.80", MAC: "00:C0:B7:D2:6E:11", RTTMs: 2.0, TTL: 64,
			Sources: []string{"arp", "icmp", "snmp", "tcp"},
			Names:   []m.NameRecord{{Source: "snmp", Name: "ups-baie"}},
			Model:   "Smart-UPS 1500", Serial: "AS2117340912",
			Ports: []m.Port{web(80, false, "APC | Log On", "APC Embedded Web Server"), tcp(23, "telnet")},
			SNMP: &m.SNMPInfo{
				Version: "1", Community: "public", Port: 161, SysName: "ups-baie", SysDescr: "APC Web/SNMP Management Card (MB:v4.1.0 PF:v6.8.2 PN:apc_hw05_aos_682.bin AF1:v6.8.0 AN1:apc_hw05_sumx_680.bin MN:AP9630 HR:08 SN: ZA2105012345 MD:01/28/2021)",
				EnterpriseID: 318, EnterpriseName: "APC", Model: "Smart-UPS 1500", Serial: "AS2117340912", UptimeSeconds: 12960000,
				UPS:         &m.UPSInfo{Model: "Smart-UPS 1500", BatteryStatus: "normal", ChargePercent: 100, RuntimeMinutes: 47, LoadPercent: 31},
				CollectedAt: now,
			},
			Attachment: port("sw-baie", "ether21", 21, 1),
			FirstSeen:  now.Add(-320 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.90", MAC: "DC:A6:32:8B:F0:27", RTTMs: 1.2, TTL: 64,
			Sources:   []string{"arp", "icmp", "mdns", "tcp"},
			Names:     []m.NameRecord{{Source: "mdns", Name: "pihole.local"}, {Source: "dns", Name: "pi.hole"}},
			MDNS:      []m.MDNSService{{Instance: "pihole [dc:a6:32:8b:f0:27]", Type: "_workstation._tcp", Port: 9}},
			Ports:     []m.Port{ssh("SSH-2.0-OpenSSH_9.2p1 Raspbian-2+deb12u3"), tcp(53, "dns"), web(80, false, "Pi-hole - pihole", "lighttpd/1.4.69")},
			FirstSeen: now.Add(-250 * day), Status: m.StatusKnown,
		},
		{
			IP: "192.168.1.100", MAC: "04:7C:16:9E:3B:A0", IsSelf: true, RTTMs: 0.1, TTL: 128, OS: "Windows",
			Sources:   []string{"local"},
			Names:     []m.NameRecord{{Source: "dns", Name: "PC-ADMIN"}},
			Ports:     []m.Port{tcp(135, "msrpc"), tcp(445, "smb")},
			FirstSeen: now.Add(-212 * day), Status: m.StatusKnown,
		},
	}

	gone := m.Device{
		Key: "gone:mac:98:E7:43:1A:CC:02", IP: "192.168.1.95", MAC: "98:E7:43:1A:CC:02", TTL: 128,
		Sources: []string{"arp", "netbios"}, Names: []m.NameRecord{{Source: "netbios", Name: "LAPTOP-STAGIAIRE"}},
		NetBIOS:   &m.NetBIOSInfo{Name: "LAPTOP-STAGIAIRE", Workgroup: "BUREAU"},
		FirstSeen: now.Add(-40 * day), LastSeen: now.Add(-6 * day),
	}

	summary := m.ScanSummary{
		ID: "demo", StartedAt: started, DurationMs: 42000, Targets: "192.168.1.0/24", Network: "192.168.1.0/24",
		Profile: m.ProfileStandard, ByType: map[string]int{},
	}
	for i := range devices {
		d := &devices[i]
		d.Key = d.IP
		d.ID = "mac:" + d.MAC
		d.Online = true
		d.LastSeen = now
		classify.Apply(d)
		summary.Devices++
		summary.ByType[d.Type]++
		switch d.Status {
		case m.StatusNew:
			summary.New++
		case m.StatusChanged:
			summary.Changed++
		}
	}
	gone.ID = "mac:" + gone.MAC
	classify.Apply(&gone)
	gone.Status = m.StatusGone
	summary.Gone = 1
	devices = append(devices, gone)
	return m.Snapshot{Summary: summary, Devices: devices}
}

// Feed retourne un flux de découverte fictif cohérent avec le réseau.
func Feed() []m.FeedItem {
	now := time.Now()
	at := func(s int) time.Time { return now.Add(-time.Duration(s) * time.Second) }
	return []m.FeedItem{
		{Time: at(41), Protocol: "mndp", IP: "192.168.1.1", MAC: "48:A9:8A:2C:10:01", Summary: "gw-bureau — MikroTik RB5009UG+S+, RouterOS 7.16.1"},
		{Time: at(41), Protocol: "mndp", IP: "192.168.1.2", MAC: "48:A9:8A:2C:10:02", Summary: "sw-baie — MikroTik CRS328-24P-4S+, RouterOS 7.16.1"},
		{Time: at(40), Protocol: "ubnt", IP: "192.168.1.3", MAC: "F4:92:BF:71:0C:3D", Summary: "ap-etage — UniFi U6-Pro 6.6.77"},
		{Time: at(40), Protocol: "mdns", IP: "192.168.1.10", Summary: "_ipp._tcp — HP LaserJet Pro M404dn [8D11C2]"},
		{Time: at(40), Protocol: "mdns", IP: "192.168.1.11", Summary: "_ipp._tcp — Brother MFC-L3770CDW series"},
		{Time: at(39), Protocol: "ssdp", IP: "192.168.1.42", Summary: "ZonePlayer — Sonos One SL « Accueil »"},
		{Time: at(39), Protocol: "ssdp", IP: "192.168.1.40", Summary: "MediaRenderer — [LG] webOS TV OLED55C3"},
		{Time: at(39), Protocol: "mdns", IP: "192.168.1.41", Summary: "_googlecast._tcp — Chromecast Ultra « TV Réunion »"},
		{Time: at(38), Protocol: "mdns", IP: "192.168.1.22", Summary: "_device-info._tcp — MacBook Pro de Claire (MacBookPro18,3)"},
		{Time: at(38), Protocol: "wsd", IP: "192.168.1.50", Summary: "ONVIF NetworkVideoTransmitter — HIKVISION DS-2CD2143G2-I"},
		{Time: at(38), Protocol: "sadp", IP: "192.168.1.50", MAC: "C0:56:E3:7F:41:B8", Summary: "cam-entree — Hikvision DS-2CD2143G2-I V5.7.15"},
		{Time: at(37), Protocol: "mdns", IP: "192.168.1.60", Summary: "_shelly._tcp — shellyplus1pm-a8032ab71c40 (Plus1PM 1.4.4)"},
		{Time: at(37), Protocol: "mdns", IP: "192.168.1.61", Summary: "_hue._tcp — Hue Bridge - 2983D7"},
		{Time: at(36), Protocol: "netbios", IP: "192.168.1.7", Summary: "SRV-AD01 — domaine BUREAU, contrôleur de domaine"},
		{Time: at(36), Protocol: "netbios", IP: "192.168.1.20", Summary: "DESKTOP-7K2QH1P — groupe BUREAU"},
		{Time: at(35), Protocol: "mdns", IP: "192.168.1.5", Summary: "_smb._tcp — NAS-BUREAU"},
		{Time: at(35), Protocol: "ssdp", IP: "192.168.1.5", Summary: "Basic — Synology DS923+ « NAS-BUREAU »"},
		{Time: at(34), Protocol: "mdns", IP: "192.168.1.32", Summary: "_companion-link._tcp — iPad Salon (iPad13,4)"},
		{Time: at(33), Protocol: "wsd", IP: "192.168.1.10", Summary: "PrintDeviceType — HP LaserJet Pro M404dn"},
		{Time: at(31), Protocol: "lldp", IP: "192.168.1.70", MAC: "80:5E:C0:3A:9B:F1", Summary: "SIP-T46S sur sw-baie / ether12 (VLAN 20)"},
	}
}
