package services

import (
	"bytes"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// rule associe un motif à un produit. product et version sont des gabarits
// ($1, $2... désignent les groupes du motif). service, s'il est renseigné,
// remplace le nom du service.
type rule struct {
	re               *regexp.Regexp
	service          string
	product, version string
	typ, vendor, os  string
}

// rx construit une règle. Le motif est insensible à la casse.
func rx(pattern, product, version, typ, vendor, os string) rule {
	return rule{re: regexp.MustCompile(`(?i)` + pattern), product: product, version: version, typ: typ, vendor: vendor, os: os}
}

// svc construit une règle qui fixe aussi le nom du service.
func svc(service string, r rule) rule {
	r.service = service
	return r
}

// match applique la première règle qui correspond au texte.
func (pr *prober) match(rules []rule, text string) bool {
	for i := range rules {
		r := &rules[i]
		if !r.re.MatchString(text) {
			continue
		}
		if r.service != "" {
			pr.p.Service = r.service
		}
		pr.applyProduct(r.product, r.version, r.re, text)
		vendor := r.vendor
		if strings.Contains(vendor, "$") {
			// Constructeur capturé par le motif (ex. marque d'imprimante).
			vendor = strings.TrimSpace(string(r.re.ExpandString(nil, vendor, text, r.re.FindStringSubmatchIndex(text))))
		}
		pr.hints(r.typ, vendor, r.os)
		return true
	}
	return false
}

// ---- SSH ---------------------------------------------------------------------

var sshRe = regexp.MustCompile(`^SSH-(\d+\.\d+)-(.*)$`)

var sshRules = []rule{
	rx(`^OpenSSH_for_Windows_([\w.]+)`, "OpenSSH", "$1", "", "", "Windows"),
	rx(`^OpenSSH[_-]([\w.]+)`, "OpenSSH", "$1", "", "", ""),
	rx(`^dropbear(?:_([\w.]+))?`, "Dropbear", "$1", "", "", "Linux"),
	rx(`^ROSSSH`, "MikroTik RouterOS SSH", "", model.TypeRouter, "MikroTik", "RouterOS"),
	rx(`^Cisco-([\d.]+)`, "Cisco SSH", "$1", "", "Cisco", "Cisco IOS"),
	rx(`^CISCO_WLC`, "Cisco WLC SSH", "", "", "Cisco", ""),
	rx(`^(?:HUAWEI|VRP)-?([\d.]*)`, "Huawei VRP SSH", "$1", "", "Huawei", "VRP"),
	rx(`^Comware-([\d.]+)`, "HPE Comware SSH", "$1", model.TypeSwitch, "HPE", "Comware"),
	rx(`^lancom`, "LANCOM SSH", "", model.TypeRouter, "LANCOM", "LCOS"),
	rx(`^mpSSH_([\d.]+)`, "HPE iLO SSH", "$1", model.TypeServer, "HPE", ""),
	rx(`^RomSShell_([\d.]+)`, "Allegro RomSShell", "$1", "", "", ""),
	rx(`^Mocana SSH`, "Mocana SSH", "", "", "", ""),
	rx(`^libssh[_-]([\d.]+)`, "libssh", "$1", "", "", ""),
	rx(`^mod_sftp(?:/([\d.]+))?`, "ProFTPD mod_sftp", "$1", "", "", ""),
	rx(`Bitvise SSH Server`, "Bitvise SSH Server", "", "", "", "Windows"),
	rx(`^WeOnlyDo`, "WeOnlyDo SSH", "", "", "", "Windows"),
	rx(`^Sun_SSH_([\d.]+)`, "Sun SSH", "$1", "", "", "Solaris"),
	rx(`^Serv-U_([\d.]+)`, "Serv-U SSH", "$1", "", "", ""),
	rx(`^NetScreen`, "Juniper ScreenOS SSH", "", model.TypeFirewall, "Juniper", "ScreenOS"),
	rx(`^Data ONTAP SSH ([\d.]+)`, "NetApp Data ONTAP SSH", "$1", model.TypeNAS, "NetApp", "ONTAP"),
	rx(`^Zyxel SSH`, "Zyxel SSH", "", "", "Zyxel", ""),
	rx(`^paramiko_([\d.]+)`, "Paramiko", "$1", "", "", ""),
	rx(`^Twisted`, "Twisted Conch", "", "", "", ""),
	rx(`^Go\b`, "Go SSH", "", "", "", ""),
}

// sshDistros : distributions reconnaissables dans le commentaire de bannière.
var sshDistros = []struct{ token, distro, os string }{
	{"ubuntu", "Ubuntu", "Linux"},
	{"debian", "Debian", "Linux"},
	{"raspbian", "Raspbian", "Linux"},
	{"freebsd", "FreeBSD", "FreeBSD"},
	{"netbsd", "NetBSD", "NetBSD"},
}

func (pr *prober) sshBanner(line string) {
	pr.p.Service = "ssh"
	pr.p.Banner = line
	m := sshRe.FindStringSubmatch(line)
	if m == nil {
		return
	}
	software := strings.TrimSpace(m[2])
	pr.set("ssh.protocol", m[1])
	pr.set("ssh.software", software)
	if !pr.match(sshRules, software) {
		if f := strings.Fields(software); len(f) > 0 {
			pr.p.Product = f[0]
		}
	}
	lower := strings.ToLower(software)
	for _, d := range sshDistros {
		if strings.Contains(lower, d.token) {
			pr.set("ssh.distro", d.distro)
			pr.hint(HintOS, d.os)
			break
		}
	}
}

// ---- VNC ---------------------------------------------------------------------

var vncRe = regexp.MustCompile(`^RFB (\d{3})\.(\d{3})`)

func (pr *prober) vncBanner(line string) {
	pr.p.Service = "vnc"
	pr.p.Banner = line
	m := vncRe.FindStringSubmatch(line)
	if m == nil {
		return
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	pr.p.Version = strconv.Itoa(major) + "." + strconv.Itoa(minor)
	switch {
	case major == 3 && minor == 889:
		// Version propre au partage d'écran d'Apple.
		pr.p.Product = "Apple Remote Desktop"
		pr.hints("", "Apple", "macOS")
	case major >= 4:
		pr.p.Product = "RealVNC"
	default:
		pr.p.Product = "VNC"
	}
}

// ---- messagerie (SMTP, POP3, IMAP) ---------------------------------------------

var mailRules = []rule{
	rx(`Postfix`, "Postfix", "", "", "", ""),
	rx(`Exim ([\d.]+)`, "Exim", "$1", "", "", ""),
	rx(`Sendmail ([\d./]+)`, "Sendmail", "$1", "", "", ""),
	rx(`Microsoft ESMTP MAIL Service(?:, Version: ([\d.]+))?`, "Microsoft ESMTP", "$1", "", "", "Windows"),
	rx(`Microsoft Exchange`, "Microsoft Exchange", "", model.TypeServer, "", "Windows"),
	rx(`Dovecot`, "Dovecot", "", "", "", ""),
	rx(`Courier`, "Courier", "", "", "", ""),
	rx(`Cyrus (?:IMAP|POP3)\w* v?([\d.]+)`, "Cyrus", "$1", "", "", ""),
	rx(`Zimbra`, "Zimbra", "", "", "", ""),
	rx(`hMailServer`, "hMailServer", "", "", "", "Windows"),
	rx(`MailEnable`, "MailEnable", "", "", "", "Windows"),
	rx(`MDaemon ([\d.]+)`, "MDaemon", "$1", "", "", "Windows"),
	rx(`Kerio Connect ([\d.]+)`, "Kerio Connect", "$1", "", "", ""),
	rx(`IceWarp ([\d.]+)`, "IceWarp", "$1", "", "", ""),
	rx(`OpenSMTPD`, "OpenSMTPD", "", "", "", ""),
	rx(`Haraka`, "Haraka", "", "", "", ""),
	rx(`qmail`, "qmail", "", "", "", ""),
	rx(`Proxmox`, "Proxmox Mail Gateway", "", "", "", "Linux"),
	rx(`Synology`, "Synology MailPlus", "", model.TypeNAS, "Synology", "DSM"),
}

var smtpHostRe = regexp.MustCompile(`^220[ -]([A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z0-9\-]+)(?:\s|$)`)

var smtpWords = regexp.MustCompile(`(?i)\b(e?smtp|mail|postfix|exim|sendmail|mta)\b`)

// isReply220 reconnaît un accueil FTP ou SMTP.
func isReply220(data []byte) bool {
	return bytes.HasPrefix(data, []byte("220 ")) || bytes.HasPrefix(data, []byte("220-"))
}

// looksSMTP départage SMTP et FTP, qui saluent tous deux par 220.
func (pr *prober) looksSMTP(data []byte) bool {
	switch pr.port {
	case 25, 26, 465, 587, 2525:
		return true
	case 21, 990, 2121:
		return false
	}
	return smtpWords.Match(data)
}

func (pr *prober) smtpBanner(conn net.Conn, data []byte, overTLS bool) {
	line := firstLine(data)
	pr.p.Banner = line
	pr.match(mailRules, string(data))
	if m := smtpHostRe.FindStringSubmatch(line); m != nil {
		pr.set("smtp.host", m[1])
	}
	if conn == nil {
		return
	}
	// EHLO révèle les extensions, dont STARTTLS. Aucun message n'est envoyé.
	if send(conn, []byte("EHLO lanterne.local\r\n"), pr.opts.Timeout) != nil {
		return
	}
	resp := readSome(conn, pr.opts.Timeout, maxRead)
	if !overTLS && bytes.Contains(bytes.ToUpper(resp), []byte("STARTTLS")) {
		pr.set("starttls", "true")
		pr.p.TLS = true
	}
	if pr.p.Product == "" {
		pr.match(mailRules, string(resp))
	}
	_ = send(conn, []byte("QUIT\r\n"), time.Second)
}

func (pr *prober) pop3Banner(conn net.Conn, line string, overTLS bool) {
	pr.p.Banner = line
	pr.match(mailRules, line)
	if conn == nil {
		return
	}
	if send(conn, []byte("CAPA\r\n"), pr.opts.Timeout) != nil {
		return
	}
	resp := readSome(conn, pr.opts.Timeout, maxRead)
	if !overTLS && bytes.Contains(bytes.ToUpper(resp), []byte("STLS")) {
		pr.set("starttls", "true")
		pr.p.TLS = true
	}
	_ = send(conn, []byte("QUIT\r\n"), time.Second)
}

func (pr *prober) imapBanner(conn net.Conn, line string, overTLS bool) {
	pr.p.Banner = line
	pr.match(mailRules, line)
	caps := strings.ToUpper(line)
	if !strings.Contains(caps, "CAPABILITY") && conn != nil {
		if send(conn, []byte("a1 CAPABILITY\r\n"), pr.opts.Timeout) == nil {
			caps = strings.ToUpper(string(readSome(conn, pr.opts.Timeout, maxRead)))
		}
	}
	if !overTLS && strings.Contains(caps, "STARTTLS") {
		pr.set("starttls", "true")
		pr.p.TLS = true
	}
	if conn != nil {
		_ = send(conn, []byte("a2 LOGOUT\r\n"), time.Second)
	}
}

// ---- FTP ---------------------------------------------------------------------

var ftpRules = []rule{
	svc("vmware-auth", rx(`VMware Authentication Daemon Version ([\d.]+)`, "VMware Authentication Daemon", "$1", model.TypeHypervisor, "VMware", "")),
	rx(`vsFTPd ([\d.]+)`, "vsftpd", "$1", "", "", "Linux"),
	rx(`ProFTPD(?: ([\d.]+\w*))?`, "ProFTPD", "$1", "", "", ""),
	rx(`Pure-FTPd`, "Pure-FTPd", "", "", "", ""),
	rx(`FileZilla Server(?: version)?(?: ([\d.]+))?`, "FileZilla Server", "$1", "", "", ""),
	rx(`Microsoft FTP Service`, "Microsoft FTP", "", "", "", "Windows"),
	rx(`MikroTik FTP server \(MikroTik ([\d.]+)\)`, "MikroTik FTP", "$1", model.TypeRouter, "MikroTik", "RouterOS"),
	rx(`Synology|DiskStation`, "Synology FTP", "", model.TypeNAS, "Synology", "DSM"),
	rx(`NASFTPD Turbo station ([\d.]+)`, "QNAP FTP", "$1", model.TypeNAS, "QNAP", "QTS"),
	rx(`FRITZ!Box`, "AVM FRITZ!Box FTP", "", model.TypeRouter, "AVM", "FRITZ!OS"),
	rx(`AXIS ([\w\-]+) .*Network Camera ([\d.]+)`, "AXIS $1", "$2", model.TypeCamera, "Axis", ""),
	rx(`JetDirect|JD FTP Server`, "HP JetDirect FTP", "", model.TypePrinter, "HP", ""),
	rx(`\b(Brother|EPSON|Canon|KONICA MINOLTA|Kyocera|RICOH|Xerox|Lexmark|SHARP|OKI)\b`, "$1 FTP", "", model.TypePrinter, "$1", ""),
	rx(`Serv-U FTP Server v([\d.]+)`, "Serv-U", "$1", "", "", "Windows"),
	rx(`bftpd ([\d.]+)`, "bftpd", "$1", "", "", "Linux"),
	rx(`Wing FTP Server`, "Wing FTP Server", "", "", "", ""),
	rx(`CrushFTP`, "CrushFTP", "", "", "", ""),
	rx(`TP-LINK`, "TP-Link FTP", "", model.TypeRouter, "TP-Link", ""),
	rx(`\bASUS\b`, "ASUS FTP", "", model.TypeRouter, "ASUS", ""),
	rx(`BusyBox`, "BusyBox ftpd", "", "", "", "Linux"),
}

func (pr *prober) ftpBanner(conn net.Conn, data []byte, overTLS bool) {
	pr.p.Banner = firstLine(data)
	text := string(data)
	pr.match(ftpRules, text)
	if pr.p.Service == "vmware-auth" || conn == nil {
		return
	}
	// FEAT liste les extensions, dont AUTH TLS, sans ouvrir de session.
	if send(conn, []byte("FEAT\r\n"), pr.opts.Timeout) != nil {
		return
	}
	resp := bytes.ToUpper(readSome(conn, pr.opts.Timeout, maxRead))
	if !overTLS && (bytes.Contains(resp, []byte("AUTH TLS")) || bytes.Contains(resp, []byte("AUTH SSL"))) {
		pr.set("starttls", "true")
		pr.p.TLS = true
	}
	_ = send(conn, []byte("QUIT\r\n"), time.Second)
}

// ---- Telnet -------------------------------------------------------------------

var telnetRules = []rule{
	rx(`MikroTik v?([\d.]+)`, "MikroTik RouterOS telnet", "$1", model.TypeRouter, "MikroTik", "RouterOS"),
	rx(`User Access Verification`, "Cisco telnet", "", "", "Cisco", "Cisco IOS"),
	rx(`BusyBox v?([\d.]+)`, "BusyBox telnetd", "$1", "", "", "Linux"),
	rx(`Welcome to Microsoft Telnet Service`, "Microsoft Telnet", "", "", "", "Windows"),
	rx(`ProCurve`, "HP ProCurve telnet", "", model.TypeSwitch, "HP", ""),
	rx(`Comware`, "HPE Comware telnet", "", model.TypeSwitch, "HPE", "Comware"),
	rx(`JetDirect`, "HP JetDirect telnet", "", model.TypePrinter, "HP", ""),
	rx(`Huawei`, "Huawei telnet", "", "", "Huawei", ""),
	rx(`ZyXEL|ZyNOS`, "Zyxel telnet", "", "", "Zyxel", ""),
	rx(`DD-WRT`, "DD-WRT telnet", "", model.TypeRouter, "", "DD-WRT"),
	rx(`OpenWrt`, "OpenWrt telnet", "", model.TypeRouter, "", "OpenWrt"),
	rx(`FRITZ!Box`, "AVM FRITZ!Box telnet", "", model.TypeRouter, "AVM", "FRITZ!OS"),
	rx(`JUNOS|Juniper`, "Juniper telnet", "", "", "Juniper", "Junos"),
	rx(`OmniSwitch|Alcatel`, "Alcatel-Lucent telnet", "", model.TypeSwitch, "Alcatel-Lucent", ""),
	rx(`ExtremeXOS|Extreme Networks`, "Extreme telnet", "", model.TypeSwitch, "Extreme Networks", "EXOS"),
	rx(`American Power Conversion|\bAPC\b`, "APC telnet", "", model.TypeUPS, "APC", ""),
	rx(`Grandstream`, "Grandstream telnet", "", model.TypeVoIP, "Grandstream", ""),
	rx(`Polycom`, "Polycom telnet", "", model.TypeVoIP, "Polycom", ""),
	rx(`Lantronix`, "Lantronix telnet", "", model.TypeIndustrial, "Lantronix", ""),
	rx(`TP-LINK`, "TP-Link telnet", "", "", "TP-Link", ""),
	rx(`D-Link`, "D-Link telnet", "", "", "D-Link", ""),
	rx(`NETGEAR`, "Netgear telnet", "", "", "Netgear", ""),
	rx(`VxWorks`, "VxWorks telnet", "", "", "", "VxWorks"),
	rx(`Ubuntu|Debian|Linux`, "Linux telnetd", "", "", "", "Linux"),
}

var telnetPrompt = regexp.MustCompile(`(?i)(login|username|user name|password|utilisateur|mot de passe)\s*:?\s*$`)

// telnetLike reconnaît un texte d'accueil qui se termine par une invite de
// connexion, sans négociation préalable.
func telnetLike(data []byte) bool { return telnetPrompt.Match(bytes.TrimSpace(data)) }

// telnet répond aux options de négociation (en les refusant toutes) jusqu'à
// obtenir le texte d'accueil.
func (pr *prober) telnet(conn net.Conn, data []byte) {
	pr.p.Service = "telnet"
	text, reply := telnetStrip(data)
	for round := 0; conn != nil && round < 4; round++ {
		if len(bytes.TrimSpace(text)) > 0 && telnetPrompt.Match(bytes.TrimSpace(text)) {
			break
		}
		if len(reply) > 0 {
			if send(conn, reply, pr.opts.Timeout) != nil {
				break
			}
		}
		more := readSome(conn, 800*time.Millisecond, maxRead)
		if len(more) == 0 {
			break
		}
		var t []byte
		t, reply = telnetStrip(more)
		text = append(text, t...)
	}
	pr.telnetText(string(text))
}

func (pr *prober) telnetText(text string) {
	pr.p.Banner = firstLine([]byte(text))
	pr.match(telnetRules, text)
}

// telnetStrip sépare le texte des commandes Telnet (IAC) et prépare les
// refus : WONT en réponse à DO, DONT en réponse à WILL.
func telnetStrip(data []byte) (text, reply []byte) {
	const (
		iac  = 0xFF
		dont = 0xFE
		do   = 0xFD
		wont = 0xFC
		will = 0xFB
		sb   = 0xFA
		se   = 0xF0
	)
	for i := 0; i < len(data); i++ {
		if data[i] != iac {
			text = append(text, data[i])
			continue
		}
		if i+1 >= len(data) {
			break
		}
		cmd := data[i+1]
		switch cmd {
		case do, dont, will, wont:
			if i+2 >= len(data) {
				return text, reply
			}
			opt := data[i+2]
			if cmd == do {
				reply = append(reply, iac, wont, opt)
			} else if cmd == will {
				reply = append(reply, iac, dont, opt)
			}
			i += 2
		case sb:
			// Sous-négociation : ignorée jusqu'à IAC SE.
			end := bytes.Index(data[i:], []byte{iac, se})
			if end < 0 {
				return text, reply
			}
			i += end + 1
		case iac:
			text = append(text, iac)
			i++
		default:
			i++
		}
	}
	return text, reply
}

// ---- MySQL / MariaDB ------------------------------------------------------------

// isMySQLGreeting reconnaît le paquet d'accueil (protocole 10) ou d'erreur
// qu'un serveur MySQL envoie dès la connexion.
func isMySQLGreeting(data []byte) bool {
	if len(data) < 7 || data[3] != 0 {
		return false
	}
	n := int(data[0]) | int(data[1])<<8 | int(data[2])<<16
	if n < 3 || n > len(data)-4+64 {
		return false
	}
	switch data[4] {
	case 0x0a:
		end := bytes.IndexByte(data[5:], 0)
		if end < 3 || end > 80 {
			return false
		}
		v := data[5 : 5+end]
		return v[0] >= '0' && v[0] <= '9' && bytes.IndexByte(v, '.') > 0
	case 0xff:
		return len(data) >= 9
	}
	return false
}

func (pr *prober) mysqlGreeting(data []byte) {
	pr.p.Service = "mysql"
	pr.p.Product = "MySQL"
	if data[4] == 0xff {
		// Paquet d'erreur (hôte non autorisé...) : le message cite le produit.
		msg := clean(string(data[7:]), maxBanner)
		pr.p.Banner = msg
		if strings.Contains(strings.ToLower(msg), "mariadb") {
			pr.p.Product = "MariaDB"
		}
		return
	}
	end := bytes.IndexByte(data[5:], 0)
	if end < 0 {
		return
	}
	version := string(data[5 : 5+end])
	pr.p.Banner = version
	if strings.Contains(strings.ToLower(version), "mariadb") {
		pr.p.Product = "MariaDB"
		// MariaDB préfixe sa version par « 5.5.5- » pour la compatibilité.
		version = strings.TrimPrefix(version, "5.5.5-")
	}
	if i := strings.IndexByte(version, '-'); i > 0 {
		version = version[:i]
	}
	pr.p.Version = version
}

// ---- bannières diverses ---------------------------------------------------------

var bannerRules = []rule{
	svc("rsync", rx(`^@RSYNCD: ([\d.]+)`, "rsync", "$1", "", "", "")),
	svc("redis", rx(`^(?:\+PONG|-NOAUTH|-ERR .*(?:redis|unknown command))`, "Redis", "", "", "", "")),
	svc("xmpp", rx(`<stream:stream|jabber:client`, "XMPP", "", "", "", "")),
	svc("mpd", rx(`^OK MPD ([\d.]+)`, "Music Player Daemon", "$1", model.TypeSpeaker, "", "")),
	svc("asterisk-ami", rx(`^Asterisk Call Manager/([\d.]+)`, "Asterisk Call Manager", "$1", model.TypeVoIP, "", "")),
	svc("nntp", rx(`^20[01] .*(?:NNTP|news)`, "NNTP", "", "", "", "")),
	svc("irc", rx(`^(?::\S+ )?NOTICE (?:AUTH|\*)`, "IRC", "", "", "", "")),
	svc("nut", rx(`Network UPS Tools`, "Network UPS Tools", "", model.TypeUPS, "", "")),
	svc("lpd", rx(`^lpd\b|printer daemon`, "LPD", "", model.TypePrinter, "", "")),
}
