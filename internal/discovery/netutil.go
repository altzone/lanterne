package discovery

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/ipv4"
)

// openSocket ouvre un socket UDP lié à l'IP locale de la session (ou à
// toutes les adresses si elle est inconnue) sur le port donné (0 = port
// éphémère). Les émissions multicast partent par l'interface de la session.
func (s *session) openSocket(ctx context.Context, port int, reuse bool) (*net.UDPConn, error) {
	ip := "0.0.0.0"
	if s.opts.LocalIP != nil {
		ip = s.opts.LocalIP.String()
	}
	conn, err := listenUDP(ctx, net.JoinHostPort(ip, strconv.Itoa(port)), reuse)
	if err != nil {
		return nil, err
	}
	p := ipv4.NewPacketConn(conn)
	if s.opts.Interface != nil {
		_ = p.SetMulticastInterface(s.opts.Interface)
	}
	_ = p.SetMulticastTTL(4)
	_ = p.SetMulticastLoopback(true)
	return conn, nil
}

// openGroupListener ouvre un socket partagé (SO_REUSEADDR) sur toutes les
// adresses pour le port donné et rejoint les groupes multicast indiqués sur
// l'interface de la session. Sert à entendre les annonces spontanées et les
// réponses envoyées en multicast ou en broadcast.
func (s *session) openGroupListener(ctx context.Context, port int, groups ...net.IP) (*net.UDPConn, error) {
	conn, err := listenUDP(ctx, net.JoinHostPort("0.0.0.0", strconv.Itoa(port)), true)
	if err != nil {
		return nil, err
	}
	if len(groups) > 0 {
		// Un échec d'adhésion (interface sans multicast...) n'empêche pas de
		// recevoir le broadcast et l'unicast : on garde le socket.
		p := ipv4.NewPacketConn(conn)
		for _, g := range groups {
			if err := p.JoinGroup(s.opts.Interface, &net.UDPAddr{IP: g}); err != nil {
				s.logf("adhésion au groupe %s (port %d) impossible : %v", g, port, err)
			}
		}
	}
	return conn, nil
}

// listenUDP ouvre un socket UDP IPv4, avec réutilisation d'adresse si demandé.
func listenUDP(ctx context.Context, addr string, reuse bool) (*net.UDPConn, error) {
	lc := net.ListenConfig{}
	if reuse {
		lc.Control = reuseControl
	}
	pc, err := lc.ListenPacket(ctx, "udp4", addr)
	if err != nil {
		return nil, err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, errors.New("socket UDP inattendu")
	}
	return conn, nil
}

// broadcastAddrs retourne les destinations de broadcast pour un port : le
// broadcast dirigé du sous-réseau (s'il est connu) puis le broadcast limité.
func (s *session) broadcastAddrs(port int) []*net.UDPAddr {
	var out []*net.UDPAddr
	if b := directedBroadcast(s.opts.Subnet); b != nil {
		out = append(out, &net.UDPAddr{IP: b, Port: port})
	}
	out = append(out, &net.UDPAddr{IP: net.IPv4bcast, Port: port})
	return out
}

// directedBroadcast calcule l'adresse de broadcast d'un sous-réseau IPv4.
// Retourne nil pour un /31, un /32 ou un réseau absent.
func directedBroadcast(n *net.IPNet) net.IP {
	if n == nil {
		return nil
	}
	ip := n.IP.To4()
	mask := n.Mask
	if len(mask) == net.IPv6len {
		mask = mask[12:]
	}
	if ip == nil || len(mask) != net.IPv4len {
		return nil
	}
	if ones, _ := net.IPMask(mask).Size(); ones >= 31 {
		return nil
	}
	b := make(net.IP, net.IPv4len)
	for i := range b {
		b[i] = ip[i] | ^mask[i]
	}
	return b
}

// readLoop lit les datagrammes jusqu'à la fin de ctx ou la fermeture du
// socket. data n'est valide que pendant l'appel de handle.
func readLoop(ctx context.Context, conn *net.UDPConn, handle func(data []byte, src *net.UDPAddr)) {
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()
	buf := make([]byte, 65536)
	failures := 0
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Sous Windows, un ICMP « port inaccessible » reçu après un envoi
			// remonte en erreur sur la lecture suivante : ce n'est pas fatal.
			failures++
			if failures > 200 {
				return
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}
		failures = 0
		if src == nil || n == 0 {
			continue
		}
		handle(buf[:n], src)
	}
}

// sendAll envoie le même datagramme à plusieurs destinations (erreurs ignorées :
// une destination injoignable ne doit pas empêcher les autres).
func sendAll(conn *net.UDPConn, payload []byte, dsts ...*net.UDPAddr) {
	for _, d := range dsts {
		_, _ = conn.WriteToUDP(payload, d)
	}
}

// interfaceByIP retrouve l'interface qui porte l'adresse donnée.
func interfaceByIP(ip net.IP) *net.Interface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for i := range ifaces {
		addrs, err := ifaces[i].Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
				return &ifaces[i]
			}
		}
	}
	return nil
}

// formatMAC met une adresse matérielle au format AA:BB:CC:DD:EE:FF.
// Retourne "" si la longueur n'est pas 6 ou si l'adresse est nulle.
func formatMAC(b []byte) string {
	if len(b) != 6 {
		return ""
	}
	zero := true
	for _, c := range b {
		if c != 0 {
			zero = false
			break
		}
	}
	if zero {
		return ""
	}
	const digits = "0123456789ABCDEF"
	out := make([]byte, 0, 17)
	for i, c := range b {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, digits[c>>4], digits[c&0x0f])
	}
	return string(out)
}

// normalizeMAC accepte "aa-bb-cc-dd-ee-ff", "aabb.ccdd.eeff", "AABBCCDDEEFF"...
// et retourne le format canonique, ou "" si la chaîne n'est pas une MAC.
func normalizeMAC(s string) string {
	clean := make([]byte, 0, 12)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ':' || c == '-' || c == '.' || c == ' ':
			continue
		case (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'):
			clean = append(clean, c)
		default:
			return ""
		}
	}
	if len(clean) != 12 {
		return ""
	}
	raw, err := hex.DecodeString(string(clean))
	if err != nil {
		return ""
	}
	return formatMAC(raw)
}

// cleanString rend une chaîne reçue du réseau affichable : UTF-8 valide,
// sans caractères de contrôle, espaces rognés, longueur bornée.
func cleanString(s string, max int) string {
	if !utf8.ValidString(s) {
		// Octets hors UTF-8 : on les lit comme du Latin-1.
		r := make([]rune, 0, len(s))
		for i := 0; i < len(s); i++ {
			r = append(r, rune(s[i]))
		}
		s = string(r)
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			if r == '\t' || r == '\n' || r == '\r' {
				return ' '
			}
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if max > 0 && len(s) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return s
}

// ipv4String retourne l'IPv4 sous forme de texte, ou "" pour une adresse
// absente, nulle ou non IPv4.
func ipv4String(ip net.IP) string {
	v4 := ip.To4()
	if v4 == nil || v4.IsUnspecified() {
		return ""
	}
	return v4.String()
}
