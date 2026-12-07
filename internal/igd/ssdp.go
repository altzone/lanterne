package igd

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"
)

// ssdpPort est le port SSDP de l'hôte interrogé (modifié par les tests).
var ssdpPort = 1900

const (
	locateDefault = 2 * time.Second
	locateQuiet   = 500 * time.Millisecond // silence qui clôt l'écoute après une réponse
	locateMax     = 8                      // URL retournées au plus
)

// ssdpTargets : types recherchés, la passerelle d'abord.
var ssdpTargets = []string{
	"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
	"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
	"upnp:rootdevice",
}

// Locate interroge un hôte en SSDP unicast (port 1900) et retourne les URL de
// description UPnP qu'il annonce et qui pointent bien sur lui. Celles d'une
// passerelle viennent en tête. Seules les réponses venues de cet hôte sont
// lues ; rien d'autre que la recherche n'est émis.
func Locate(ctx context.Context, ip string, timeout time.Duration) []string {
	addr, err := parseAddr(ip)
	if err != nil || ctx.Err() != nil {
		return nil
	}
	if timeout <= 0 {
		timeout = locateDefault
	}
	network, group := "udp4", "239.255.255.250:1900"
	if addr.Is6() {
		network, group = "udp6", "[FF02::C]:1900"
	}
	conn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() }) // l'annulation débloque la lecture
	defer stop()

	dst := net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, uint16(ssdpPort)))
	search := func() {
		for _, st := range ssdpTargets {
			// L'en-tête HOST reste celui du groupe : c'est la forme que le plus
			// de piles UPnP acceptent en unicast.
			conn.WriteToUDP([]byte("M-SEARCH * HTTP/1.1\r\n"+
				"HOST: "+group+"\r\n"+
				"MAN: \"ssdp:discover\"\r\n"+
				"MX: 1\r\n"+
				"ST: "+st+"\r\n"+
				"USER-AGENT: "+userAgent+"\r\n\r\n"), dst)
		}
	}

	type found struct {
		url     string
		gateway bool
	}
	var list []found
	now := time.Now()
	deadline := now.Add(timeout)
	resend := now.Add(timeout / 2) // une seule relance, si rien n'est venu
	quiet := time.Time{}           // échéance de silence, armée par une réponse utile
	answered := false
	buf := make([]byte, 4096)

	search()
	for len(list) < locateMax {
		next := deadline
		if !answered && resend.Before(next) {
			next = resend
		}
		if !quiet.IsZero() && quiet.Before(next) {
			next = quiet
		}
		conn.SetReadDeadline(next)
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			ne, isNet := err.(net.Error)
			if ctx.Err() != nil || !isNet || !ne.Timeout() {
				break
			}
			now = time.Now()
			if !now.Before(deadline) || (!quiet.IsZero() && !now.Before(quiet)) {
				break
			}
			if !answered && !now.Before(resend) {
				search()
				resend = deadline
			}
			continue
		}
		if !sameAddr(from.Addr(), addr) {
			continue // réponse d'un autre hôte : ignorée
		}
		answered = true
		loc, st := ssdpResponse(buf[:n])
		u, err := url.Parse(loc)
		if loc == "" || err != nil || len(loc) > 512 || !pinnedTo(u, addr) {
			continue
		}
		quiet = time.Now().Add(locateQuiet)
		gateway := strings.Contains(strings.ToLower(st), "internetgatewaydevice")
		dup := false
		for i := range list {
			if list[i].url == loc {
				list[i].gateway = list[i].gateway || gateway
				dup = true
			}
		}
		if !dup {
			list = append(list, found{url: loc, gateway: gateway})
		}
	}
	if len(list) == 0 {
		return nil
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].gateway && !list[j].gateway })
	out := make([]string, len(list))
	for i, f := range list {
		out[i] = f.url
	}
	return out
}

// pinnedTo applique à une URL annoncée la règle du client HTTP : elle doit
// désigner l'hôte interrogé par son adresse littérale.
func pinnedTo(u *url.URL, addr netip.Addr) bool {
	return (&client{addr: addr}).pinned(u)
}

// ssdpResponse extrait LOCATION et ST d'une réponse à M-SEARCH. Tout autre
// message (NOTIFY, réponse d'erreur) est ignoré.
func ssdpResponse(pkt []byte) (location, st string) {
	lines := strings.Split(string(pkt), "\n")
	first := strings.Fields(lines[0])
	if len(first) < 2 || !strings.HasPrefix(strings.ToUpper(first[0]), "HTTP/") || first[1] != "200" {
		return "", ""
	}
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" {
			break
		}
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			continue
		}
		value := strings.TrimSpace(line[i+1:])
		switch strings.ToLower(strings.TrimSpace(line[:i])) {
		case "location":
			if location == "" && clean(value, 600) == value {
				location = value
			}
		case "st":
			st = value
		}
	}
	return location, st
}
