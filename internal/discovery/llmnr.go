package discovery

import (
	"context"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/altzone/lanterne/internal/model"
)

// LLMNR (RFC 4795) : résolution inverse du nom d'un hôte. La RFC impose TCP
// pour une question PTR adressée à un hôte précis (port 5355).

var llmnrPort = 5355

const llmnrTimeout = 700 * time.Millisecond

func init() {
	register(&protocol{
		info:  ProtocolInfo{ID: "llmnr", Name: "LLMNR (nom inverse)", Transport: "unicast"},
		order: 45,
		probe: llmnrProbe,
	})
}

func llmnrProbe(ctx context.Context, s *session, ip net.IP) {
	rev, err := dns.ReverseAddr(ip.String())
	if err != nil {
		return
	}
	dialer := &net.Dialer{Timeout: llmnrTimeout}
	if s.opts.LocalIP != nil {
		dialer.LocalAddr = &net.TCPAddr{IP: s.opts.LocalIP}
	}
	conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), strconv.Itoa(llmnrPort)))
	if err != nil {
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(llmnrTimeout))

	q := new(dns.Msg)
	q.Id = dns.Id()
	q.Question = []dns.Question{{Name: rev, Qtype: dns.TypePTR, Qclass: dns.ClassINET}}
	co := &dns.Conn{Conn: conn}
	if err := co.WriteMsg(q); err != nil {
		return
	}
	resp, err := co.ReadMsg()
	if err != nil || resp == nil || resp.Id != q.Id {
		return
	}
	if name := llmnrName(resp); name != "" {
		s.emit(llmnrFinding(ip.String(), name))
	}
}

// llmnrName extrait le nom d'hôte d'une réponse PTR.
func llmnrName(resp *dns.Msg) string {
	if !resp.Response {
		return ""
	}
	for _, rr := range resp.Answer {
		if ptr, ok := rr.(*dns.PTR); ok {
			if name := cleanString(dnsUnescape(strings.TrimSuffix(ptr.Ptr, ".")), 200); name != "" {
				return name
			}
		}
	}
	return ""
}

func llmnrFinding(ip, name string) Finding {
	return Finding{
		Protocol: "llmnr",
		IP:       ip,
		Summary:  "LLMNR " + name,
		Detail:   map[string]string{"name": name},
		apply: func(d *model.Device) {
			d.AddSource("llmnr")
			d.AddName("llmnr", name)
		},
	}
}
