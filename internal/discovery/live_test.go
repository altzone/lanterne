package discovery

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/ipv4"
)

// TestLive exerce les vrais sockets (ports réels, multicast sur l'interface
// par défaut). Il n'est lancé que si LANTERNE_LIVE=1, car il dépend du
// réseau de la machine :
//
//	LANTERNE_LIVE=1 go test -run TestLive -v ./internal/discovery/
//
// Un répondeur mDNS de test tourne sur le vrai groupe multicast pour vérifier
// le trajet complet ; les autres protocoles n'ont, sauf équipements présents
// sur le réseau, personne pour leur répondre : on vérifie alors seulement
// qu'ils démarrent et s'arrêtent proprement.
func TestLive(t *testing.T) {
	if os.Getenv("LANTERNE_LIVE") == "" {
		t.Skip("définir LANTERNE_LIVE=1 pour lancer le test sur le réseau réel")
	}
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		t.Skip(err)
	}
	local := c.LocalAddr().(*net.UDPAddr).IP.To4()
	c.Close()
	iface := interfaceByIP(local)
	if iface == nil {
		t.Skipf("interface de %v introuvable", local)
	}
	var subnet *net.IPNet
	addrs, _ := iface.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(local) {
			subnet = &net.IPNet{IP: n.IP.Mask(n.Mask), Mask: n.Mask}
		}
	}
	t.Logf("interface %s, adresse %v, sous-réseau %v", iface.Name, local, subnet)

	// Répondeur mDNS de test : écoute partagée sur 5353, répond en multicast.
	responder, err := listenUDP(context.Background(), "0.0.0.0:5353", true)
	if err != nil {
		t.Skipf("port 5353 indisponible : %v", err)
	}
	defer responder.Close()
	pc := ipv4.NewPacketConn(responder)
	if err := pc.JoinGroup(iface, &net.UDPAddr{IP: mdnsDst.IP}); err != nil {
		t.Skipf("adhésion multicast impossible : %v", err)
	}
	_ = pc.SetMulticastInterface(iface)
	_ = pc.SetMulticastLoopback(true)
	const inst = `Lanterne\032Test._lanterne-test._tcp.local.`
	go func() {
		buf := make([]byte, 65536)
		for {
			n, src, err := responder.ReadFromUDP(buf)
			if err != nil {
				return
			}
			q := new(dns.Msg)
			if q.Unpack(buf[:n]) != nil || q.Response || len(q.Question) == 0 {
				continue
			}
			r := new(dns.Msg)
			r.Id = q.Id
			r.Response = true
			r.Authoritative = true
			switch strings.ToLower(q.Question[0].Name) {
			case mdnsEnumName:
				r.Answer = []dns.RR{&dns.PTR{Hdr: rrHeader(mdnsEnumName, dns.TypePTR), Ptr: "_lanterne-test._tcp.local."}}
			case "_lanterne-test._tcp.local.":
				r.Answer = []dns.RR{&dns.PTR{Hdr: rrHeader("_lanterne-test._tcp.local.", dns.TypePTR), Ptr: inst}}
				r.Extra = []dns.RR{
					&dns.SRV{Hdr: rrHeader(inst, dns.TypeSRV), Port: 4242, Target: "lanterne-test.local."},
					&dns.TXT{Hdr: rrHeader(inst, dns.TypeTXT), Txt: []string{"ok=1"}},
					&dns.A{Hdr: rrHeader("lanterne-test.local.", dns.TypeA), A: local},
				}
			default:
				continue
			}
			out, _ := r.Pack()
			// La réponse à l'énumération part en unicast (cas « requête
			// héritée »), le détail du service en multicast (cas d'un
			// répondeur qui ignore le bit QU).
			if len(r.Extra) == 0 {
				_, _ = responder.WriteToUDP(out, src)
			} else {
				_, _ = responder.WriteToUDP(out, mdnsDst)
			}
		}
	}()

	var mu sync.Mutex
	var fs []Finding
	opts := Options{Interface: iface, LocalIP: local, Subnet: subnet, Duration: 3 * time.Second, Logf: t.Logf}
	start := time.Now()
	err = Run(context.Background(), opts, func(f Finding) {
		mu.Lock()
		fs = append(fs, f)
		mu.Unlock()
		t.Logf("[%s] %s %s %s", f.Protocol, f.IP, f.MAC, f.Summary)
	})
	if err != nil {
		t.Errorf("Run : %v", err)
	}
	t.Logf("Run terminé en %v, %d observations", time.Since(start).Round(time.Millisecond), len(fs))
	found := false
	for _, f := range fs {
		if f.Protocol == "mdns" && f.IP == local.String() && strings.Contains(f.Summary, "Lanterne Test") && f.Detail["port"] == "4242" {
			found = true
		}
	}
	if !found {
		t.Errorf("le service mDNS de test n'a pas été découvert par le vrai groupe multicast")
	}
	// Sondes unicast vers la passerelle supposée : ne doivent ni bloquer ni paniquer.
	if subnet != nil {
		gw := append(net.IP(nil), subnet.IP.To4()...)
		gw[3]++
		start = time.Now()
		got := ProbeHost(context.Background(), gw.String(), opts)
		t.Logf("ProbeHost(%v) : %d observations en %v", gw, len(got), time.Since(start).Round(time.Millisecond))
		if time.Since(start) > 2500*time.Millisecond {
			t.Errorf("ProbeHost trop long")
		}
	}
}
