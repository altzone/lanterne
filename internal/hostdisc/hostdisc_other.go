//go:build !windows

package hostdisc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// Hors Windows (développement et tests), pas d'ARP actif : la table de
// voisinage du noyau est lue après les sondes.
const arpSupported = false

const tcpProbeTimeout = 1200 * time.Millisecond

func arpResolve(ip, src netip.Addr) (string, arpVerdict) { return "", arpUnusable }

// arpProbe : pas de ping ARP hors de Windows.
func arpProbe(ip netip.Addr, link Link) (string, time.Duration, arpVerdict) {
	return "", 0, arpUnusable
}

// ARPLookup n'existe que sous Windows.
func ARPLookup(ip, src netip.Addr) (string, error) {
	return "", errors.New("ARP actif réservé à Windows")
}

// pinger partage une socket ICMP entre toutes les sondes.
type pinger struct {
	conn    *icmp.PacketConn
	raw     bool // socket brute (droits root) ou datagramme ICMP non privilégié
	id      int
	seq     atomic.Uint32
	mu      sync.Mutex
	waiters map[string]chan pong
}

type pong struct {
	at  time.Time
	ttl int
}

var (
	pingOnce sync.Once
	shared   *pinger
)

func getPinger() *pinger {
	pingOnce.Do(func() {
		p := &pinger{id: os.Getpid() & 0xffff, waiters: map[string]chan pong{}}
		if c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0"); err == nil {
			p.conn, p.raw = c, true
		} else if c, err := icmp.ListenPacket("udp4", "0.0.0.0"); err == nil {
			p.conn = c
		} else {
			return
		}
		if p4 := p.conn.IPv4PacketConn(); p4 != nil {
			_ = p4.SetControlMessage(ipv4.FlagTTL, true)
		}
		shared = p
		go p.read()
	})
	return shared
}

func (p *pinger) read() {
	buf := make([]byte, 1500)
	p4 := p.conn.IPv4PacketConn()
	for {
		n, cm, peer, err := p4.ReadFrom(buf)
		if err != nil {
			return
		}
		m, err := icmp.ParseMessage(1, buf[:n])
		if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		echo, ok := m.Body.(*icmp.Echo)
		if !ok {
			continue
		}
		if p.raw && echo.ID != p.id {
			continue
		}
		var host string
		switch a := peer.(type) {
		case *net.UDPAddr:
			host = a.IP.String()
		case *net.IPAddr:
			host = a.IP.String()
		}
		ttl := 0
		if cm != nil {
			ttl = cm.TTL
		}
		key := fmt.Sprintf("%s/%d", host, echo.Seq)
		p.mu.Lock()
		ch := p.waiters[key]
		p.mu.Unlock()
		if ch != nil {
			select {
			case ch <- pong{time.Now(), ttl}:
			default:
			}
		}
	}
}

// Ping envoie un écho ICMP et retourne le temps de réponse et le TTL reçu.
func Ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, int, bool) {
	p := getPinger()
	if p == nil || !ip.Is4() {
		return 0, 0, false
	}
	seq := int(p.seq.Add(1) & 0xffff)
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: p.id, Seq: seq, Data: []byte("Lanterne")}}
	b, err := msg.Marshal(nil)
	if err != nil {
		return 0, 0, false
	}
	key := fmt.Sprintf("%s/%d", ip, seq)
	ch := make(chan pong, 1)
	p.mu.Lock()
	p.waiters[key] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.waiters, key)
		p.mu.Unlock()
	}()
	var dst net.Addr = &net.UDPAddr{IP: net.IP(ip.AsSlice())}
	if p.raw {
		dst = &net.IPAddr{IP: net.IP(ip.AsSlice())}
	}
	start := time.Now()
	if _, err := p.conn.WriteTo(b, dst); err != nil {
		return 0, 0, false
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case r := <-ch:
		return r.at.Sub(start), r.ttl, true
	case <-t.C:
	case <-ctx.Done():
	}
	return 0, 0, false
}

func traceHop(ctx context.Context, ip netip.Addr, ttl int, timeout time.Duration) (Hop, error) {
	c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return Hop{}, fmt.Errorf("traceroute indisponible sans droits administrateur : %w", err)
	}
	defer c.Close()
	p4 := c.IPv4PacketConn()
	if err := p4.SetTTL(ttl); err != nil {
		return Hop{}, err
	}
	id := (os.Getpid() + ttl) & 0xffff
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: ttl, Data: []byte("Lanterne")}}
	b, _ := msg.Marshal(nil)
	start := time.Now()
	if _, err := c.WriteTo(b, &net.IPAddr{IP: net.IP(ip.AsSlice())}); err != nil {
		return Hop{Timeout: true}, nil
	}
	_ = c.SetReadDeadline(start.Add(timeout))
	buf := make([]byte, 1500)
	for {
		if ctx.Err() != nil {
			return Hop{}, ctx.Err()
		}
		n, peer, err := c.ReadFrom(buf)
		if err != nil {
			return Hop{Timeout: true}, nil
		}
		m, err := icmp.ParseMessage(1, buf[:n])
		if err != nil {
			continue
		}
		rtt := float64(time.Since(start).Microseconds()) / 1000
		switch body := m.Body.(type) {
		case *icmp.Echo:
			if m.Type == ipv4.ICMPTypeEchoReply && body.ID == id {
				return Hop{IP: peer.String(), RTTMs: rtt, Final: true}, nil
			}
		case *icmp.TimeExceeded:
			// Le corps reprend l'en-tête IP et les 8 premiers octets de notre écho.
			if len(body.Data) >= 28 {
				inner := body.Data[20:28]
				if int(inner[4])<<8|int(inner[5]) == id {
					return Hop{IP: peer.String(), RTTMs: rtt}, nil
				}
			}
		}
	}
}

// Neighbors lit la table de voisinage du noyau (/proc/net/arp).
func Neighbors() []Neighbor {
	var out []Neighbor
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // en-tête
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 4 || fs[2] == "0x0" || fs[3] == "00:00:00:00:00:00" {
			continue
		}
		ip, err := netip.ParseAddr(fs[0])
		if err != nil {
			continue
		}
		n := Neighbor{IP: ip, MAC: strings.ToUpper(fs[3])}
		if len(fs) >= 6 {
			if ifc, err := net.InterfaceByName(fs[5]); err == nil {
				n.Index = ifc.Index
			}
		}
		out = append(out, n)
	}
	return out
}

func isRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

// IsRefused indique si une erreur de connexion est un refus explicite de
// l'hôte (port fermé), preuve qu'il existe.
func IsRefused(err error) bool { return isRefused(err) }
