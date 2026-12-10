//go:build darwin

package hostdisc

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/netinfo"
)

// Sur une vraie machine, une fois la passerelle sollicitée, la table ARP lue
// par sysctl contient son adresse MAC.
func TestNeighborsDarwin(t *testing.T) {
	nets, err := netinfo.Networks()
	if err != nil {
		t.Fatal(err)
	}
	var gw netip.Addr
	for _, n := range nets {
		if n.IsDefault && n.Gateway != "" {
			gw, _ = netip.ParseAddr(n.Gateway)
		}
	}
	if !gw.IsValid() {
		t.Skip("pas de passerelle")
	}
	// Un datagramme suffit à faire poser la question ARP par le noyau.
	if c, err := net.DialTimeout("udp4", net.JoinHostPort(gw.String(), "9"), time.Second); err == nil {
		_, _ = c.Write([]byte("lanterne"))
		c.Close()
	}
	rtt, ttl, ok := Ping(context.Background(), gw, 2*time.Second)
	t.Logf("ping de la passerelle %s : %v, TTL %d, réponse %v", gw, rtt, ttl, ok)
	var found bool
	for i := 0; i < 20 && !found; i++ {
		for _, n := range Neighbors() {
			if n.IP == gw {
				t.Logf("passerelle %s → %s (interface %d)", n.IP, n.MAC, n.Index)
				found = true
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !found {
		t.Errorf("la passerelle %s n'est pas dans la table ARP : %v", gw, Neighbors())
	}
}
