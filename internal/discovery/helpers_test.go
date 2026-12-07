package discovery

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

var loopback = net.IPv4(127, 0, 0, 1)

// collector rassemble les observations émises pendant un test.
type collector struct {
	mu sync.Mutex
	fs []Finding
}

func (c *collector) emit(f Finding) {
	c.mu.Lock()
	c.fs = append(c.fs, f)
	c.mu.Unlock()
}

func (c *collector) all() []Finding {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Finding(nil), c.fs...)
}

// device applique toutes les observations d'un protocole à une fiche vierge.
func (c *collector) device(proto string) *model.Device {
	d := &model.Device{}
	for _, f := range c.all() {
		if proto == "" || f.Protocol == proto {
			f.Apply(d)
		}
	}
	return d
}

// testOptions : session liée à la boucle locale, journal dans le test.
func testOptions(t *testing.T, protocols ...string) Options {
	t.Helper()
	return Options{
		LocalIP:   loopback,
		Subnet:    &net.IPNet{IP: net.IPv4(127, 0, 0, 0), Mask: net.CIDRMask(8, 32)},
		Duration:  900 * time.Millisecond,
		Protocols: protocols,
		Logf:      t.Logf,
	}
}

// quiet coupe les écoutes sur ports fixes et raccourcit les relances pendant
// un test, puis restaure l'état.
func quiet(t *testing.T) {
	t.Helper()
	oldShared, oldMDNS, oldSSDP, oldWSD, oldResend := sharedListeners, mdnsSharedListen, ssdpSharedListen, wsdSharedListen, activeResend
	sharedListeners, mdnsSharedListen, ssdpSharedListen, wsdSharedListen = false, false, false, false
	activeResend = []time.Duration{150 * time.Millisecond}
	t.Cleanup(func() {
		sharedListeners, mdnsSharedListen, ssdpSharedListen, wsdSharedListen, activeResend = oldShared, oldMDNS, oldSSDP, oldWSD, oldResend
		for k := range dstOverride {
			delete(dstOverride, k)
		}
	})
}

// fakeUDP démarre un répondeur UDP local ; reply retourne les datagrammes à
// renvoyer à l'émetteur pour chaque datagramme reçu.
func fakeUDP(t *testing.T, reply func(req []byte) [][]byte) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopback})
	if err != nil {
		t.Fatalf("répondeur UDP : %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 65536)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			for _, out := range reply(append([]byte(nil), buf[:n]...)) {
				_, _ = conn.WriteToUDP(out, src)
			}
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr)
}

func runProto(t *testing.T, opts Options) *collector {
	t.Helper()
	c := &collector{}
	if err := Run(context.Background(), opts, c.emit); err != nil {
		t.Fatalf("Run : %v", err)
	}
	return c
}

func hasName(d *model.Device, source, name string) bool {
	for _, n := range d.Names {
		if n.Source == source && n.Name == name {
			return true
		}
	}
	return false
}

func hasSource(d *model.Device, src string) bool {
	for _, s := range d.Sources {
		if s == src {
			return true
		}
	}
	return false
}

func sleepMs(n int) { time.Sleep(time.Duration(n) * time.Millisecond) }
