//go:build windows

package hostdisc

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Seule l'absence de réponse fait conclure que l'hôte n'est pas là : tout
// autre échec de SendARP laisse l'ICMP et le TCP décider.
func TestARPVerdict(t *testing.T) {
	cases := map[windows.Errno]arpVerdict{
		windows.ERROR_BAD_NET_NAME:      arpAbsent,
		windows.ERROR_GEN_FAILURE:       arpAbsent,
		windows.ERROR_NOT_SUPPORTED:     arpUnusable,
		windows.ERROR_INVALID_PARAMETER: arpUnusable,
		windows.ERROR_NOT_FOUND:         arpUnusable,
		windows.ERROR_ACCESS_DENIED:     arpUnusable,
	}
	for code, want := range cases {
		if got := arpVerdictOf(uint32(code)); got != want {
			t.Errorf("code %d : %v ; attendu %v", uint32(code), got, want)
		}
	}
}

// L'écho ICMP passe par l'API Windows : la boucle locale doit répondre, avec
// un TTL lu dans la réponse.
func TestPingLoopback(t *testing.T) {
	rtt, ttl, ok := Ping(context.Background(), netip.MustParseAddr("127.0.0.1"), time.Second)
	if !ok {
		t.Fatal("pas de réponse de 127.0.0.1")
	}
	if rtt <= 0 || rtt > time.Second {
		t.Errorf("temps de réponse %v", rtt)
	}
	if ttl <= 0 || ttl > 255 {
		t.Errorf("TTL %d", ttl)
	}
}
