//go:build windows

package hostdisc

import (
	"context"
	"net/netip"
	"testing"
	"time"
	"unsafe"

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

// TestResolveNeighbor interroge en ARP un voisin réel de la machine d'essai,
// s'il y en a un : la fonction doit soit rendre son adresse, soit dire qu'il
// n'a pas répondu. Tout autre code signalerait une structure mal décrite.
func TestResolveNeighbor(t *testing.T) {
	if sa := sockaddrInet4(netip.MustParseAddr("192.168.1.20")); sa[0] != 2 || sa[1] != 0 || sa[4] != 192 || sa[7] != 20 {
		t.Errorf("SOCKADDR_INET : % x", sa)
	}
	if size := unsafe.Sizeof(mibIPNetRow2{}); size != 88 {
		t.Errorf("MIB_IPNET_ROW2 : %d octets, 88 attendus", size)
	}
	if _, ok := physicalMAC([]byte{0, 0, 0, 0, 0, 0}, 6); ok {
		t.Error("adresse nulle acceptée")
	}
	if mac, ok := physicalMAC([]byte{0x00, 0x1b, 0x54, 1, 2, 3, 0, 0}, 6); !ok || mac != "00:1B:54:01:02:03" {
		t.Errorf("adresse : %q %v", mac, ok)
	}
	for _, n := range Neighbors() {
		if n.Index == 0 || !n.IP.Is4() || n.IP.IsMulticast() || n.IP.As4()[3] == 255 {
			continue
		}
		mac, code, tried := resolveNeighbor(n.IP, Link{Index: n.Index})
		t.Logf("voisin %s (%s, interface %d) : ResolveIpNetEntry2 → %q, code %d, tenté %v", n.IP, n.MAC, n.Index, mac, uint32(code), tried)
		if !tried {
			t.Error("appel non tenté")
		}
		if code != 0 && arpVerdictOf(uint32(code)) != arpAbsent {
			t.Errorf("code inattendu : %d (%v)", uint32(code), code)
		}
		mac2, took, verdict := arpProbe(n.IP, Link{Index: n.Index})
		t.Logf("arpProbe → %q en %v, verdict %d", mac2, took, verdict)
		return
	}
	t.Log("aucun voisin dans la table : appel réel non essayé")
}
