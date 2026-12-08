package hostdisc

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestTCPPing(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	open := l.Addr().(*net.TCPAddr).Port
	// Un port qu'on vient de libérer refuse la connexion.
	l2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l2.Addr().(*net.TCPAddr).Port
	l2.Close()

	lo := netip.MustParseAddr("127.0.0.1")
	r, ok := TCPPing(context.Background(), lo, []int{open}, 3*time.Second)
	if !ok || !r.Open || r.Port != open || r.RTT <= 0 {
		t.Errorf("port ouvert : %+v %v", r, ok)
	}
	r, ok = TCPPing(context.Background(), lo, []int{closed}, 3*time.Second)
	if !ok || r.Open || r.Port != closed {
		t.Errorf("port fermé (refus = hôte présent) : %+v %v", r, ok)
	}
	// Ouvert et fermé ensemble : le port ouvert l'emporte.
	r, ok = TCPPing(context.Background(), lo, []int{closed, open}, 3*time.Second)
	if !ok || !r.Open || r.Port != open {
		t.Errorf("ouvert + fermé : %+v %v", r, ok)
	}
	if _, ok := TCPPing(context.Background(), lo, nil, time.Second); ok {
		t.Error("sans port, pas de réponse")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok := TCPPing(ctx, netip.MustParseAddr("192.0.2.1"), []int{80}, 3*time.Second); ok {
		t.Error("contexte annulé : pas de réponse")
	}
}

func TestARPPing(t *testing.T) {
	link := &Link{Prefix: netip.MustParsePrefix("192.168.1.0/24"), Source: netip.MustParseAddr("192.168.1.10"), Index: 3}
	ip := netip.MustParseAddr("192.168.1.20")
	if !arpSupported {
		if _, _, ok, err := ARPPing(context.Background(), ip, link, time.Second); ok || err != ErrARPUnsupported {
			t.Errorf("système sans ARP : %v %v", ok, err)
		}
		return
	}
	defer func(f func(netip.Addr, Link) (string, time.Duration, arpVerdict)) { arpProbeFn = f }(arpProbeFn)

	arpProbeFn = func(netip.Addr, Link) (string, time.Duration, arpVerdict) {
		return "AA:BB:CC:00:11:22", 3 * time.Millisecond, arpFound
	}
	mac, rtt, ok, err := ARPPing(context.Background(), ip, link, time.Second)
	if !ok || err != nil || mac != "AA:BB:CC:00:11:22" || rtt < 3*time.Millisecond || rtt > 500*time.Millisecond {
		t.Errorf("réponse : %q %v %v %v", mac, rtt, ok, err)
	}
	// Hors du réseau local, adresse de réseau ou de diffusion : pas d'ARP.
	for _, target := range []string{"192.168.1.0", "192.168.1.255"} {
		if _, _, ok, err := ARPPing(context.Background(), netip.MustParseAddr(target), link, time.Second); ok || err != ErrARPOffLink {
			t.Errorf("%s : %v %v", target, ok, err)
		}
	}
	if _, _, ok, err := ARPPing(context.Background(), ip, nil, time.Second); ok || err != ErrARPOffLink {
		t.Errorf("sans lien : %v %v", ok, err)
	}
	arpProbeFn = func(netip.Addr, Link) (string, time.Duration, arpVerdict) { return "", 0, arpAbsent }
	if _, _, ok, err := ARPPing(context.Background(), ip, link, time.Second); ok || err != nil {
		t.Errorf("hôte absent : %v %v", ok, err)
	}

	// Une question lente n'est posée qu'une fois : les pings suivants
	// attendent sa réponse au lieu d'en lancer d'autres.
	var calls atomic.Int32
	release := make(chan struct{})
	arpProbeFn = func(netip.Addr, Link) (string, time.Duration, arpVerdict) {
		calls.Add(1)
		<-release
		return "AA:BB:CC:00:11:22", 0, arpFound
	}
	for i := 0; i < 3; i++ {
		if _, _, ok, _ := ARPPing(context.Background(), ip, link, 30*time.Millisecond); ok {
			t.Error("réponse avant la fin de la question")
		}
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("%d questions ARP lancées, une attendue", n)
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, running := arpCalls.Load(ip); !running {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, running := arpCalls.Load(ip); running {
		t.Error("la question terminée est restée enregistrée")
	}
}
