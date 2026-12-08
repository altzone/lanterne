//go:build windows

package hostdisc

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const arpSupported = true

// Sous Windows, un refus de connexion n'est signalé qu'après plusieurs
// réémissions du SYN (environ 2 s) : le délai doit couvrir cette attente.
const tcpProbeTimeout = 2500 * time.Millisecond

var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
	procSendARP         = iphlpapi.NewProc("SendARP")
	procGetIpNetTable   = iphlpapi.NewProc("GetIpNetTable")
	procResolveIpNetEnt = iphlpapi.NewProc("ResolveIpNetEntry2")
)

// Structures de icmpapi.h (disposition 64 bits : amd64 et arm64).
type ipOptionInformation struct {
	TTL         uint8
	Tos         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uintptr
}

type icmpEchoReply struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          uintptr
	Options       ipOptionInformation
}

const (
	ipSuccess           = 0
	ipTTLExpiredTransit = 11013
	invalidHandle       = ^uintptr(0)
)

var echoPayload = []byte("LanterneLanterneLanterneLanterne") // 32 octets

func addrValue(ip netip.Addr) uint32 {
	b := ip.As4()
	return binary.LittleEndian.Uint32(b[:]) // IPAddr : octets dans l'ordre réseau
}

// sendEcho envoie un écho ICMP via l'API Windows (aucun droit particulier).
func sendEcho(ip netip.Addr, timeout time.Duration, ttl int) (reply icmpEchoReply, ok bool, err error) {
	h, _, e := procIcmpCreateFile.Call()
	if h == invalidHandle || h == 0 {
		return reply, false, fmt.Errorf("IcmpCreateFile: %w", e)
	}
	defer procIcmpCloseHandle.Call(h)

	var opts *ipOptionInformation
	if ttl > 0 {
		opts = &ipOptionInformation{TTL: uint8(ttl)}
	}
	buf := make([]byte, int(unsafe.Sizeof(icmpEchoReply{}))+len(echoPayload)+16)
	ms := timeout.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	n, _, _ := procIcmpSendEcho.Call(
		h,
		uintptr(addrValue(ip)),
		uintptr(unsafe.Pointer(&echoPayload[0])),
		uintptr(len(echoPayload)),
		uintptr(unsafe.Pointer(opts)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(ms),
	)
	// La fonction rend un DWORD : les bits hauts du registre ne comptent pas.
	if uint32(n) == 0 {
		return reply, false, nil
	}
	reply = *(*icmpEchoReply)(unsafe.Pointer(&buf[0]))
	return reply, true, nil
}

// Ping envoie un écho ICMP et retourne le temps de réponse et le TTL reçu.
func Ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, int, bool) {
	if ctx.Err() != nil || !ip.Is4() {
		return 0, 0, false
	}
	start := time.Now()
	r, ok, err := sendEcho(ip, timeout, 0)
	if err != nil || !ok || r.Status != ipSuccess {
		return 0, 0, false
	}
	// La réponse doit venir de l'adresse interrogée : à un écho envoyé à une
	// adresse de diffusion, ce sont les voisins qui répondent.
	if r.Address != addrValue(ip) {
		return 0, 0, false
	}
	rtt := time.Duration(r.RoundTripTime) * time.Millisecond
	if rtt == 0 {
		// L'API arrondit à la milliseconde : en dessous, on garde la mesure locale.
		if el := time.Since(start); el < time.Millisecond {
			rtt = el
		} else {
			rtt = 500 * time.Microsecond
		}
	}
	return rtt, int(r.Options.TTL), true
}

func traceHop(ctx context.Context, ip netip.Addr, ttl int, timeout time.Duration) (Hop, error) {
	r, ok, err := sendEcho(ip, timeout, ttl)
	if err != nil {
		return Hop{}, err
	}
	if !ok || (r.Status != ipSuccess && r.Status != ipTTLExpiredTransit) {
		return Hop{Timeout: true}, nil
	}
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, r.Address)
	return Hop{
		IP:    net.IP(b).String(),
		RTTMs: float64(r.RoundTripTime),
		Final: r.Status == ipSuccess,
	}, nil
}

// arpResolve interroge directement l'hôte en ARP (SendARP).
func arpResolve(ip, src netip.Addr) (string, arpVerdict) {
	mac, err := ARPLookup(ip, src)
	if err == nil {
		return mac, arpFound
	}
	var code windows.Errno
	if errors.As(err, &code) {
		return "", arpVerdictOf(uint32(code))
	}
	// SendARP a réussi sans rendre d'adresse matérielle (interface sans ARP :
	// tunnel, WWAN). Ce n'est pas une absence : ICMP et TCP décideront.
	return "", arpUnusable
}

// mibIPNetRow2 est MIB_IPNET_ROW2 (netioapi.h), 88 octets.
type mibIPNetRow2 struct {
	Address               [28]byte // SOCKADDR_INET
	InterfaceIndex        uint32
	InterfaceLuid         uint64
	PhysicalAddress       [32]byte
	PhysicalAddressLength uint32
	State                 uint32
	Flags                 uint32
	ReachabilityTime      uint32
}

// sockaddrInet4 remplit un SOCKADDR_INET pour une adresse IPv4.
func sockaddrInet4(ip netip.Addr) (sa [28]byte) {
	binary.LittleEndian.PutUint16(sa[0:2], windows.AF_INET)
	a := ip.As4()
	copy(sa[4:8], a[:])
	return sa
}

// arpProbe pose la question ARP sur le fil et mesure le temps de la réponse.
//
// ResolveIpNetEntry2 efface d'abord ce que Windows savait de ce voisin, puis
// l'interroge : la réponse vient de l'appareil, jamais de la mémoire du
// poste. SendARP, lui, peut rendre une adresse apprise un peu plus tôt ; il
// ne sert que de repli, si l'autre fonction se dérobe.
func arpProbe(ip netip.Addr, link Link) (string, time.Duration, arpVerdict) {
	start := time.Now()
	if mac, code, tried := resolveNeighbor(ip, link); tried {
		took := time.Since(start)
		switch {
		case code == 0 && mac != "":
			return mac, took, arpFound
		case code == 0 || arpVerdictOf(uint32(code)) == arpAbsent:
			return "", took, arpAbsent
		}
		// Autre échec : la fonction ne s'applique pas ici, SendARP décidera.
		start = time.Now()
	}
	mac, verdict := arpResolve(ip, link.Source)
	return mac, time.Since(start), verdict
}

// resolveNeighbor appelle ResolveIpNetEntry2 ; tried est faux si l'appel n'a
// pas pu être tenté (interface inconnue, fonction absente).
func resolveNeighbor(ip netip.Addr, link Link) (mac string, code windows.Errno, tried bool) {
	if link.Index == 0 || !ip.Is4() || procResolveIpNetEnt.Find() != nil {
		return "", 0, false
	}
	row := mibIPNetRow2{Address: sockaddrInet4(ip), InterfaceIndex: uint32(link.Index)}
	var src *[28]byte
	if link.Source.Is4() {
		s := sockaddrInet4(link.Source)
		src = &s
	}
	ret, _, _ := procResolveIpNetEnt.Call(uintptr(unsafe.Pointer(&row)), uintptr(unsafe.Pointer(src)))
	if code = windows.Errno(ret); code != 0 {
		return "", code, true
	}
	mac, _ = physicalMAC(row.PhysicalAddress[:], row.PhysicalAddressLength)
	return mac, 0, true
}

// physicalMAC valide une adresse matérielle rendue par Windows.
func physicalMAC(b []byte, n uint32) (string, bool) {
	if n != 6 || len(b) < 6 {
		return "", false
	}
	hw := net.HardwareAddr(b[:6])
	if hw[0]&1 != 0 || (hw[0]|hw[1]|hw[2]|hw[3]|hw[4]|hw[5]) == 0 {
		return "", false
	}
	return strings.ToUpper(hw.String()), true
}

// arpVerdictOf interprète le code rendu par SendARP. Seuls deux codes disent
// que l'hôte n'a pas répondu ; tout autre échec (interface sans ARP, adresse
// source refusée, fonction indisponible) vient du poste lui-même et ne
// prouve rien sur l'hôte.
func arpVerdictOf(code uint32) arpVerdict {
	switch windows.Errno(code) {
	case windows.ERROR_BAD_NET_NAME, // pas de réponse (Windows Vista et suivants)
		windows.ERROR_GEN_FAILURE: // pas de réponse (anciens Windows)
		return arpAbsent
	}
	return arpUnusable
}

// ARPLookup interroge l'hôte en ARP et retourne son adresse MAC ; l'erreur
// porte le code rendu par Windows (diagnostic).
func ARPLookup(ip, src netip.Addr) (string, error) {
	if !ip.Is4() {
		return "", errors.New("adresse IPv4 attendue")
	}
	var mac [8]byte
	size := uint32(len(mac))
	var srcVal uint32
	if src.IsValid() && src.Is4() {
		srcVal = addrValue(src)
	}
	ret, _, _ := procSendARP.Call(
		uintptr(addrValue(ip)),
		uintptr(srcVal),
		uintptr(unsafe.Pointer(&mac[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if code := uint32(ret); code != 0 { // DWORD : bits hauts ignorés
		return "", fmt.Errorf("SendARP : %w", windows.Errno(code))
	}
	if size != 6 {
		return "", fmt.Errorf("SendARP : adresse de %d octets", size)
	}
	hw := net.HardwareAddr(mac[:6])
	zero := true
	for _, b := range hw {
		if b != 0 {
			zero = false
		}
	}
	if zero {
		return "", errors.New("SendARP : adresse nulle")
	}
	if hw[0]&1 != 0 {
		// Adresse de groupe (diffusion) : ce n'est pas un hôte.
		return "", errors.New("SendARP : adresse de diffusion")
	}
	return strings.ToUpper(hw.String()), nil
}

// Neighbors lit la table ARP du système (GetIpNetTable).
func Neighbors() []Neighbor {
	var out []Neighbor
	var size uint32
	procGetIpNetTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size == 0 {
		return out
	}
	for i := 0; i < 3; i++ {
		buf := make([]byte, size)
		ret, _, _ := procGetIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
		if uint32(ret) == uint32(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if uint32(ret) != 0 || len(buf) < 4 {
			return out
		}
		// MIB_IPNETTABLE : dwNumEntries puis des MIB_IPNETROW de 24 octets
		// (dwIndex, dwPhysAddrLen, bPhysAddr[8], dwAddr, dwType).
		n := int(binary.LittleEndian.Uint32(buf[0:4]))
		const rowSize = 24
		for r := 0; r < n; r++ {
			off := 4 + r*rowSize
			if off+rowSize > len(buf) {
				break
			}
			row := buf[off : off+rowSize]
			physLen := binary.LittleEndian.Uint32(row[4:8])
			typ := binary.LittleEndian.Uint32(row[20:24])
			if physLen != 6 || typ == 2 { // 2 = entrée invalide
				continue
			}
			hw := net.HardwareAddr(row[8:14])
			if hw[0]&0x01 != 0 { // diffusion et multicast
				continue
			}
			zero := true
			for _, b := range hw {
				if b != 0 {
					zero = false
				}
			}
			if zero {
				continue
			}
			out = append(out, Neighbor{
				IP:    netip.AddrFrom4([4]byte{row[16], row[17], row[18], row[19]}),
				MAC:   strings.ToUpper(hw.String()),
				Index: int(binary.LittleEndian.Uint32(row[0:4])),
			})
		}
		return out
	}
	return out
}

func isRefused(err error) bool {
	return errors.Is(err, windows.WSAECONNREFUSED)
}

// IsRefused indique si une erreur de connexion est un refus explicite de
// l'hôte (port fermé), preuve qu'il existe.
func IsRefused(err error) bool { return isRefused(err) }
