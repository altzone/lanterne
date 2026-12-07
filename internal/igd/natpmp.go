package igd

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// natpmpPort est le port NAT-PMP de la passerelle (modifié par les tests).
var natpmpPort = 5351

const natpmpDefault = time.Second

// NATPMP demande à une passerelle son adresse publique en NAT-PMP (UDP 5351).
// Retourne nil sans réponse.
//
// Seule la demande d'adresse publique (RFC 6886, version 0, opcode 0) est
// émise, deux fois au plus dans le délai ; elle ne modifie rien. Une adresse
// 0.0.0.0 (passerelle sans connexion) donne ExternalIP vide, EpochSeconds
// restant renseigné.
func NATPMP(ctx context.Context, ip string, timeout time.Duration) *model.NATPMPInfo {
	addr, err := parseAddr(ip)
	if err != nil || !addr.Is4() || ctx.Err() != nil {
		return nil // NAT-PMP n'existe qu'en IPv4
	}
	if timeout <= 0 {
		timeout = natpmpDefault
	}
	// Socket connecté : seules les réponses de la passerelle sont reçues, et
	// un port fermé se signale aussitôt (ICMP).
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, uint16(natpmpPort))))
	if err != nil {
		return nil
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() }) // l'annulation débloque la lecture
	defer stop()

	start := time.Now()
	limits := [2]time.Time{start.Add(timeout * 2 / 5), start.Add(timeout)}
	buf := make([]byte, 64)
	for _, limit := range limits {
		if _, err := conn.Write([]byte{0, 0}); err != nil {
			return nil
		}
		conn.SetReadDeadline(limit)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				ne, isNet := err.(net.Error)
				if ctx.Err() == nil && isNet && ne.Timeout() {
					break // essai suivant
				}
				return nil // port fermé, annulation
			}
			if info := parseNATPMP(buf[:n]); info != nil {
				return info
			}
			// Réponse invalide ou refus : on écoute jusqu'à l'échéance.
		}
	}
	return nil
}

// parseNATPMP lit une réponse à la demande d'adresse publique : version 0,
// opcode 128, code de résultat 0.
func parseNATPMP(b []byte) *model.NATPMPInfo {
	if len(b) < 12 || b[0] != 0 || b[1] != 128 || binary.BigEndian.Uint16(b[2:4]) != 0 {
		return nil
	}
	info := &model.NATPMPInfo{EpochSeconds: int64(binary.BigEndian.Uint32(b[4:8]))}
	if a := netip.AddrFrom4([4]byte(b[8:12])); !a.IsUnspecified() {
		info.ExternalIP = a.String()
	}
	return info
}
