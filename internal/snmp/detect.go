package snmp

import (
	"context"
	"errors"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/altzone/lanterne/internal/model"
)

const (
	// maxCommunities borne le nombre de communautés essayées par hôte.
	maxCommunities = 16
	// communityGrace : après une première réponse, délai laissé aux
	// identifiants plus prioritaires pour répondre à leur tour.
	communityGrace = 120 * time.Millisecond
	// v3Grace : idem quand seul un identifiant v3 a répondu.
	v3Grace = 200 * time.Millisecond
)

// detect cherche l'identifiant auquel l'agent répond. Tous les identifiants
// sont essayés en parallèle dans une fenêtre d'environ cfg.Timeout ; l'ordre
// de préférence est : communautés dans l'ordre (v2c avant v1), puis
// identifiants v3 dans l'ordre. Retourne nil si rien ne répond.
func detect(ctx context.Context, ip string, cfg Config) *credential {
	dctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	type result struct {
		prio int
		cred *credential
	}
	results := make(chan result, 1+len(cfg.V3))
	pending := 0

	// Les communautés (et la détection de port fermé) partagent une socket.
	// Sans communauté à essayer, cette goroutine ne sert que de témoin de
	// port fermé : on n'attend pas son résultat.
	watchOnly := len(cfg.Communities) == 0
	if !watchOnly {
		pending++
	}
	go func() {
		cred, refused := detectCommunities(dctx, ip, cfg.Port, cfg.Communities, cfg.Timeout)
		if refused {
			cancel() // port fermé : inutile d'attendre les essais v3
		}
		if !watchOnly {
			results <- result{prio: 0, cred: cred}
		}
	}()
	for i := range cfg.V3 {
		v3 := cfg.V3[i]
		prio := 1 + i
		pending++
		go func() {
			var cred *credential
			if tryV3(dctx, ip, cfg.Port, &v3, cfg.Timeout) {
				cred = &credential{version: gosnmp.Version3, v3: &v3}
			}
			results <- result{prio: prio, cred: cred}
		}()
	}

	// finished[p] : l'essai de priorité p a rendu son verdict.
	finished := make([]bool, 1+len(cfg.V3))
	finished[0] = watchOnly
	var best *result
	var grace <-chan time.Time
	for pending > 0 {
		select {
		case r := <-results:
			pending--
			finished[r.prio] = true
			if r.cred != nil && (best == nil || r.prio < best.prio) {
				rr := r
				best = &rr
			}
			if best == nil {
				continue
			}
			betterPending := false
			for p := 0; p < best.prio; p++ {
				if !finished[p] {
					betterPending = true
					break
				}
			}
			if !betterPending {
				return best.cred
			}
			if grace == nil {
				grace = time.After(v3Grace)
			}
		case <-grace:
			// Un agent v3 a répondu et aucun identifiant plus prioritaire ne
			// s'est manifesté entre-temps : on retient le meilleur connu.
			return best.cred
		}
	}
	if best != nil {
		return best.cred
	}
	return nil
}

// tryV3 vérifie qu'un identifiant v3 obtient une vraie réponse.
func tryV3(ctx context.Context, ip string, port int, cred *model.SNMPv3Cred, budget time.Duration) bool {
	s, err := openSession(ctx, ip, port, credential{version: gosnmp.Version3, v3: cred}, budget/2, 1)
	if err != nil {
		return false
	}
	defer s.close()
	p, err := s.do(func() (*gosnmp.SnmpPacket, error) {
		return s.g.Get([]string{oidSysObjectID, oidSysDescr})
	})
	return err == nil && p.PDUType == gosnmp.GetResponse && !accessDenied(p.Error)
}

// accessDenied reconnaît une réponse d'agent qui refuse l'accès : identifiant
// reconnu mais niveau de sécurité ou vue insuffisants.
func accessDenied(e gosnmp.SNMPError) bool {
	return e == gosnmp.AuthorizationError || e == gosnmp.NoAccess
}

// communityAttempt est un couple (communauté, version) essayé.
type communityAttempt struct {
	cred   credential
	packet []byte
}

// detectCommunities envoie, depuis une seule socket, une requête GET par
// couple (communauté, version) et retient la réponse la plus prioritaire.
// refused vaut true si l'hôte a signalé que le port est fermé (ICMP port
// inaccessible), ce qui évite d'attendre tout le délai. Sous Windows, Go
// désactive ce signalement sur ses sockets UDP (SIO_UDP_CONNRESET) : un port
// fermé y reste silencieux et la sonde attend son délai.
func detectCommunities(ctx context.Context, ip string, port int, communities []string, budget time.Duration) (cred *credential, refused bool) {
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil || raddr.IP == nil {
		return nil, false
	}
	network := "udp6"
	if raddr.IP.To4() != nil {
		network = "udp4"
	}

	base := rand.Uint32()>>2 + 1 //nolint:gosec // identifiant de requête, pas un secret
	var attempts []communityAttempt
	for _, c := range communities {
		for _, v := range []gosnmp.SnmpVersion{gosnmp.Version2c, gosnmp.Version1} {
			pkt, err := encodeGet(v, c, base+uint32(len(attempts)), oidSysObjectID, oidSysDescr) //nolint:gosec
			if err != nil {
				continue
			}
			attempts = append(attempts, communityAttempt{cred: credential{version: v, community: c}, packet: pkt})
		}
	}

	conn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, false
	}
	defer conn.Close()

	var refusedFlag atomic.Bool
	wake := func() { _ = conn.SetReadDeadline(time.Unix(1, 0)) }
	stopAfter := context.AfterFunc(ctx, wake)
	defer stopAfter()

	// Sonde témoin sur une socket connectée : seule une socket connectée
	// reçoit l'erreur ICMP « port inaccessible » sous Linux.
	canaryPkt, _ := encodeGet(gosnmp.Version2c, "public", base-1, oidSysObjectID)
	if len(attempts) > 0 {
		canaryPkt = attempts[0].packet
	}
	if canary, err := net.DialUDP(network, nil, raddr); err == nil {
		defer canary.Close()
		stopCanary := context.AfterFunc(ctx, func() { _ = canary.SetReadDeadline(time.Unix(1, 0)) })
		defer stopCanary()
		go func() {
			buf := make([]byte, 2048)
			_ = canary.SetReadDeadline(time.Now().Add(budget))
			if _, err := canary.Write(canaryPkt); err != nil {
				return
			}
			for {
				_, err := canary.Read(buf)
				if err == nil {
					continue // une vraie réponse : la socket principale la reçoit aussi
				}
				if isRefusal(err) {
					refusedFlag.Store(true)
					wake()
				}
				return
			}
		}()
	}

	if len(attempts) == 0 {
		// Aucun essai par communauté : on attend seulement le verdict du témoin.
		buf := make([]byte, 512)
		_ = conn.SetReadDeadline(time.Now().Add(budget))
		for ctx.Err() == nil && !refusedFlag.Load() {
			if _, _, err := conn.ReadFromUDP(buf); err != nil {
				break
			}
		}
		return nil, refusedFlag.Load()
	}

	send := func(answered []bool) {
		for i, a := range attempts {
			if answered == nil || !answered[i] {
				_, _ = conn.WriteToUDP(a.packet, raddr)
			}
		}
	}

	start := time.Now()
	deadline := start.Add(budget)
	resendAt := start.Add(budget / 2)
	resent := false
	answered := make([]bool, len(attempts))
	best := -1
	var graceUntil time.Time
	buf := make([]byte, 16384)
	decoder := &gosnmp.GoSNMP{}

	send(nil)
	for {
		if refusedFlag.Load() {
			return nil, true
		}
		if ctx.Err() != nil {
			break
		}
		now := time.Now()
		if best >= 0 && !now.Before(graceUntil) {
			break
		}
		if !now.Before(deadline) {
			break
		}
		if !resent && !now.Before(resendAt) {
			resent = true
			if best < 0 {
				send(answered)
			}
		}
		next := deadline
		if !resent && resendAt.Before(next) {
			next = resendAt
		}
		if best >= 0 && graceUntil.Before(next) {
			next = graceUntil
		}
		_ = conn.SetReadDeadline(next)
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				break
			}
			if isRefusal(err) {
				// Un système qui remonte l'ICMP « port inaccessible » sur la
				// socket non connectée elle-même.
				return nil, true
			}
			break
		}
		idx := matchResponse(decoder, buf[:n], base, attempts)
		if idx < 0 {
			continue
		}
		answered[idx] = true
		if best < 0 || idx < best {
			best = idx
		}
		if best == 0 {
			break
		}
		if graceUntil.IsZero() {
			graceUntil = time.Now().Add(communityGrace)
		}
	}
	if best < 0 {
		return nil, refusedFlag.Load()
	}
	c := attempts[best].cred
	return &c, false
}

// isRefusal reconnaît l'erreur de socket provoquée par un ICMP « port
// inaccessible » (ECONNREFUSED sous Unix, WSAECONNRESET sous Windows).
func isRefusal(err error) bool {
	if err == nil || errors.Is(err, net.ErrClosed) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "refused") || strings.Contains(msg, "forcibly closed") ||
		strings.Contains(msg, "connection reset") || strings.Contains(msg, "unreachable")
}

// encodeGet construit une requête GET v1/v2c avec un identifiant de requête
// choisi.
func encodeGet(version gosnmp.SnmpVersion, community string, requestID uint32, oids ...string) ([]byte, error) {
	enc := &gosnmp.GoSNMP{Version: version, Community: community}
	enc.SetRequestID(requestID - 1) // SnmpEncodePacket incrémente avant usage
	pdus := make([]gosnmp.SnmpPDU, len(oids))
	for i, o := range oids {
		pdus[i] = gosnmp.SnmpPDU{Name: "." + o, Type: gosnmp.Null}
	}
	return enc.SnmpEncodePacket(gosnmp.GetRequest, pdus, 0, 0)
}

// matchResponse retourne l'indice de l'essai auquel répond le datagramme,
// ou -1 s'il n'est pas une réponse valide.
func matchResponse(decoder *gosnmp.GoSNMP, data []byte, base uint32, attempts []communityAttempt) (idx int) {
	defer func() {
		if recover() != nil {
			idx = -1
		}
	}()
	pkt, err := decoder.SnmpDecodePacket(data)
	if err != nil || pkt == nil || pkt.PDUType != gosnmp.GetResponse || accessDenied(pkt.Error) {
		return -1
	}
	if pkt.RequestID < base {
		return -1
	}
	i := int(pkt.RequestID - base)
	if i >= len(attempts) || attempts[i].cred.version != pkt.Version {
		return -1
	}
	return i
}

// cleanCommunities dédoublonne et borne la liste des communautés.
func cleanCommunities(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, c := range in {
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
		if len(out) == maxCommunities {
			break
		}
	}
	return out
}
