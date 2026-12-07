package discovery

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"
)

// udpProto décrit un protocole de découverte simple sur UDP : une ou
// plusieurs requêtes en broadcast/multicast, des réponses à analyser. La
// plupart des protocoles constructeur (MNDP, Ubiquiti, SADP...) tiennent dans
// ce moule ; ajouter un protocole revient à remplir cette structure dans un
// nouveau fichier et à l'enregistrer.
type udpProto struct {
	id string
	// listenPort : port d'écoute partagé pour les annonces spontanées et les
	// réponses envoyées en broadcast/multicast (0 = aucune écoute).
	listenPort int
	groups     []net.IP // groupes multicast à rejoindre sur listenPort
	// exclusive : écoute sans partage de port. À utiliser pour un port de
	// service (DHCP) : si un serveur local l'occupe déjà, on renonce plutôt
	// que de risquer de lui prendre son trafic.
	exclusive bool
	// bindPort : port source souhaité pour les requêtes (0 = éphémère). S'il
	// est occupé, on se rabat sur un port éphémère.
	bindPort int
	// queries retourne les requêtes à émettre ; nil = écoute seule.
	queries func(s *session) []udpQuery
	// parse analyse un datagramme reçu. Ne doit jamais paniquer.
	parse func(s *session, data []byte, src *net.UDPAddr) []Finding
}

type udpQuery struct {
	payload []byte
	dsts    []*net.UDPAddr
}

// sharedListeners permet aux tests de couper les écoutes sur ports fixes.
var sharedListeners = true

// dstOverride remplace, dans les tests, les destinations d'un protocole.
var dstOverride = map[string][]*net.UDPAddr{}

// dsts retourne les destinations d'un protocole (ou leur remplacement de test).
func (s *session) dsts(id string, def ...*net.UDPAddr) []*net.UDPAddr {
	if o, ok := dstOverride[id]; ok {
		return o
	}
	return def
}

// discover exécute le protocole jusqu'à la fin de ctx.
func (p *udpProto) discover(ctx context.Context, s *session) error {
	var (
		conns   []*net.UDPConn
		sender  *net.UDPConn
		lastErr error
	)
	if p.queries != nil {
		if p.bindPort != 0 {
			sender, lastErr = s.openSocket(ctx, p.bindPort, true)
		}
		if sender == nil {
			sender, lastErr = s.openSocket(ctx, 0, false)
		}
		if sender != nil {
			conns = append(conns, sender)
		}
	}
	if p.listenPort != 0 && sharedListeners {
		var (
			l   *net.UDPConn
			err error
		)
		if p.exclusive {
			l, err = listenUDP(ctx, net.JoinHostPort("0.0.0.0", strconv.Itoa(p.listenPort)), false)
		} else {
			l, err = s.openGroupListener(ctx, p.listenPort, p.groups...)
		}
		if err != nil {
			lastErr = err
			if sender != nil {
				s.logf("%s : écoute sur le port %d impossible (%v), réponses directes seulement", p.id, p.listenPort, err)
			}
		} else {
			conns = append(conns, l)
		}
	}
	if len(conns) == 0 {
		if lastErr == nil {
			lastErr = errors.New("aucun socket disponible")
		}
		return lastErr
	}
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()

	dd := s.newDedup()
	handle := func(data []byte, src *net.UDPAddr) {
		for _, f := range p.parse(s, data, src) {
			if dd.fresh(f.Protocol + "|" + f.IP + "|" + f.MAC + "|" + f.Summary) {
				s.emit(f)
			}
		}
	}
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Add(1)
		go func(c *net.UDPConn) {
			defer wg.Done()
			defer s.recoverPanic(p.id)
			readLoop(ctx, c, handle)
		}(c)
	}
	if sender != nil {
		s.repeat(ctx, func() {
			for _, q := range p.queries(s) {
				sendAll(sender, q.payload, q.dsts...)
			}
		})
	} else {
		<-ctx.Done()
	}
	wg.Wait()
	return nil
}

// dedup évite de réémettre une observation identique : jamais en découverte
// active, au plus une fois par passiveReemit en mode écoute (ce qui sert
// alors de signe de vie périodique).
type dedup struct {
	mu       sync.Mutex
	seen     map[string]time.Time
	interval time.Duration // 0 = ne jamais réémettre
}

var passiveReemit = 2 * time.Minute

func (s *session) newDedup() *dedup {
	d := &dedup{seen: map[string]time.Time{}}
	if s.passive {
		d.interval = passiveReemit
	}
	return d
}

// fresh retourne true si la clé doit être émise maintenant.
func (d *dedup) fresh(key string) bool {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if last, ok := d.seen[key]; ok {
		if d.interval == 0 || now.Sub(last) < d.interval {
			return false
		}
	}
	if len(d.seen) > 20000 {
		d.seen = map[string]time.Time{}
	}
	d.seen[key] = now
	return true
}

// localPortName retourne le nom de l'interface locale de la session.
func (s *session) localPortName() string {
	if s.opts.Interface != nil {
		return s.opts.Interface.Name
	}
	return ""
}

// tlv16 parcourt des TLV à type et longueur sur 16 bits (gros-boutiste) et
// appelle fn pour chacun. S'arrête sans erreur sur un TLV tronqué.
func tlv16(data []byte, fn func(typ uint16, val []byte)) {
	for n := 0; len(data) >= 4 && n < 256; n++ {
		typ := uint16(data[0])<<8 | uint16(data[1])
		l := int(data[2])<<8 | int(data[3])
		data = data[4:]
		if l > len(data) {
			return
		}
		fn(typ, data[:l])
		data = data[l:]
	}
}
