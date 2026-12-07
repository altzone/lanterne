package snmp

import (
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

// mib est une base d'objets en construction : OID (sans point initial) →
// valeur.
type mib map[string]gosnmp.SnmpPDU

func (m mib) set(oid string, t gosnmp.Asn1BER, v any) { m[oid] = gosnmp.SnmpPDU{Type: t, Value: v} }
func (m mib) str(oid, s string)                       { m.set(oid, gosnmp.OctetString, []byte(s)) }
func (m mib) bytes(oid string, b []byte)              { m.set(oid, gosnmp.OctetString, b) }
func (m mib) num(oid string, n int)                   { m.set(oid, gosnmp.Integer, n) }
func (m mib) gauge(oid string, n uint)                { m.set(oid, gosnmp.Gauge32, n) }
func (m mib) counter(oid string, n uint)              { m.set(oid, gosnmp.Counter32, n) }
func (m mib) counter64(oid string, n uint64)          { m.set(oid, gosnmp.Counter64, n) }
func (m mib) ticks(oid string, n uint32)              { m.set(oid, gosnmp.TimeTicks, n) }
func (m mib) oid(oid, value string)                   { m.set(oid, gosnmp.ObjectIdentifier, "."+value) }
func (m mib) ip(oid, addr string)                     { m.set(oid, gosnmp.IPAddress, addr) }

// mac convertit "AA:BB:CC:DD:EE:FF" en octets.
func mac(s string) []byte {
	hw, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return hw
}

// macIndex convertit une MAC en suffixe d'index "170.187...".
func macIndex(s string) string {
	parts := make([]string, 0, 6)
	for _, b := range mac(s) {
		parts = append(parts, strconv.Itoa(int(b)))
	}
	return strings.Join(parts, ".")
}

type mibEntry struct {
	oid string
	pdu gosnmp.SnmpPDU
}

// mibView est une base triée, prête à servir GET/GETNEXT/GETBULK.
type mibView struct{ entries []mibEntry }

func newView(m mib) *mibView {
	v := &mibView{entries: make([]mibEntry, 0, len(m))}
	for oid, pdu := range m {
		v.entries = append(v.entries, mibEntry{oid, pdu})
	}
	sort.Slice(v.entries, func(i, j int) bool { return compareOID(v.entries[i].oid, v.entries[j].oid) < 0 })
	return v
}

func (v *mibView) get(oid string) (gosnmp.SnmpPDU, bool) {
	i := sort.Search(len(v.entries), func(i int) bool { return compareOID(v.entries[i].oid, oid) >= 0 })
	if i < len(v.entries) && v.entries[i].oid == oid {
		return v.entries[i].pdu, true
	}
	return gosnmp.SnmpPDU{}, false
}

func (v *mibView) next(oid string) (mibEntry, bool) {
	i := sort.Search(len(v.entries), func(i int) bool { return compareOID(v.entries[i].oid, oid) > 0 })
	if i < len(v.entries) {
		return v.entries[i], true
	}
	return mibEntry{}, false
}

// fakeAgent est un agent SNMP v1/v2c minimal, en processus, pour les tests.
type fakeAgent struct {
	conn *net.UDPConn
	port int

	mu       sync.Mutex
	views    map[string]*mibView // communauté → base
	v1, v2c  bool                // versions acceptées
	dropBulk bool                // ignore les GETBULK
	// dropMulti : ignore les GETNEXT/GETBULK portant plusieurs OID.
	dropMulti bool
	maxVars   int           // plafond de varbinds par réponse (0 = 64)
	delay     time.Duration // délai avant chaque réponse
	garbage   bool          // répond des octets aléatoires
	silent    bool          // ne répond plus du tout
	// silentAfter : devient muet après ce nombre de datagrammes reçus (0 = jamais).
	silentAfter int64

	requests atomic.Int64
	bulks    atomic.Int64
	done     chan struct{}
}

// startAgent lance un agent sur 127.0.0.1 avec une base par communauté.
func startAgent(t testing.TB, views map[string]mib) *fakeAgent {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("écoute UDP: %v", err)
	}
	a := &fakeAgent{
		conn:  conn,
		port:  conn.LocalAddr().(*net.UDPAddr).Port,
		views: make(map[string]*mibView, len(views)),
		v1:    true,
		v2c:   true,
		done:  make(chan struct{}),
	}
	for community, m := range views {
		a.views[community] = newView(m)
	}
	go a.serve()
	t.Cleanup(func() {
		_ = conn.Close()
		<-a.done
	})
	return a
}

// configure modifie le comportement de l'agent de façon sûre.
func (a *fakeAgent) configure(fn func(a *fakeAgent)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	fn(a)
}

func (a *fakeAgent) serve() {
	defer close(a.done)
	buf := make([]byte, 65535)
	decoder := &gosnmp.GoSNMP{}
	for {
		n, addr, err := a.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		a.requests.Add(1)
		req, err := decoder.SnmpDecodePacket(append([]byte(nil), buf[:n]...))
		if err != nil {
			continue
		}
		a.mu.Lock()
		resp, delay := a.handle(req)
		a.mu.Unlock()
		if resp == nil {
			continue
		}
		if delay > 0 {
			time.Sleep(delay)
		}
		_, _ = a.conn.WriteToUDP(resp, addr)
	}
}

// handle construit la réponse à une requête (nil = pas de réponse).
func (a *fakeAgent) handle(req *gosnmp.SnmpPacket) ([]byte, time.Duration) {
	if a.silent || (a.silentAfter > 0 && a.requests.Load() > a.silentAfter) {
		return nil, 0
	}
	if a.garbage {
		return []byte{0x30, 0x82, 0xff, 0xff, 0x02, 0x01, 0x01, 0x04, 0x7f, 0xde, 0xad, 0xbe, 0xef}, a.delay
	}
	switch req.Version {
	case gosnmp.Version1:
		if !a.v1 {
			return nil, 0
		}
	case gosnmp.Version2c:
		if !a.v2c {
			return nil, 0
		}
	default:
		return nil, 0
	}
	view, ok := a.views[req.Community]
	if !ok {
		return nil, 0
	}
	v1 := req.Version == gosnmp.Version1
	limit := a.maxVars
	if limit <= 0 {
		limit = 64
	}
	resp := &gosnmp.SnmpPacket{
		Version:   req.Version,
		Community: req.Community,
		PDUType:   gosnmp.GetResponse,
		RequestID: req.RequestID,
	}
	fail := func(i int) {
		resp.Error = gosnmp.NoSuchName
		resp.ErrorIndex = uint8(i + 1) //nolint:gosec
		resp.Variables = nil
		for _, v := range req.Variables {
			resp.Variables = append(resp.Variables, gosnmp.SnmpPDU{Name: v.Name, Type: gosnmp.Null})
		}
	}
	nextOf := func(oid string) gosnmp.SnmpPDU {
		for {
			e, ok := view.next(oid)
			if !ok {
				return gosnmp.SnmpPDU{Name: "." + oid, Type: gosnmp.EndOfMibView}
			}
			if v1 && e.pdu.Type == gosnmp.Counter64 {
				oid = e.oid // SNMPv1 ne connaît pas Counter64 : objet invisible
				continue
			}
			return gosnmp.SnmpPDU{Name: "." + e.oid, Type: e.pdu.Type, Value: e.pdu.Value}
		}
	}

	switch req.PDUType {
	case gosnmp.GetRequest:
		for i, v := range req.Variables {
			oid := trimOID(v.Name)
			pdu, found := view.get(oid)
			if v1 && pdu.Type == gosnmp.Counter64 {
				found = false
			}
			switch {
			case found:
				resp.Variables = append(resp.Variables, gosnmp.SnmpPDU{Name: v.Name, Type: pdu.Type, Value: pdu.Value})
			case v1:
				fail(i)
				return marshal(resp), a.delay
			default:
				resp.Variables = append(resp.Variables, gosnmp.SnmpPDU{Name: v.Name, Type: gosnmp.NoSuchInstance})
			}
		}
	case gosnmp.GetNextRequest:
		if a.dropMulti && len(req.Variables) > 1 {
			return nil, 0
		}
		for i, v := range req.Variables {
			pdu := nextOf(trimOID(v.Name))
			if pdu.Type == gosnmp.EndOfMibView && v1 {
				fail(i)
				return marshal(resp), a.delay
			}
			resp.Variables = append(resp.Variables, pdu)
		}
	case gosnmp.GetBulkRequest:
		a.bulks.Add(1)
		if v1 || a.dropBulk || (a.dropMulti && len(req.Variables) > 1) {
			return nil, 0
		}
		nonRep := int(req.NonRepeaters)
		if nonRep > len(req.Variables) {
			nonRep = len(req.Variables)
		}
		for _, v := range req.Variables[:nonRep] {
			resp.Variables = append(resp.Variables, nextOf(trimOID(v.Name)))
		}
		cursors := make([]string, 0, len(req.Variables)-nonRep)
		for _, v := range req.Variables[nonRep:] {
			cursors = append(cursors, trimOID(v.Name))
		}
	repetitions:
		for r := uint32(0); r < req.MaxRepetitions && len(cursors) > 0; r++ {
			for i := range cursors {
				if len(resp.Variables) >= limit {
					break repetitions
				}
				pdu := nextOf(cursors[i])
				resp.Variables = append(resp.Variables, pdu)
				cursors[i] = trimOID(pdu.Name)
			}
		}
	default:
		return nil, 0
	}
	return marshal(resp), a.delay
}

func marshal(p *gosnmp.SnmpPacket) []byte {
	out, err := p.MarshalMsg()
	if err != nil {
		return nil
	}
	return out
}

// blackhole ouvre un port UDP qui ne répond jamais.
func blackhole(t testing.TB) int {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("écoute UDP: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn.LocalAddr().(*net.UDPAddr).Port
}

// closedPort retourne un port UDP local sur lequel rien n'écoute.
func closedPort(t testing.TB) int {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("écoute UDP: %v", err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	_ = conn.Close()
	return port
}
