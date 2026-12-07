package snmp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/altzone/lanterne/internal/model"
)

// errAgentGone signale un agent qui a cessé de répondre en cours de collecte.
var errAgentGone = errors.New("snmp: l'agent ne répond plus")

// maxConsecutiveFailures : nombre d'échecs consécutifs après lequel la
// session est abandonnée (évite d'attendre un délai par table restante).
const maxConsecutiveFailures = 3

// credential désigne un identifiant SNMP concret.
type credential struct {
	version   gosnmp.SnmpVersion
	community string            // v1 / v2c
	v3        *model.SNMPv3Cred // v3
}

func (c credential) versionString() string {
	switch c.version {
	case gosnmp.Version1:
		return "1"
	case gosnmp.Version3:
		return "3"
	}
	return "2c"
}

// session enveloppe une connexion gosnmp : respect du contexte, replis
// GETBULK → GETNEXT, coupe-circuit sur agent muet. Une session n'est pas
// utilisable depuis plusieurs goroutines.
type session struct {
	ctx  context.Context
	g    *gosnmp.GoSNMP
	conn net.Conn
	cred credential

	noBulk   bool // l'agent ne répond pas aux GETBULK
	noMulti  bool // l'agent ne gère pas les parcours multi-colonnes
	failures int  // échecs consécutifs
	dead     bool
	requests int // nombre de requêtes émises (diagnostic et tests)

	stop chan struct{}
}

var v3AuthProtocols = map[string]gosnmp.SnmpV3AuthProtocol{
	"":       gosnmp.NoAuth,
	"NONE":   gosnmp.NoAuth,
	"MD5":    gosnmp.MD5,
	"SHA":    gosnmp.SHA,
	"SHA1":   gosnmp.SHA,
	"SHA224": gosnmp.SHA224,
	"SHA256": gosnmp.SHA256,
	"SHA384": gosnmp.SHA384,
	"SHA512": gosnmp.SHA512,
}

var v3PrivProtocols = map[string]gosnmp.SnmpV3PrivProtocol{
	"":        gosnmp.NoPriv,
	"NONE":    gosnmp.NoPriv,
	"DES":     gosnmp.DES,
	"AES":     gosnmp.AES,
	"AES128":  gosnmp.AES,
	"AES192":  gosnmp.AES192,
	"AES256":  gosnmp.AES256,
	"AES192C": gosnmp.AES192C,
	"AES256C": gosnmp.AES256C,
}

// normalizeProto met un nom de protocole v3 en forme canonique
// ("sha-256" → "SHA256").
func normalizeProto(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, "_", "")
	return s
}

// applyV3 configure les paramètres USM d'une session gosnmp.
func applyV3(g *gosnmp.GoSNMP, c *model.SNMPv3Cred) error {
	if c == nil || strings.TrimSpace(c.User) == "" {
		return errors.New("snmp v3: utilisateur manquant")
	}
	auth, ok := v3AuthProtocols[normalizeProto(c.AuthProto)]
	if !ok {
		return fmt.Errorf("snmp v3: protocole d'authentification inconnu %q", c.AuthProto)
	}
	priv, ok := v3PrivProtocols[normalizeProto(c.PrivProto)]
	if !ok {
		return fmt.Errorf("snmp v3: protocole de chiffrement inconnu %q", c.PrivProto)
	}
	if auth != gosnmp.NoAuth && c.AuthPass == "" {
		return errors.New("snmp v3: mot de passe d'authentification manquant")
	}
	if priv != gosnmp.NoPriv && auth == gosnmp.NoAuth {
		return errors.New("snmp v3: le chiffrement exige une authentification")
	}
	if priv != gosnmp.NoPriv && c.PrivPass == "" {
		return errors.New("snmp v3: mot de passe de chiffrement manquant")
	}
	usm := &gosnmp.UsmSecurityParameters{UserName: c.User}
	switch {
	case auth == gosnmp.NoAuth:
		g.MsgFlags = gosnmp.NoAuthNoPriv
		usm.AuthenticationProtocol = gosnmp.NoAuth
		usm.PrivacyProtocol = gosnmp.NoPriv
	case priv == gosnmp.NoPriv:
		g.MsgFlags = gosnmp.AuthNoPriv
		usm.AuthenticationProtocol = auth
		usm.AuthenticationPassphrase = c.AuthPass
		usm.PrivacyProtocol = gosnmp.NoPriv
	default:
		g.MsgFlags = gosnmp.AuthPriv
		usm.AuthenticationProtocol = auth
		usm.AuthenticationPassphrase = c.AuthPass
		usm.PrivacyProtocol = priv
		usm.PrivacyPassphrase = c.PrivPass
	}
	g.Version = gosnmp.Version3
	g.SecurityModel = gosnmp.UserSecurityModel
	g.SecurityParameters = usm
	g.ContextName = c.Context
	return nil
}

// openSession ouvre une session vers ip:port avec l'identifiant donné.
// La socket UDP n'est pas connectée : les réponses émises depuis une autre
// adresse de l'équipement (matériel multi-interfaces) sont acceptées.
func openSession(ctx context.Context, ip string, port int, cred credential, timeout time.Duration, retries int) (*session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g := &gosnmp.GoSNMP{
		Target:                  ip,
		Port:                    uint16(port), //nolint:gosec // borné par Config.normalized
		Transport:               "udp",
		Version:                 cred.version,
		Community:               cred.community,
		Context:                 ctx,
		Timeout:                 timeout,
		Retries:                 retries,
		MaxOids:                 gosnmp.MaxOids,
		UseUnconnectedUDPSocket: true,
	}
	if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
		g.LocalAddr = "0.0.0.0:0"
	}
	if cred.version == gosnmp.Version3 {
		if err := applyV3(g, cred.v3); err != nil {
			return nil, err
		}
	}
	if err := g.Connect(); err != nil {
		return nil, fmt.Errorf("snmp: ouverture de la socket: %w", err)
	}
	s := &session{ctx: ctx, g: g, conn: g.Conn, cred: cred, stop: make(chan struct{})}
	go s.watch()
	return s, nil
}

// watch débloque les lectures en attente dès que le contexte est annulé :
// gosnmp ne surveille que l'échéance du contexte, pas son annulation.
func (s *session) watch() {
	select {
	case <-s.stop:
		return
	case <-s.ctx.Done():
	}
	t := time.NewTicker(40 * time.Millisecond)
	defer t.Stop()
	for {
		_ = s.conn.SetDeadline(time.Unix(1, 0))
		select {
		case <-s.stop:
			return
		case <-t.C:
		}
	}
}

// close libère la session.
func (s *session) close() {
	select {
	case <-s.stop:
	default:
		close(s.stop)
	}
	_ = s.conn.Close()
}

// usable indique si la session peut encore émettre des requêtes.
func (s *session) usable() bool { return !s.dead && s.ctx.Err() == nil }

// do exécute une requête en tenant le compte des échecs consécutifs.
func (s *session) do(fn func() (*gosnmp.SnmpPacket, error)) (*gosnmp.SnmpPacket, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	if s.dead {
		return nil, errAgentGone
	}
	s.requests++
	p, err := fn()
	if cerr := s.ctx.Err(); cerr != nil {
		return nil, cerr
	}
	if err == nil && p == nil {
		err = errors.New("snmp: réponse vide")
	}
	if err != nil {
		s.failures++
		if s.failures >= maxConsecutiveFailures {
			s.dead = true
		}
		return nil, err
	}
	s.failures = 0
	return p, nil
}

// getChunkSize : nombre d'OID par requête GET (prudent pour les agents
// embarqués à petit tampon).
const getChunkSize = 20

// get lit des objets scalaires. Les OID absents sont simplement omis du
// résultat ; les clés sont les OID sans point initial.
func (s *session) get(oids ...string) (map[string]gosnmp.SnmpPDU, error) {
	out := make(map[string]gosnmp.SnmpPDU, len(oids))
	for start := 0; start < len(oids); start += getChunkSize {
		end := start + getChunkSize
		if end > len(oids) {
			end = len(oids)
		}
		if err := s.getChunk(oids[start:end], out); err != nil {
			return out, err
		}
	}
	return out, nil
}

func (s *session) getChunk(oids []string, out map[string]gosnmp.SnmpPDU) error {
	v1NextFailed := false
	if s.cred.version == gosnmp.Version1 && (len(oids) == 1 || !s.noMulti) {
		if handled, err := s.getChunkV1(oids, out); handled || err != nil {
			return err
		}
		v1NextFailed = len(oids) > 1
	}
	pending := append([]string(nil), oids...)
	for len(pending) > 0 {
		req := pending
		p, err := s.do(func() (*gosnmp.SnmpPacket, error) { return s.g.Get(req) })
		if err != nil {
			return err
		}
		if v1NextFailed {
			// Le GET classique passe là où le GETNEXT multi-OID a échoué :
			// l'agent ne gère pas les requêtes à plusieurs OID.
			s.noMulti = true
			v1NextFailed = false
		}
		switch {
		case p.Error == gosnmp.NoError:
			for _, v := range p.Variables {
				if !isMissing(v) {
					out[trimOID(v.Name)] = v
				}
			}
			return nil
		case p.Error == gosnmp.TooBig && len(pending) > 1:
			half := len(pending) / 2
			if err := s.getChunk(pending[:half], out); err != nil {
				return err
			}
			return s.getChunk(pending[half:], out)
		case p.ErrorIndex >= 1 && int(p.ErrorIndex) <= len(pending):
			// SNMPv1 : un OID absent fait échouer toute la requête ; on le
			// retire et on recommence.
			i := int(p.ErrorIndex) - 1
			pending = append(pending[:i:i], pending[i+1:]...)
		case len(pending) > 1:
			// Erreur sans index exploitable : un OID à la fois.
			for _, o := range pending {
				if err := s.getChunk([]string{o}, out); err != nil {
					return err
				}
			}
			return nil
		default:
			return nil
		}
	}
	return nil
}

// predecessor retourne un OID tel que GETNEXT(predecessor(x)) rende x quand x
// existe : le parent pour une instance scalaire ".0", sinon l'OID dont le
// dernier composant est décrémenté.
func predecessor(oid string) string {
	i := strings.LastIndexByte(oid, '.')
	if i < 0 {
		return oid
	}
	n, err := strconv.ParseUint(oid[i+1:], 10, 32)
	if err != nil {
		return oid
	}
	if n == 0 {
		return oid[:i]
	}
	return oid[:i+1] + strconv.FormatUint(n-1, 10)
}

// getChunkV1 lit des objets en SNMPv1 par un GETNEXT multi-OID sur leurs
// prédécesseurs. En v1, un GET échoue en bloc dès qu'un OID est absent et il
// faut alors un aller-retour par OID manquant ; GETNEXT répond toujours, et
// l'on ne garde que les réponses portant exactement le nom attendu.
// handled vaut false si l'agent n'a pas coopéré : l'appelant retombe alors
// sur des GET classiques.
func (s *session) getChunkV1(oids []string, out map[string]gosnmp.SnmpPDU) (handled bool, err error) {
	pending := append([]string(nil), oids...)
	for attempt := 0; len(pending) > 0 && attempt <= len(oids); attempt++ {
		query := make([]string, len(pending))
		for i, o := range pending {
			query[i] = predecessor(o)
		}
		p, err := s.do(func() (*gosnmp.SnmpPacket, error) { return s.g.GetNext(query) })
		if err != nil {
			if s.usable() {
				return false, nil
			}
			return true, err
		}
		if p.Error == gosnmp.NoError {
			if len(p.Variables) != len(pending) {
				return false, nil
			}
			for i, v := range p.Variables {
				if trimOID(v.Name) == pending[i] && !isMissing(v) {
					out[pending[i]] = v
				}
			}
			return true, nil
		}
		if p.ErrorIndex < 1 || int(p.ErrorIndex) > len(pending) {
			return false, nil
		}
		// Fin de MIB pour cet OID : il est absent.
		i := int(p.ErrorIndex) - 1
		pending = append(pending[:i:i], pending[i+1:]...)
	}
	return true, nil
}

// getOne lit un seul objet ; ok vaut false s'il est absent.
func (s *session) getOne(oid string) (gosnmp.SnmpPDU, bool, error) {
	vals, err := s.get(oid)
	p, ok := vals[oid]
	return p, ok, err
}

// next émet un GETBULK (v2c/v3) ou un GETNEXT (v1, ou agent sans GETBULK)
// sur un ou plusieurs OID.
func (s *session) next(oids []string, repetitions uint32) (*gosnmp.SnmpPacket, error) {
	getNext := func() (*gosnmp.SnmpPacket, error) { return s.g.GetNext(oids) }
	if s.cred.version == gosnmp.Version1 || s.noBulk {
		return s.do(getNext)
	}
	p, err := s.do(func() (*gosnmp.SnmpPacket, error) { return s.g.GetBulk(oids, 0, repetitions) })
	if err == nil {
		return p, nil
	}
	if !s.usable() {
		return nil, err
	}
	// Certains agents ignorent GETBULK : repli sur GETNEXT, mémorisé pour la
	// suite de la session s'il aboutit.
	p, err2 := s.do(getNext)
	if err2 != nil {
		return nil, err
	}
	s.noBulk = true
	return p, nil
}

// walkRepetitions : max-repetitions d'un parcours mono-colonne.
const walkRepetitions = 40

// walk parcourt le sous-arbre root et appelle fn pour chaque instance, avec
// son index (suffixe d'OID après root). S'arrête après maxRows lignes
// (0 = illimité) ; truncated vaut alors true.
func (s *session) walk(root string, maxRows int, fn func(index string, p gosnmp.SnmpPDU)) (truncated bool, err error) {
	cursor := root
	rows := 0
	for {
		p, err := s.next([]string{cursor}, walkRepetitions)
		if err != nil {
			return false, err
		}
		if p.Error != gosnmp.NoError || len(p.Variables) == 0 {
			// NoSuchName en v1 = fin de MIB ; toute autre erreur clôt le parcours.
			return false, nil
		}
		for _, v := range p.Variables {
			name := trimOID(v.Name)
			if v.Type == gosnmp.EndOfMibView || v.Type == gosnmp.NoSuchObject || v.Type == gosnmp.NoSuchInstance {
				return false, nil
			}
			if !hasOIDPrefix(name, root) {
				return false, nil
			}
			if compareOID(name, cursor) <= 0 {
				// OID non croissant : agent défaillant, on évite la boucle.
				return false, nil
			}
			cursor = name
			fn(name[len(root)+1:], v)
			rows++
			if maxRows > 0 && rows >= maxRows {
				return true, nil
			}
		}
	}
}

// table est le résultat de la lecture de plusieurs colonnes d'une même table
// conceptuelle, indexé par suffixe d'instance.
type table struct {
	ncols     int
	order     []string                    // index dans l'ordre de découverte
	cells     map[string][]gosnmp.SnmpPDU // index → cellules (Value nil si absente)
	truncated bool
}

func newTable(ncols int) *table {
	return &table{ncols: ncols, cells: make(map[string][]gosnmp.SnmpPDU)}
}

func (t *table) set(index string, col int, p gosnmp.SnmpPDU) {
	row, ok := t.cells[index]
	if !ok {
		row = make([]gosnmp.SnmpPDU, t.ncols)
		t.cells[index] = row
		t.order = append(t.order, index)
	}
	row[col] = p
}

func (t *table) cell(index string, col int) (gosnmp.SnmpPDU, bool) {
	row, ok := t.cells[index]
	if !ok || col >= len(row) || isMissing(row[col]) {
		return gosnmp.SnmpPDU{}, false
	}
	return row[col], true
}

func (t *table) text(index string, col int) string {
	if p, ok := t.cell(index, col); ok {
		return pduText(p)
	}
	return ""
}

func (t *table) bytes(index string, col int) []byte {
	if p, ok := t.cell(index, col); ok {
		return pduBytes(p)
	}
	return nil
}

func (t *table) int(index string, col int) (int64, bool) {
	if p, ok := t.cell(index, col); ok {
		return pduInt(p)
	}
	return 0, false
}

func (t *table) uint(index string, col int) uint64 {
	if p, ok := t.cell(index, col); ok {
		if n, ok := pduUint(p); ok {
			return n
		}
	}
	return 0
}

// tableGroupSize : nombre maximal de colonnes interrogées dans une même
// requête.
const tableGroupSize = 8

// readTable lit les colonnes cols (OID complets) d'une table. Les colonnes
// sont interrogées ensemble (un GETBULK/GETNEXT multi-OID par aller-retour),
// avec repli colonne par colonne si l'agent ne le supporte pas. Une table
// absente donne une table vide sans erreur.
func (s *session) readTable(cols []string, maxRows int) (*table, error) {
	t := newTable(len(cols))
	if len(cols) == 0 {
		return t, nil
	}
	multiFailed := false
	if len(cols) > 1 && !s.noMulti {
		var err error
		for start := 0; start < len(cols) && err == nil; start += tableGroupSize {
			end := start + tableGroupSize
			if end > len(cols) {
				end = len(cols)
			}
			err = s.readColumns(cols[start:end], start, maxRows, t)
		}
		if err == nil {
			return t, nil
		}
		if !s.usable() {
			return t, err
		}
		multiFailed = true
	}
	for i, col := range cols {
		i := i
		truncated, err := s.walk(col, maxRows, func(index string, p gosnmp.SnmpPDU) { t.set(index, i, p) })
		if err != nil {
			return t, err
		}
		if truncated {
			t.truncated = true
		}
		if multiFailed {
			// Le parcours simple fonctionne : l'agent ne gère pas le multi-OID.
			s.noMulti = true
			multiFailed = false
		}
	}
	return t, nil
}

// readColumns lit un groupe de colonnes en parallèle dans la table t ;
// offset est la position de la première colonne du groupe dans t.
func (s *session) readColumns(cols []string, offset, maxRows int, t *table) error {
	n := len(cols)
	cursor := append([]string(nil), cols...)
	done := make([]bool, n)
	rep := uint32(96 / n) //nolint:gosec // n borné par tableGroupSize
	if rep < 3 {
		rep = 3
	}
	if rep > walkRepetitions {
		rep = walkRepetitions
	}
	active := make([]int, 0, n)
	oids := make([]string, 0, n)
	for {
		active = active[:0]
		oids = oids[:0]
		for i := 0; i < n; i++ {
			if !done[i] {
				active = append(active, i)
				oids = append(oids, cursor[i])
			}
		}
		if len(active) == 0 {
			return nil
		}
		p, err := s.next(oids, rep)
		if err != nil {
			return err
		}
		if p.Error != gosnmp.NoError {
			switch {
			case p.Error == gosnmp.TooBig && rep > 1:
				rep /= 2
				continue
			case p.ErrorIndex >= 1 && int(p.ErrorIndex) <= len(active):
				// SNMPv1 : fin de MIB atteinte pour cette colonne.
				done[active[p.ErrorIndex-1]] = true
				continue
			default:
				return fmt.Errorf("snmp: erreur %s sur un parcours multi-colonnes", p.Error)
			}
		}
		if len(p.Variables) == 0 {
			return nil
		}
		progressed := false
		na := len(active)
		for i, v := range p.Variables {
			c := active[i%na]
			if done[c] {
				continue
			}
			name := trimOID(v.Name)
			if v.Type == gosnmp.EndOfMibView || v.Type == gosnmp.NoSuchObject || v.Type == gosnmp.NoSuchInstance ||
				!hasOIDPrefix(name, cols[c]) || compareOID(name, cursor[c]) <= 0 {
				done[c] = true
				progressed = true
				continue
			}
			cursor[c] = name
			index := name[len(cols[c])+1:]
			if maxRows > 0 && len(t.cells) >= maxRows {
				if _, known := t.cells[index]; !known {
					t.truncated = true
					done[c] = true
					progressed = true
					continue
				}
			}
			t.set(index, offset+c, v)
			progressed = true
		}
		if !progressed {
			return nil
		}
	}
}
