package shares

// AFP sur TCP (DSI, port 548), écrit à la main : lecture de l'état du serveur
// sans session, puis, si l'invité est admis, liste des volumes. Aucun volume
// n'est ouvert : rien n'est lu ni écrit dans les fichiers.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/altzone/lanterne/internal/model"
)

var be = binary.BigEndian

// Commandes DSI et AFP.
const (
	dsiCloseSession = 1
	dsiCommand      = 2
	dsiGetStatus    = 3
	dsiOpenSession  = 4
	dsiTickle       = 5
	dsiWrite        = 6
	dsiAttention    = 8

	afpGetSrvrParms = 16
	afpLogin        = 18
	afpLogout       = 20

	dsiHeaderLen = 16
	// maxDSIPayload borne la charge acceptée d'un paquet du serveur.
	maxDSIPayload = 256 << 10

	// afpGuestUAM : méthode d'authentification « invité ».
	afpGuestUAM = "No User Authent"

	afpErrAccessDenied = -5000
)

// Codes d'erreur stables rangés dans ShareScan.Errors, préfixés « afp: ».
const (
	afpErrLoginRequired = "afp: login_required"
	afpErrLoginRefused  = "afp: login_refused"
	afpErrDenied        = "afp: access_denied"
	afpErrTimeout       = "afp: timeout"
	afpErrOther         = "afp: error"
)

// afpVersions : versions du protocole que le client sait demander, de la
// plus récente à la plus ancienne.
var afpVersions = []string{"AFP3.4", "AFP3.3", "AFP3.2", "AFP3.1", "AFPX03", "AFP2.2", "AFPVersion 2.1"}

var (
	errNotDSI    = errors.New("invalid dsi reply")
	errDSIClosed = errors.New("dsi session closed by server")
	errAFPStatus = errors.New("malformed afp status")
)

// AFP liste les volumes AFP d'un hôte (port 548). L'état du serveur (nom,
// type de machine, méthodes d'authentification) est lu sans session ; les
// volumes ne le sont que si l'invité est admis et opts.TryGuest demandé.
// Sinon le résultat porte « afp: login_required ». Retourne (nil, nil) si
// l'hôte ne parle pas AFP. Le compte de opts n'est jamais présenté en AFP.
func AFP(ctx context.Context, ip string, opts Options) (*model.ShareScan, error) {
	opts = opts.withDefaults()
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return nil, errInvalidIP
	}
	address := net.JoinHostPort(addr.Unmap().String(), strconv.Itoa(afpPort))

	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, opts.Budget)
	defer cancel()

	status, speaks, err := afpGetStatus(ctx, address, opts.Timeout)
	if perr := parent.Err(); perr != nil {
		return nil, perr
	}
	if !speaks {
		return nil, nil
	}
	scan := &model.ShareScan{CollectedAt: time.Now()}
	if err != nil {
		scan.Errors = []string{afpErrOther + ": bad_status"}
		return scan, nil
	}
	scan.Server, scan.Machine = status.server, status.machine

	if !opts.TryGuest || !status.offersGuest() {
		scan.Errors = []string{afpErrLoginRequired}
		return scan, nil
	}
	volumes, err := afpGuestVolumes(ctx, address, opts.Timeout, status)
	if perr := parent.Err(); perr != nil {
		return nil, perr
	}
	scan.CollectedAt = time.Now()
	if err != nil {
		scan.Errors = []string{afpErrorCode(err)}
		return scan, nil
	}
	scan.Auth = model.ShareAuthGuest
	scan.Shares = finishShares(volumes)
	return scan, nil
}

// afpError est un code de résultat AFP négatif renvoyé par le serveur.
type afpError struct {
	op   string
	code int32
}

func (e *afpError) Error() string { return fmt.Sprintf("%s: code %d", e.op, e.code) }

// afpErrorCode réduit une erreur à un code stable.
func afpErrorCode(err error) string {
	var ae *afpError
	if errors.As(err, &ae) {
		switch {
		case ae.op == "login":
			return afpErrLoginRefused
		case ae.code == afpErrAccessDenied:
			return afpErrDenied
		}
		return fmt.Sprintf("%s: code %d", afpErrOther, ae.code)
	}
	if isTimeout(err) {
		return afpErrTimeout
	}
	if detail := cleanText(err.Error(), 80); detail != "" {
		return afpErrOther + ": " + detail
	}
	return afpErrOther
}

// ---------------------------------------------------------------------------
// Transport DSI

type dsiConn struct {
	conn    net.Conn
	ctx     context.Context
	timeout time.Duration
	reqID   uint16
}

// send émet une requête DSI et retourne son identifiant.
func (d *dsiConn) send(cmd byte, payload []byte) (uint16, error) {
	msg := make([]byte, dsiHeaderLen, dsiHeaderLen+len(payload))
	msg[1] = cmd
	be.PutUint16(msg[2:], d.reqID)
	be.PutUint32(msg[8:], uint32(len(payload)))
	msg = append(msg, payload...)
	id := d.reqID
	d.reqID++
	_ = d.conn.SetDeadline(ioDeadline(d.ctx, d.timeout))
	_, err := d.conn.Write(msg)
	return id, err
}

// request émet une requête et attend sa réponse : code de résultat et charge.
// header dit si un en-tête DSI valide a été reçu (le pair parle DSI).
func (d *dsiConn) request(cmd byte, payload []byte) (code int32, reply []byte, header bool, err error) {
	id, err := d.send(cmd, payload)
	if err != nil {
		return 0, nil, false, err
	}
	// Le serveur peut intercaler des paquets spontanés (battement, alerte).
	for i := 0; i < 8; i++ {
		var h [dsiHeaderLen]byte
		if _, err := io.ReadFull(d.conn, h[:]); err != nil {
			return 0, nil, header, err
		}
		n := be.Uint32(h[8:])
		if h[0] > 1 || h[1] < dsiCloseSession || h[1] > dsiAttention || n > maxDSIPayload {
			return 0, nil, header, errNotDSI
		}
		header = true
		body := make([]byte, n)
		if _, err := io.ReadFull(d.conn, body); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, nil, header, err
		}
		switch {
		case h[0] == 1 && h[1] == cmd && be.Uint16(h[2:]) == id:
			return int32(be.Uint32(h[4:])), body, true, nil
		case h[0] == 0 && h[1] == dsiCloseSession:
			return 0, nil, true, errDSIClosed
		case h[0] == 0 && (h[1] == dsiTickle || h[1] == dsiAttention):
			continue
		}
		return 0, nil, true, errNotDSI
	}
	return 0, nil, header, errNotDSI
}

// ---------------------------------------------------------------------------
// État du serveur (DSIGetStatus)

// afpStatus est ce que le serveur annonce sans session.
type afpStatus struct {
	server   string
	machine  string
	versions []string
	uams     []string
}

func (s *afpStatus) offersGuest() bool {
	for _, u := range s.uams {
		if strings.EqualFold(u, afpGuestUAM) {
			return true
		}
	}
	return false
}

// version choisit la version du protocole à demander à l'ouverture de session.
func (s *afpStatus) version() string {
	for _, want := range afpVersions {
		for _, v := range s.versions {
			if v == want {
				return want
			}
		}
	}
	if len(s.versions) > 0 {
		return s.versions[0]
	}
	return ""
}

// afpGetStatus lit l'état du serveur. speaks est faux si le port ne répond
// pas en DSI ; une erreur avec speaks vrai signale un état illisible.
func afpGetStatus(ctx context.Context, address string, timeout time.Duration) (st *afpStatus, speaks bool, err error) {
	conn, err := dial(ctx, address, timeout)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	d := &dsiConn{conn: conn, ctx: ctx, timeout: timeout}
	code, reply, header, err := d.request(dsiGetStatus, nil)
	if err != nil {
		return nil, header, err
	}
	if code != 0 {
		return nil, true, &afpError{op: "status", code: code}
	}
	st, err = parseAFPStatus(reply)
	return st, true, err
}

// parseAFPStatus décode le bloc d'état (réponse de FPGetSrvrInfo). Toutes les
// positions viennent du serveur : chacune est vérifiée.
func parseAFPStatus(b []byte) (*afpStatus, error) {
	if len(b) < 11 {
		return nil, errAFPStatus
	}
	flags := be.Uint16(b[8:])
	name, next, ok := pascalAt(b, 10)
	if !ok {
		return nil, errAFPStatus
	}
	st := &afpStatus{server: cleanText(afpText(name), maxNameLen)}
	if raw, _, ok := pascalAt(b, int(be.Uint16(b[0:]))); ok {
		st.machine = cleanText(afpText(raw), maxNameLen)
	}
	st.versions = pascalList(b, int(be.Uint16(b[2:])))
	st.uams = pascalList(b, int(be.Uint16(b[4:])))
	if len(st.versions) == 0 && len(st.uams) == 0 {
		return nil, errAFPStatus
	}

	// Nom du serveur en UTF-8, s'il est annoncé : quatre positions suivent le
	// nom court (signature, adresses, annuaires, nom UTF-8).
	const hasUTF8Name = 0x0200
	if flags&hasUTF8Name != 0 {
		p := next + next%2
		if p+8 <= len(b) {
			off := int(be.Uint16(b[p+6:]))
			if off >= p+8 && off+2 <= len(b) {
				n := int(be.Uint16(b[off:]))
				if n > 0 && off+2+n <= len(b) && utf8.Valid(b[off+2:off+2+n]) {
					if long := cleanText(string(b[off+2:off+2+n]), maxNameLen); long != "" {
						st.server = long
					}
				}
			}
		}
	}
	return st, nil
}

// pascalAt lit une chaîne préfixée par sa longueur sur un octet.
func pascalAt(b []byte, off int) (raw []byte, next int, ok bool) {
	if off < 0 || off >= len(b) {
		return nil, 0, false
	}
	n := int(b[off])
	if off+1+n > len(b) {
		return nil, 0, false
	}
	return b[off+1 : off+1+n], off + 1 + n, true
}

// pascalList lit un compteur sur un octet suivi d'autant de chaînes.
func pascalList(b []byte, off int) []string {
	if off <= 0 || off >= len(b) {
		return nil
	}
	count := int(b[off])
	off++
	var out []string
	for i := 0; i < count; i++ {
		raw, next, ok := pascalAt(b, off)
		if !ok {
			break
		}
		if s := cleanText(afpText(raw), maxNameLen); s != "" {
			out = append(out, s)
		}
		off = next
	}
	return out
}

// macRoman : moitié haute du jeu de caractères des anciens Mac.
const macRoman = "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü" +
	"†°¢£§•¶ß®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏π∫ªºΩæø" +
	"¿¡¬√ƒ≈∆«»… ÀÃÕŒœ–—“”‘’÷◊ÿŸ⁄€‹›ﬁﬂ" +
	"‡·‚„‰ÂÊÁËÈÍÎÏÌÓÔÒÚÛÙıˆ˜¯˘˙˚¸˝˛ˇ"

var macRomanRunes = []rune(macRoman)

// afpText décode un texte AFP : UTF-8 s'il est valide (AFP 3), MacRoman sinon.
func afpText(raw []byte) string {
	if utf8.Valid(raw) {
		return string(raw)
	}
	var sb strings.Builder
	for _, c := range raw {
		if c < 0x80 {
			sb.WriteByte(c)
		} else {
			sb.WriteRune(macRomanRunes[c-0x80])
		}
	}
	return sb.String()
}

// ---------------------------------------------------------------------------
// Session invité

// afpGuestVolumes ouvre une session invité, lit la liste des volumes et
// referme la session.
func afpGuestVolumes(ctx context.Context, address string, timeout time.Duration, st *afpStatus) ([]model.Share, error) {
	version := st.version()
	if version == "" {
		return nil, errAFPStatus
	}
	conn, err := dial(ctx, address, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	d := &dsiConn{conn: conn, ctx: ctx, timeout: timeout}

	// Ouverture de la session DSI, avec la taille d'alerte acceptée.
	code, _, _, err := d.request(dsiOpenSession, []byte{0x01, 0x04, 0x00, 0x00, 0x04, 0x00})
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, &afpError{op: "open", code: code}
	}
	defer d.send(dsiCloseSession, nil)

	// FPLogin : version, méthode « invité », aucun identifiant.
	login := []byte{afpLogin, byte(len(version))}
	login = append(login, version...)
	login = append(login, byte(len(afpGuestUAM)))
	login = append(login, afpGuestUAM...)
	code, _, _, err = d.request(dsiCommand, login)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, &afpError{op: "login", code: code}
	}
	defer d.request(dsiCommand, []byte{afpLogout, 0})

	// FPGetSrvrParms : heure du serveur, nombre de volumes, puis pour chacun
	// un octet de drapeaux et son nom.
	code, reply, _, err := d.request(dsiCommand, []byte{afpGetSrvrParms, 0})
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, &afpError{op: "volumes", code: code}
	}
	if len(reply) < 5 {
		return nil, errAFPStatus
	}
	count := int(reply[4])
	off := 5
	volumes := make([]model.Share, 0, count)
	for i := 0; i < count; i++ {
		raw, next, ok := pascalAt(reply, off+1)
		if !ok {
			break
		}
		off = next
		if name := cleanText(afpText(raw), maxNameLen); name != "" {
			volumes = append(volumes, model.Share{Protocol: model.ShareAFP, Name: name, Kind: model.ShareKindDisk})
		}
	}
	return volumes, nil
}
