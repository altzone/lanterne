package shares

// Client SMB2 minimal, sans signature ni chiffrement. Il sert à trois choses
// que go-smb2 ne fait pas : reconnaître un serveur sans s'authentifier, lire
// le nom qu'il annonce dans son défi NTLM, et ouvrir une session anonyme
// (« null session »). Il n'émet que des lectures : négociation, ouverture de
// session, montage, ouverture d'un objet existant, lecture, liste d'une
// entrée de répertoire. L'écriture ne sert qu'au tube RPC d'IPC$.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
	"unicode/utf16"
)

var le = binary.LittleEndian

// Commandes SMB2.
const (
	smb2Negotiate      = 0
	smb2SessionSetup   = 1
	smb2Logoff         = 2
	smb2TreeConnect    = 3
	smb2TreeDisconnect = 4
	smb2Create         = 5
	smb2Close          = 6
	smb2Read           = 8
	smb2Write          = 9
	smb2QueryDirectory = 14
)

// Codes NTSTATUS utiles au client.
const (
	statusPending        = 0x00000103
	statusBufferOverflow = 0x80000005
	statusNoMoreFiles    = 0x80000006
	statusMoreProcessing = 0xC0000016
)

// Droits et options d'ouverture.
const (
	// pipeAccess : lecture et écriture sur le tube RPC, sans droit d'administration.
	pipeAccess = 0x0012019F
	// dirAccess : lister un répertoire, lire ses attributs, attendre la réponse.
	dirAccess = 0x00100081

	shareReadWrite = 0x3
	shareAll       = 0x7

	optDirectory = 0x00000021 // FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT
)

const (
	smb2HeaderLen = 64
	// maxSMBMessage borne la taille d'un message accepté du serveur.
	maxSMBMessage = 1 << 20
)

// ntStatus est un code d'erreur renvoyé par le serveur.
type ntStatus uint32

func (s ntStatus) Error() string { return fmt.Sprintf("ntstatus 0x%08X", uint32(s)) }

var (
	errNotSMB2  = errors.New("invalid smb2 reply")
	errBadReply = errors.New("malformed smb2 reply")
)

// miniSMB est une connexion SMB2 à un seul fil : une requête, une réponse.
type miniSMB struct {
	conn    net.Conn
	ctx     context.Context
	timeout time.Duration

	msgID   uint64
	sessID  uint64
	treeID  uint32
	dialect uint16
}

func newMiniSMB(ctx context.Context, conn net.Conn, timeout time.Duration) *miniSMB {
	return &miniSMB{conn: conn, ctx: ctx, timeout: timeout}
}

// roundTrip envoie une requête et retourne le statut et le message de réponse
// complet (en-tête compris).
func (c *miniSMB) roundTrip(cmd uint16, body []byte) (uint32, []byte, error) {
	n := smb2HeaderLen + len(body)
	msg := make([]byte, 4+smb2HeaderLen, 4+n)
	msg[1], msg[2], msg[3] = byte(n>>16), byte(n>>8), byte(n)
	h := msg[4:]
	copy(h, "\xfeSMB")
	le.PutUint16(h[4:], smb2HeaderLen)
	if cmd != smb2Negotiate {
		le.PutUint16(h[6:], 1) // coût en crédits
	}
	le.PutUint16(h[12:], cmd)
	le.PutUint16(h[14:], 16) // crédits demandés
	le.PutUint64(h[24:], c.msgID)
	le.PutUint32(h[32:], 0xFEFF)
	le.PutUint32(h[36:], c.treeID)
	le.PutUint64(h[40:], c.sessID)
	msg = append(msg, body...)

	id := c.msgID
	c.msgID++

	_ = c.conn.SetDeadline(ioDeadline(c.ctx, c.timeout))
	if _, err := c.conn.Write(msg); err != nil {
		return 0, nil, err
	}
	// Quelques messages peuvent précéder la réponse : accusé « en attente »
	// d'une opération asynchrone, notification spontanée.
	for i := 0; i < 8; i++ {
		pkt, err := c.readMessage()
		if err != nil {
			return 0, nil, err
		}
		if le.Uint64(pkt[24:]) != id || le.Uint16(pkt[12:]) != cmd {
			continue
		}
		status := le.Uint32(pkt[8:])
		if status == statusPending && le.Uint32(pkt[16:])&0x2 != 0 {
			continue
		}
		return status, pkt, nil
	}
	return 0, nil, errBadReply
}

// readMessage lit un message SMB2 encadré par l'en-tête de transport.
func (c *miniSMB) readMessage() ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c.conn, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if hdr[0] != 0 || n < smb2HeaderLen || n > maxSMBMessage {
		return nil, errNotSMB2
	}
	pkt := make([]byte, n)
	if _, err := io.ReadFull(c.conn, pkt); err != nil {
		return nil, err
	}
	if string(pkt[:4]) != "\xfeSMB" {
		return nil, errNotSMB2
	}
	return pkt, nil
}

// negotiate propose les dialectes SMB 2.0.2 à 3.0.2, qui ne demandent aucun
// contexte de négociation.
func (c *miniSMB) negotiate() error {
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	b := make([]byte, 36+2*len(dialects))
	le.PutUint16(b[0:], 36)
	le.PutUint16(b[2:], uint16(len(dialects)))
	le.PutUint16(b[4:], 1) // signature possible, non exigée
	if _, err := rand.Read(b[12:28]); err != nil {
		return err
	}
	for i, d := range dialects {
		le.PutUint16(b[36+2*i:], d)
	}
	status, pkt, err := c.roundTrip(smb2Negotiate, b)
	if err != nil {
		return err
	}
	if status != 0 {
		return ntStatus(status)
	}
	body := pkt[smb2HeaderLen:]
	if len(body) < 64 || le.Uint16(body) != 65 {
		return errBadReply
	}
	c.dialect = le.Uint16(body[4:])
	return nil
}

// sessionSetup envoie un jeton de sécurité et retourne celui du serveur.
func (c *miniSMB) sessionSetup(token []byte) (uint32, []byte, error) {
	b := make([]byte, 24, 24+len(token))
	le.PutUint16(b[0:], 25)
	b[3] = 1 // signature possible, non exigée
	le.PutUint16(b[12:], smb2HeaderLen+24)
	le.PutUint16(b[14:], uint16(len(token)))
	b = append(b, token...)
	status, pkt, err := c.roundTrip(smb2SessionSetup, b)
	if err != nil {
		return 0, nil, err
	}
	if status != 0 && status != statusMoreProcessing {
		return status, nil, nil
	}
	c.sessID = le.Uint64(pkt[40:])
	body := pkt[smb2HeaderLen:]
	if len(body) < 8 || le.Uint16(body) != 9 {
		return 0, nil, errBadReply
	}
	off, n := int(le.Uint16(body[4:])), int(le.Uint16(body[6:]))
	if n == 0 {
		return status, nil, nil
	}
	if off < smb2HeaderLen+8 || off+n > len(pkt) {
		return 0, nil, errBadReply
	}
	return status, pkt[off : off+n], nil
}

// challenge envoie la première moitié de l'ouverture de session et lit le
// défi NTLM du serveur. Aucun identifiant n'est transmis.
func (c *miniSMB) challenge() (*ntlmChallenge, error) {
	status, token, err := c.sessionSetup(spnegoInit(ntlmNegotiateMessage()))
	if err != nil {
		return nil, err
	}
	if status != statusMoreProcessing {
		if status == 0 {
			return nil, errBadReply
		}
		return nil, ntStatus(status)
	}
	return parseNTLMChallenge(token)
}

// loginAnonymous ouvre une session anonyme : réponse NTLM vide, sans nom
// d'utilisateur ni mot de passe.
func (c *miniSMB) loginAnonymous() error {
	ch, err := c.challenge()
	if err != nil {
		return err
	}
	status, _, err := c.sessionSetup(spnegoResponse(ntlmAnonymousMessage(ch.flags)))
	if err != nil {
		return err
	}
	if status != 0 {
		return ntStatus(status)
	}
	return nil
}

func (c *miniSMB) logoff() {
	_, _, _ = c.roundTrip(smb2Logoff, []byte{4, 0, 0, 0})
}

// treeConnect monte un partage (« \\serveur\partage »).
func (c *miniSMB) treeConnect(unc string) error {
	path := utf16Bytes(unc)
	b := make([]byte, 8, 8+len(path))
	le.PutUint16(b[0:], 9)
	le.PutUint16(b[4:], smb2HeaderLen+8)
	le.PutUint16(b[6:], uint16(len(path)))
	b = append(b, path...)
	c.treeID = 0
	status, pkt, err := c.roundTrip(smb2TreeConnect, b)
	if err != nil {
		return err
	}
	if status != 0 {
		return ntStatus(status)
	}
	c.treeID = le.Uint32(pkt[36:])
	return nil
}

func (c *miniSMB) treeDisconnect() {
	if c.treeID == 0 {
		return
	}
	_, _, _ = c.roundTrip(smb2TreeDisconnect, []byte{4, 0, 0, 0})
	c.treeID = 0
}

// create ouvre un objet existant du partage monté (nom vide : la racine). La
// disposition est toujours FILE_OPEN : rien n'est jamais créé ni tronqué.
func (c *miniSMB) create(name string, access, sharing, options uint32) ([16]byte, error) {
	var fid [16]byte
	n := utf16Bytes(name)
	b := make([]byte, 56, 57+len(n))
	le.PutUint16(b[0:], 57)
	le.PutUint32(b[4:], 2) // niveau d'emprunt d'identité : impersonation
	le.PutUint32(b[24:], access)
	le.PutUint32(b[32:], sharing)
	le.PutUint32(b[36:], 1) // FILE_OPEN
	le.PutUint32(b[40:], options)
	le.PutUint16(b[44:], smb2HeaderLen+56)
	le.PutUint16(b[46:], uint16(len(n)))
	b = append(b, n...)
	if len(n) == 0 {
		b = append(b, 0) // le tampon ne peut pas être vide
	}
	status, pkt, err := c.roundTrip(smb2Create, b)
	if err != nil {
		return fid, err
	}
	if status != 0 {
		return fid, ntStatus(status)
	}
	body := pkt[smb2HeaderLen:]
	if len(body) < 88 || le.Uint16(body) != 89 {
		return fid, errBadReply
	}
	copy(fid[:], body[64:80])
	return fid, nil
}

func (c *miniSMB) close(fid [16]byte) {
	b := make([]byte, 24)
	le.PutUint16(b[0:], 24)
	copy(b[8:], fid[:])
	_, _, _ = c.roundTrip(smb2Close, b)
}

// write envoie des octets sur un tube nommé.
func (c *miniSMB) write(fid [16]byte, data []byte) error {
	b := make([]byte, 48, 48+len(data))
	le.PutUint16(b[0:], 49)
	le.PutUint16(b[2:], smb2HeaderLen+48)
	le.PutUint32(b[4:], uint32(len(data)))
	copy(b[16:], fid[:])
	b = append(b, data...)
	status, _, err := c.roundTrip(smb2Write, b)
	if err != nil {
		return err
	}
	if status != 0 {
		return ntStatus(status)
	}
	return nil
}

// read lit au plus max octets. Un message de tube plus long que max arrive
// en plusieurs lectures (statut « débordement »).
func (c *miniSMB) read(fid [16]byte, max int) ([]byte, error) {
	b := make([]byte, 49)
	le.PutUint16(b[0:], 49)
	le.PutUint32(b[4:], uint32(max))
	copy(b[16:], fid[:])
	status, pkt, err := c.roundTrip(smb2Read, b)
	if err != nil {
		return nil, err
	}
	if status != 0 && status != statusBufferOverflow {
		return nil, ntStatus(status)
	}
	body := pkt[smb2HeaderLen:]
	if len(body) < 16 || le.Uint16(body) != 17 {
		return nil, errBadReply
	}
	off, n := int(body[2]), int(le.Uint32(body[4:]))
	if off < smb2HeaderLen+16 || n < 0 || n > max || off+n > len(pkt) {
		return nil, errBadReply
	}
	return pkt[off : off+n], nil
}

// listOne demande une seule entrée du répertoire ouvert. Un répertoire vide
// compte comme lisible.
func (c *miniSMB) listOne(fid [16]byte) error {
	pattern := utf16Bytes("*")
	b := make([]byte, 32, 32+len(pattern))
	le.PutUint16(b[0:], 33)
	b[2] = 0x0C // FileNamesInformation
	b[3] = 0x03 // reprendre au début, une seule entrée
	copy(b[8:], fid[:])
	le.PutUint16(b[24:], smb2HeaderLen+32)
	le.PutUint16(b[26:], uint16(len(pattern)))
	le.PutUint32(b[28:], 4096)
	b = append(b, pattern...)
	status, _, err := c.roundTrip(smb2QueryDirectory, b)
	if err != nil {
		return err
	}
	if status != 0 && status != statusNoMoreFiles {
		return ntStatus(status)
	}
	return nil
}

// miniPipe présente un tube nommé ouvert comme un flux de lecture-écriture.
type miniPipe struct {
	c   *miniSMB
	fid [16]byte
}

func (p *miniPipe) Write(b []byte) (int, error) {
	if err := p.c.write(p.fid, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *miniPipe) Read(b []byte) (int, error) {
	data, err := p.c.read(p.fid, len(b))
	if err != nil {
		return 0, err
	}
	return copy(b, data), nil
}

// probeSMB1 dit si le serveur répond à une négociation SMB1 (« NT LM 0.12 »).
// Rien d'autre n'est échangé dans ce vieux protocole.
func probeSMB1(ctx context.Context, address string, timeout time.Duration) bool {
	conn, err := dial(ctx, address, timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(ioDeadline(ctx, timeout))

	const dialect = "\x02NT LM 0.12\x00"
	msg := make([]byte, 4+32, 4+32+3+len(dialect))
	h := msg[4:]
	copy(h, "\xffSMB")
	h[4] = 0x72                  // SMB_COM_NEGOTIATE
	h[9] = 0x18                  // chemins insensibles à la casse et canoniques
	le.PutUint16(h[10:], 0xC801) // Unicode, statuts NT, sécurité étendue, noms longs
	le.PutUint16(h[24:], 0xFFFF) // TID
	le.PutUint16(h[26:], 0xFEFF) // PID
	msg = append(msg, 0)         // aucun mot de paramètre
	msg = append(msg, byte(len(dialect)), 0)
	msg = append(msg, dialect...)
	n := len(msg) - 4
	msg[1], msg[2], msg[3] = byte(n>>16), byte(n>>8), byte(n)
	if _, err := conn.Write(msg); err != nil {
		return false
	}
	var reply [9]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return false
	}
	return reply[0] == 0 && string(reply[4:8]) == "\xffSMB" && reply[8] == 0x72
}

// ---------------------------------------------------------------------------
// NTLM et SPNEGO : juste ce qu'il faut pour lire le défi et répondre en anonyme

// Drapeaux de négociation NTLM.
const (
	ntlmUnicode       = 0x00000001
	ntlmRequestTarget = 0x00000004
	ntlmNTLM          = 0x00000200
	ntlmAnonymous     = 0x00000800
	ntlmAlwaysSign    = 0x00008000
	ntlmExtendedSec   = 0x00080000
	ntlmTargetInfo    = 0x00800000
	ntlm128           = 0x20000000
	ntlm56            = 0x80000000

	ntlmClientFlags = ntlmUnicode | ntlmRequestTarget | ntlmNTLM | ntlmAlwaysSign | ntlmExtendedSec | ntlmTargetInfo | ntlm128 | ntlm56
)

var ntlmSignature = []byte("NTLMSSP\x00")

// ntlmNegotiateMessage construit le message NTLM de type 1.
func ntlmNegotiateMessage() []byte {
	m := make([]byte, 32)
	copy(m, ntlmSignature)
	le.PutUint32(m[8:], 1)
	le.PutUint32(m[12:], ntlmClientFlags)
	le.PutUint32(m[20:], 32) // domaine : vide
	le.PutUint32(m[28:], 32) // poste : vide
	return m
}

// ntlmAnonymousMessage construit le message NTLM de type 3 d'une session
// anonyme (MS-NLMP 3.3.2) : aucun nom, réponse NT vide, réponse LM d'un octet nul.
func ntlmAnonymousMessage(serverFlags uint32) []byte {
	const hdr = 72 // en-tête avec le champ de version, sans contrôle d'intégrité
	m := make([]byte, hdr+1)
	copy(m, ntlmSignature)
	le.PutUint32(m[8:], 3)
	le.PutUint16(m[12:], 1)
	le.PutUint16(m[14:], 1)
	le.PutUint32(m[16:], hdr)
	// Réponse NT, domaine, utilisateur, poste, clé de session : vides.
	for _, off := range []int{20, 28, 36, 44, 52} {
		le.PutUint32(m[off+4:], hdr+1)
	}
	le.PutUint32(m[60:], ntlmClientFlags&serverFlags|ntlmUnicode|ntlmAnonymous)
	return m
}

// ntlmChallenge retient du défi du serveur ses drapeaux et les noms annoncés.
type ntlmChallenge struct {
	flags       uint32
	target      string
	nbComputer  string
	dnsComputer string
}

// serverName donne le nom de machine annoncé, de préférence le nom NetBIOS.
func (c *ntlmChallenge) serverName() string {
	switch {
	case c.nbComputer != "":
		return c.nbComputer
	case c.dnsComputer != "":
		return c.dnsComputer
	}
	return c.target
}

// parseNTLMChallenge extrait le message NTLM de type 2 d'un jeton SPNEGO.
func parseNTLMChallenge(token []byte) (*ntlmChallenge, error) {
	i := bytes.Index(token, ntlmSignature)
	if i < 0 {
		return nil, errBadReply
	}
	m := token[i:]
	if len(m) < 32 || le.Uint32(m[8:]) != 2 {
		return nil, errBadReply
	}
	ch := &ntlmChallenge{flags: le.Uint32(m[20:])}
	field := func(at int) []byte {
		if len(m) < at+8 {
			return nil
		}
		n, off := int(le.Uint16(m[at:])), int(le.Uint32(m[at+4:]))
		if n == 0 || off < 32 || off > len(m) || n > len(m)-off {
			return nil
		}
		return m[off : off+n]
	}
	ch.target = cleanText(utf16String(field(12)), maxNameLen)
	// Liste de paires (identifiant, longueur, valeur) terminée par l'identifiant 0.
	info := field(40)
	for len(info) >= 4 {
		id, n := le.Uint16(info), int(le.Uint16(info[2:]))
		info = info[4:]
		if id == 0 || n > len(info) {
			break
		}
		switch id {
		case 1:
			ch.nbComputer = cleanText(utf16String(info[:n]), maxNameLen)
		case 3:
			ch.dnsComputer = cleanText(utf16String(info[:n]), maxNameLen)
		}
		info = info[n:]
	}
	return ch, nil
}

// spnegoInit enveloppe un message NTLM dans un jeton SPNEGO initial.
func spnegoInit(ntlm []byte) []byte {
	spnegoOID := []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	ntlmOID := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	inner := append(der(0xa0, der(0x30, ntlmOID)), der(0xa2, der(0x04, ntlm))...)
	return der(0x60, append(spnegoOID, der(0xa0, der(0x30, inner))...))
}

// spnegoResponse enveloppe un message NTLM dans un jeton SPNEGO de réponse.
func spnegoResponse(ntlm []byte) []byte {
	return der(0xa1, der(0x30, der(0xa2, der(0x04, ntlm))))
}

// der encode un élément ASN.1 DER (étiquette, longueur, contenu).
func der(tag byte, content []byte) []byte {
	n := len(content)
	out := make([]byte, 0, n+4)
	out = append(out, tag)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, content...)
}

// utf16Bytes encode une chaîne en UTF-16 petit-boutiste, sans zéro final.
func utf16Bytes(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, v := range u {
		le.PutUint16(b[2*i:], v)
	}
	return b
}

// utf16String décode de l'UTF-16 petit-boutiste, jusqu'au premier zéro.
func utf16String(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		v := le.Uint16(b[i:])
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	return strings.ToValidUTF8(string(utf16.Decode(u)), "")
}
