package tlsaudit

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// dialError signale un échec avant toute poignée de main TLS (connexion ou
// préambule STARTTLS). Son message commence par un code Err*.
type dialError struct {
	code   string
	detail string
}

func (e *dialError) Error() string { return e.code + ": " + e.detail }

func startTLSError(format string, args ...any) error {
	return &dialError{code: ErrStartTLS, detail: fmt.Sprintf(format, args...)}
}

// dial ouvre une connexion TCP et joue, s'il y a lieu, le préambule STARTTLS.
// La connexion rendue est prête à recevoir un ClientHello. Elle se ferme
// d'elle-même si le contexte de l'audit est annulé.
func (a *auditor) dial() (net.Conn, error) {
	d := net.Dialer{Timeout: a.opts.Timeout}
	raw, err := d.DialContext(a.ctx, "tcp", a.addr)
	if err != nil {
		return nil, &dialError{code: ErrConnect, detail: shortError(err)}
	}
	conn := &ctxConn{Conn: raw}
	conn.stop = context.AfterFunc(a.ctx, func() { _ = raw.Close() })
	_ = conn.SetDeadline(time.Now().Add(a.opts.Timeout))

	if err := a.preamble(conn); err != nil {
		conn.Close()
		if a.ctx.Err() != nil {
			return nil, &dialError{code: ErrConnect, detail: "audit interrompu"}
		}
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(a.opts.Timeout))
	return conn, nil
}

// ctxConn lie la durée de vie d'une connexion à un contexte.
type ctxConn struct {
	net.Conn
	stop func() bool
}

func (c *ctxConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

// preamble amène la connexion au point où le serveur attend le ClientHello.
func (a *auditor) preamble(conn net.Conn) error {
	switch a.startTLS {
	case "":
		return nil
	case "smtp":
		return startSMTP(conn)
	case "imap":
		return startIMAP(conn)
	case "pop3":
		return startPOP3(conn)
	case "ftp":
		return startFTP(conn)
	case "rdp":
		return startRDP(conn)
	case "ldap":
		return startLDAP(conn)
	case "postgres":
		return startPostgres(conn)
	}
	return startTLSError("protocole STARTTLS inconnu %q", a.startTLS)
}

// readLine lit une ligne (sans le saut de ligne), octet par octet pour ne
// rien consommer au-delà. Bornée à 2 Kio.
func readLine(conn net.Conn) (string, error) {
	var line []byte
	one := make([]byte, 1)
	for len(line) < 2048 {
		if _, err := conn.Read(one); err != nil {
			return string(line), err
		}
		if one[0] == '\n' {
			return strings.TrimRight(string(line), "\r"), nil
		}
		line = append(line, one[0])
	}
	return string(line), errors.New("ligne trop longue")
}

// readReply lit une réponse à code numérique sur trois chiffres, multiligne
// ou non (SMTP, FTP), et retourne le code et la dernière ligne.
func readReply(conn net.Conn) (code, last string, err error) {
	for i := 0; i < 64; i++ {
		line, err := readLine(conn)
		if err != nil {
			return "", line, err
		}
		if len(line) < 3 {
			continue
		}
		// « 250-suite » continue, « 250 fin » termine.
		if len(line) == 3 || line[3] != '-' {
			return line[:3], line, nil
		}
	}
	return "", "", errors.New("réponse interminable")
}

func write(conn net.Conn, s string) error {
	_, err := conn.Write([]byte(s))
	return err
}

func startSMTP(conn net.Conn) error {
	if code, last, err := readReply(conn); err != nil || code != "220" {
		return startTLSError("accueil SMTP inattendu %q", last)
	}
	if err := write(conn, "EHLO lanterne.local\r\n"); err != nil {
		return startTLSError("%v", err)
	}
	if code, last, err := readReply(conn); err != nil || code != "250" {
		return startTLSError("EHLO refusé %q", last)
	}
	if err := write(conn, "STARTTLS\r\n"); err != nil {
		return startTLSError("%v", err)
	}
	if code, last, err := readReply(conn); err != nil || code != "220" {
		return startTLSError("STARTTLS refusé %q", last)
	}
	return nil
}

func startIMAP(conn net.Conn) error {
	if line, err := readLine(conn); err != nil || !strings.HasPrefix(line, "* OK") {
		return startTLSError("accueil IMAP inattendu %q", line)
	}
	if err := write(conn, "a1 STARTTLS\r\n"); err != nil {
		return startTLSError("%v", err)
	}
	for i := 0; i < 16; i++ {
		line, err := readLine(conn)
		if err != nil {
			return startTLSError("STARTTLS sans réponse")
		}
		if strings.HasPrefix(line, "a1 ") {
			if strings.HasPrefix(strings.ToUpper(line), "A1 OK") {
				return nil
			}
			return startTLSError("STARTTLS refusé %q", line)
		}
	}
	return startTLSError("STARTTLS sans réponse")
}

func startPOP3(conn net.Conn) error {
	if line, err := readLine(conn); err != nil || !strings.HasPrefix(line, "+OK") {
		return startTLSError("accueil POP3 inattendu %q", line)
	}
	if err := write(conn, "STLS\r\n"); err != nil {
		return startTLSError("%v", err)
	}
	if line, err := readLine(conn); err != nil || !strings.HasPrefix(line, "+OK") {
		return startTLSError("STLS refusé %q", line)
	}
	return nil
}

func startFTP(conn net.Conn) error {
	if code, last, err := readReply(conn); err != nil || code != "220" {
		return startTLSError("accueil FTP inattendu %q", last)
	}
	if err := write(conn, "AUTH TLS\r\n"); err != nil {
		return startTLSError("%v", err)
	}
	if code, last, err := readReply(conn); err != nil || code != "234" {
		return startTLSError("AUTH TLS refusé %q", last)
	}
	return nil
}

// startRDP négocie la sécurité RDP (X.224) en demandant TLS ou CredSSP : dans
// les deux cas la suite de la connexion est une poignée de main TLS.
func startRDP(conn net.Conn) error {
	req := []byte{
		0x03, 0x00, 0x00, 0x13, // TPKT
		0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 Connection Request
		0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, // RDP_NEG_REQ : TLS | CredSSP
	}
	if _, err := conn.Write(req); err != nil {
		return startTLSError("%v", err)
	}
	hdr := make([]byte, 4)
	if err := readFull(conn, hdr); err != nil || hdr[0] != 0x03 {
		return startTLSError("réponse RDP inattendue")
	}
	n := int(binary.BigEndian.Uint16(hdr[2:])) - 4
	if n < 7 || n > 512 {
		return startTLSError("réponse RDP inattendue")
	}
	body := make([]byte, n)
	if err := readFull(conn, body); err != nil || body[1]&0xF0 != 0xD0 {
		return startTLSError("réponse RDP inattendue")
	}
	if len(body) >= 15 && body[7] == 0x02 && binary.LittleEndian.Uint32(body[11:])&0x0B != 0 {
		return nil
	}
	return startTLSError("le serveur RDP n'accepte que le chiffrement RDP historique")
}

// startLDAP envoie l'opération étendue StartTLS (OID 1.3.6.1.4.1.1466.20037).
func startLDAP(conn net.Conn) error {
	oid := "1.3.6.1.4.1.1466.20037"
	ext := append([]byte{0x80, byte(len(oid))}, oid...)
	msg := append([]byte{0x02, 0x01, 0x01, 0x77, byte(len(ext))}, ext...)
	msg = append([]byte{0x30, byte(len(msg))}, msg...)
	if _, err := conn.Write(msg); err != nil {
		return startTLSError("%v", err)
	}
	body, err := readBER(conn, 0x30)
	if err != nil {
		return startTLSError("réponse LDAP inattendue")
	}
	// LDAPMessage : messageID (INTEGER), ExtendedResponse [APPLICATION 24]
	// dont le premier élément est resultCode (ENUMERATED).
	_, _, rest, ok := berNext(body)
	if !ok {
		return startTLSError("réponse LDAP inattendue")
	}
	tag, resp, _, ok := berNext(rest)
	if !ok || tag != 0x78 {
		return startTLSError("réponse LDAP inattendue")
	}
	tag, code, _, ok := berNext(resp)
	if !ok || tag != 0x0a || len(code) == 0 {
		return startTLSError("réponse LDAP inattendue")
	}
	for _, b := range code {
		if b != 0 {
			return startTLSError("StartTLS LDAP refusé (code %d)", code[len(code)-1])
		}
	}
	return nil
}

// readBER lit un élément BER complet dont l'étiquette est imposée et retourne
// son contenu. Active Directory code toutes ses longueurs en forme longue.
func readBER(conn net.Conn, tag byte) ([]byte, error) {
	hdr := make([]byte, 2)
	if err := readFull(conn, hdr); err != nil {
		return nil, err
	}
	if hdr[0] != tag {
		return nil, errors.New("étiquette inattendue")
	}
	n := int(hdr[1])
	if hdr[1]&0x80 != 0 {
		size := int(hdr[1] & 0x7f)
		if size == 0 || size > 4 {
			return nil, errors.New("longueur invalide")
		}
		ext := make([]byte, size)
		if err := readFull(conn, ext); err != nil {
			return nil, err
		}
		n = 0
		for _, b := range ext {
			n = n<<8 | int(b)
		}
	}
	if n < 0 || n > 8192 {
		return nil, errors.New("réponse trop longue")
	}
	body := make([]byte, n)
	if err := readFull(conn, body); err != nil {
		return nil, err
	}
	return body, nil
}

// berNext découpe le premier élément BER de p : étiquette, contenu, reste.
func berNext(p []byte) (tag byte, content, rest []byte, ok bool) {
	if len(p) < 2 {
		return 0, nil, nil, false
	}
	tag = p[0]
	n := int(p[1])
	p = p[2:]
	if n&0x80 != 0 {
		size := n & 0x7f
		if size == 0 || size > 4 || size > len(p) {
			return 0, nil, nil, false
		}
		n = 0
		for _, b := range p[:size] {
			n = n<<8 | int(b)
		}
		p = p[size:]
	}
	if n < 0 || n > len(p) {
		return 0, nil, nil, false
	}
	return tag, p[:n], p[n:], true
}

// startPostgres envoie SSLRequest ; le serveur répond « S » s'il accepte.
func startPostgres(conn net.Conn) error {
	if _, err := conn.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil {
		return startTLSError("%v", err)
	}
	one := make([]byte, 1)
	if err := readFull(conn, one); err != nil || one[0] != 'S' {
		return startTLSError("PostgreSQL refuse TLS")
	}
	return nil
}

// readFull lit exactement len(buf) octets.
func readFull(conn net.Conn, buf []byte) error {
	read := 0
	for read < len(buf) {
		n, err := conn.Read(buf[read:])
		read += n
		if err != nil {
			return err
		}
	}
	return nil
}
