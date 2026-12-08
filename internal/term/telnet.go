package term

import (
	"context"
	"net"
	"strconv"
	"sync"
)

// Octets du protocole Telnet (RFC 854 et suivantes).
const (
	tnIAC  = 255
	tnDONT = 254
	tnDO   = 253
	tnWONT = 252
	tnWILL = 251
	tnSB   = 250
	tnSE   = 240

	optEcho  = 1
	optSGA   = 3  // suppress go-ahead
	optTType = 24 // type de terminal
	optNAWS  = 31 // taille de la fenêtre
)

type telnetSession struct {
	conn net.Conn
	*closer

	mu         sync.Mutex // sérialise les écritures et protège l'état
	cols, rows int
	us, them   [256]bool // options actives de notre côté, du leur
	asked      [256]bool // options auxquelles on a déjà répondu
	naws       bool
}

func openTelnet(ctx context.Context, o Options, sink Sink) (Session, error) {
	dialer := net.Dialer{Timeout: dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(o.Host, strconv.Itoa(o.Port)))
	if err != nil {
		return nil, dialError(err)
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
	}
	s := &telnetSession{conn: conn, closer: newCloser(sink), cols: o.Cols, rows: o.Rows}
	go s.read()
	return s, nil
}

// read sépare le texte de la négociation et répond à celle-ci.
func (s *telnetSession) read() {
	const (
		text = iota
		iac
		verb
		sub
		subIAC
	)
	state, cmd := text, byte(0)
	var sb []byte
	buf := make([]byte, 16<<10)
	for {
		n, err := s.conn.Read(buf)
		out := make([]byte, 0, n)
		for _, c := range buf[:n] {
			switch state {
			case text:
				if c == tnIAC {
					state = iac
				} else {
					out = append(out, c)
				}
			case iac:
				switch c {
				case tnIAC: // octet 255 littéral
					out = append(out, c)
					state = text
				case tnDO, tnDONT, tnWILL, tnWONT:
					cmd, state = c, verb
				case tnSB:
					sb, state = sb[:0], sub
				default: // NOP, GA, AYT... : rien à faire
					state = text
				}
			case verb:
				s.negotiate(cmd, c)
				state = text
			case sub:
				if c == tnIAC {
					state = subIAC
				} else if len(sb) < 256 {
					sb = append(sb, c)
				}
			case subIAC:
				if c == tnSE {
					s.subnegotiate(sb)
					state = text
				} else {
					if len(sb) < 256 {
						sb = append(sb, c)
					}
					state = sub
				}
			}
		}
		if len(out) > 0 && s.sink.Data != nil {
			s.sink.Data(out)
		}
		if err != nil {
			_ = s.conn.Close()
			s.finish(nil) // l'appareil a raccroché : fin normale d'une session Telnet
			return
		}
	}
}

// negotiate répond à une demande d'option. Seules quatre options sont
// acceptées ; chaque réponse n'est donnée qu'une fois, ce qui exclut les
// boucles de négociation.
func (s *telnetSession) negotiate(cmd, opt byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch cmd {
	case tnDO:
		accept := opt == optTType || opt == optNAWS || opt == optSGA
		if s.us[opt] == accept && s.asked[opt] {
			return
		}
		s.us[opt], s.asked[opt] = accept, true
		if accept {
			s.send(tnIAC, tnWILL, opt)
			if opt == optNAWS {
				s.naws = true
				s.sendSize()
			}
		} else {
			s.send(tnIAC, tnWONT, opt)
		}
	case tnDONT:
		if s.us[opt] {
			s.us[opt] = false
			s.send(tnIAC, tnWONT, opt)
		}
		if opt == optNAWS {
			s.naws = false
		}
	case tnWILL:
		accept := opt == optEcho || opt == optSGA
		if s.them[opt] == accept && (accept || s.asked[opt]) {
			return
		}
		s.them[opt], s.asked[opt] = accept, true
		if accept {
			s.send(tnIAC, tnDO, opt)
		} else {
			s.send(tnIAC, tnDONT, opt)
		}
	case tnWONT:
		if s.them[opt] {
			s.them[opt] = false
			s.send(tnIAC, tnDONT, opt)
		}
	}
}

// subnegotiate répond à la seule sous-négociation utile : le type de terminal.
func (s *telnetSession) subnegotiate(sb []byte) {
	if len(sb) >= 2 && sb[0] == optTType && sb[1] == 1 { // SEND
		s.mu.Lock()
		defer s.mu.Unlock()
		msg := append([]byte{tnIAC, tnSB, optTType, 0}, "xterm"...)
		s.send(append(msg, tnIAC, tnSE)...)
	}
}

// send écrit des octets de protocole ; s.mu est tenu.
func (s *telnetSession) send(p ...byte) { _, _ = s.conn.Write(p) }

// sendSize annonce la taille de la fenêtre ; s.mu est tenu.
func (s *telnetSession) sendSize() {
	msg := []byte{tnIAC, tnSB, optNAWS}
	for _, v := range []int{s.cols >> 8, s.cols & 0xff, s.rows >> 8, s.rows & 0xff} {
		msg = append(msg, byte(v))
		if byte(v) == tnIAC {
			msg = append(msg, tnIAC)
		}
	}
	s.send(append(msg, tnIAC, tnSE)...)
}

// Write envoie la frappe. Un octet 255 est doublé ; un retour chariot seul
// devient la « nouvelle ligne » Telnet (CR LF), comme le fait PuTTY.
func (s *telnetSession) Write(p []byte) error {
	out := make([]byte, 0, len(p)+8)
	for i, c := range p {
		switch c {
		case tnIAC:
			out = append(out, tnIAC, tnIAC)
		case '\r':
			out = append(out, '\r')
			if i+1 >= len(p) || p[i+1] != '\n' {
				out = append(out, '\n')
			}
		default:
			out = append(out, c)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.conn.Write(out)
	return err
}

func (s *telnetSession) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cols, s.rows = cols, rows
	if s.naws {
		s.sendSize()
	}
	return nil
}

func (s *telnetSession) Close() error {
	err := s.conn.Close()
	s.finish(nil)
	return err
}
