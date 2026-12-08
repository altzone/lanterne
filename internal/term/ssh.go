package term

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// keepAlive : intervalle des messages qui gardent la session ouverte à
// travers un pare-feu, et révèlent un appareil qui ne répond plus.
const keepAlive = 30 * time.Second

type sshSession struct {
	client *ssh.Client
	sess   *ssh.Session
	stdin  io.WriteCloser
	*closer

	mu sync.Mutex // sérialise les écritures
	// left : fermée par l'utilisateur ; lost : l'appareil ne répond plus.
	left, lost atomic.Bool
}

func openSSH(ctx context.Context, o Options, hosts *Book, sink Sink) (Session, error) {
	addr := net.JoinHostPort(o.Host, strconv.Itoa(o.Port))
	auths, err := sshAuths(o)
	if err != nil {
		return nil, err
	}

	var refused *HostKeyError
	var banner string
	cfg := &ssh.ClientConfig{
		User:          o.User,
		Auth:          auths,
		Timeout:       dialTimeout,
		ClientVersion: "SSH-2.0-Lanterne",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if hosts == nil {
				return errors.New("aucun carnet de clés d'hôte")
			}
			if e := hosts.check(addr, key); e != nil {
				refused = e
				return e
			}
			return nil
		},
		BannerCallback: func(message string) error {
			banner = message
			return nil
		},
	}
	algos := ssh.SupportedAlgorithms()
	if o.Legacy {
		old := ssh.InsecureAlgorithms()
		algos.KeyExchanges = append(algos.KeyExchanges, old.KeyExchanges...)
		algos.Ciphers = append(algos.Ciphers, old.Ciphers...)
		algos.MACs = append(algos.MACs, old.MACs...)
		algos.HostKeys = append(algos.HostKeys, old.HostKeys...)
		cfg.KeyExchanges, cfg.Ciphers, cfg.MACs = algos.KeyExchanges, algos.Ciphers, algos.MACs
	}
	var known []string
	if hosts != nil {
		known = hosts.knownTypes(addr)
	}
	cfg.HostKeyAlgorithms = orderHostKeyAlgos(algos.HostKeys, known)

	dialer := net.Dialer{Timeout: dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, dialError(err)
	}
	// La poignée de main et l'identification ont leur propre délai : un
	// appareil qui accepte la connexion puis se tait ne bloque pas l'appel.
	_ = conn.SetDeadline(time.Now().Add(2 * dialTimeout))
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	stop()
	if err != nil {
		_ = conn.Close()
		return nil, sshError(err, refused, ctx)
	}
	_ = conn.SetDeadline(time.Time{})
	client := ssh.NewClient(c, chans, reqs)

	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	fail := func(err error) (Session, error) {
		_ = sess.Close()
		_ = client.Close()
		return nil, err
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		return fail(err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return fail(err)
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		return fail(err)
	}
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400}
	// Quelques appareils refusent la demande de terminal mais donnent quand
	// même un interpréteur : le refus n'arrête pas l'ouverture.
	_ = sess.RequestPty("xterm-256color", o.Rows, o.Cols, modes)
	if err := sess.Shell(); err != nil {
		return fail(errors.New("l'appareil a refusé d'ouvrir un interpréteur de commandes"))
	}

	s := &sshSession{client: client, sess: sess, stdin: stdin, closer: newCloser(sink)}
	if banner != "" && sink.Data != nil {
		sink.Data([]byte(strings.ReplaceAll(strings.ReplaceAll(banner, "\r\n", "\n"), "\n", "\r\n")))
	}
	var pumps sync.WaitGroup
	for _, r := range []io.Reader{stdout, stderr} {
		pumps.Add(1)
		go func(r io.Reader) {
			defer pumps.Done()
			pump(r, sink)
		}(r)
	}
	go func() {
		pumps.Wait()
		err := sess.Wait()
		var exit *ssh.ExitError
		var missing *ssh.ExitMissingError
		switch {
		case s.lost.Load():
			err = ErrLost
		case s.left.Load(), errors.As(err, &exit), errors.As(err, &missing):
			err = nil // l'interpréteur a rendu la main, ou l'utilisateur a fermé
		}
		_ = client.Close()
		s.finish(err)
	}()
	go s.keepAlive()
	return s, nil
}

// pump recopie ce que l'appareil envoie.
func pump(r io.Reader, sink Sink) {
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 && sink.Data != nil {
			sink.Data(append([]byte(nil), buf[:n]...))
		}
		if err != nil {
			return
		}
	}
}

func (s *sshSession) keepAlive() {
	tick := time.NewTicker(keepAlive)
	defer tick.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-tick.C:
			if _, _, err := s.client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				s.lost.Store(true)
				_ = s.client.Close()
				return
			}
		}
	}
}

func (s *sshSession) Write(p []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.stdin.Write(p)
	return err
}

func (s *sshSession) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return nil
	}
	return s.sess.WindowChange(rows, cols)
}

func (s *sshSession) Close() error {
	s.left.Store(true)
	_ = s.sess.Close()
	return s.client.Close()
}

// sshAuths prépare les moyens de s'identifier, du plus sûr au plus courant.
func sshAuths(o Options) ([]ssh.AuthMethod, error) {
	var auths []ssh.AuthMethod
	if len(o.Key) > 0 {
		signer, err := parseKey(o.Key, o.KeyPass)
		if err != nil {
			return nil, err
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if o.Password != "" {
		auths = append(auths, ssh.Password(o.Password))
		// Beaucoup d'équipements réseau demandent le mot de passe par
		// questions-réponses plutôt que par la méthode « password ».
		rounds := 0
		auths = append(auths, ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
			if len(questions) > 0 {
				if rounds++; rounds > 2 {
					return nil, ErrAuth
				}
			}
			answers := make([]string, len(questions))
			for i := range questions {
				if !echos[i] {
					answers[i] = o.Password
				}
			}
			return answers, nil
		}))
	}
	return auths, nil
}

func parseKey(raw []byte, pass string) (ssh.Signer, error) {
	if strings.HasPrefix(string(raw), "PuTTY-User-Key-File") {
		return nil, ErrPuTTYKey
	}
	signer, err := ssh.ParsePrivateKey(raw)
	if err == nil {
		return signer, nil
	}
	var missing *ssh.PassphraseMissingError
	if !errors.As(err, &missing) {
		return nil, ErrKey
	}
	if pass == "" {
		return nil, ErrPassphrase
	}
	signer, err = ssh.ParsePrivateKeyWithPassphrase(raw, []byte(pass))
	if err != nil {
		return nil, ErrPassphrase
	}
	return signer, nil
}

// orderHostKeyAlgos place en tête les algorithmes des clés déjà approuvées :
// un appareil qui a plusieurs clés présente alors celle que l'on connaît, au
// lieu d'une autre qui passerait pour un changement.
func orderHostKeyAlgos(all, known []string) []string {
	if len(known) == 0 {
		return all
	}
	match := func(algo string) bool {
		for _, t := range known {
			if algo == t || (t == ssh.KeyAlgoRSA && (algo == ssh.KeyAlgoRSASHA256 || algo == ssh.KeyAlgoRSASHA512)) {
				return true
			}
		}
		return false
	}
	out := make([]string, 0, len(all))
	for _, a := range all {
		if match(a) {
			out = append(out, a)
		}
	}
	for _, a := range all {
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// sshError traduit un échec d'ouverture en une erreur que l'interface sait
// présenter.
func sshError(err error, refused *HostKeyError, ctx context.Context) error {
	if refused != nil {
		return refused
	}
	if ctx.Err() != nil {
		return errors.New("connexion annulée")
	}
	text := err.Error()
	switch {
	case strings.Contains(text, "no common algorithm"):
		return ErrLegacy
	case strings.Contains(text, "unable to authenticate"), errors.Is(err, ErrAuth):
		return ErrAuth
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return errors.New("l'appareil ne répond pas (délai dépassé)")
	}
	if errors.Is(err, io.EOF) || strings.Contains(text, "connection reset") {
		return errors.New("l'appareil a fermé la connexion pendant la négociation")
	}
	return errors.New("échec de la connexion SSH : " + strings.TrimPrefix(text, "ssh: "))
}

// dialError rend lisible l'échec d'une connexion TCP.
func dialError(err error) error {
	var netErr net.Error
	text := err.Error()
	switch {
	case errors.As(err, &netErr) && netErr.Timeout():
		return errors.New("l'appareil ne répond pas (délai dépassé)")
	case strings.Contains(text, "refused"):
		return errors.New("connexion refusée : le port est fermé")
	case strings.Contains(text, "no such host"):
		return errors.New("nom d'hôte introuvable")
	case errors.Is(err, context.Canceled):
		return errors.New("connexion annulée")
	}
	return errors.New("connexion impossible : " + text)
}
