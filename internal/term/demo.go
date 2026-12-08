package term

import (
	"strings"
	"sync"
)

// DemoHost décrit l'appareil fictif auquel la session de démonstration fait
// semblant de se connecter.
type DemoHost struct {
	Name string
	IP   string
	MAC  string
	User string
	// English choisit la langue de la phrase d'accueil.
	English bool
}

// demoSession est un interpréteur de commandes fictif : il répond à quelques
// commandes par un texte figé et n'ouvre aucune connexion.
type demoSession struct {
	host DemoHost
	*closer

	mu   sync.Mutex
	line []rune
}

// OpenDemo ouvre une session fictive.
func OpenDemo(h DemoHost, sink Sink) Session {
	h.Name = demoName(h.Name)
	if h.User == "" {
		h.User = "admin"
	}
	s := &demoSession{host: h, closer: newCloser(sink)}
	hello := "Session de démonstration : rien n'est envoyé sur le réseau. Tapez « help »."
	if h.English {
		hello = "Demo session: nothing is sent on the network. Type \"help\"."
	}
	s.print("\x1b[2m" + hello + "\x1b[0m\r\n\r\n" + s.prompt())
	return s
}

// demoName réduit un nom d'appareil à un nom de machine : premier mot, en
// minuscules, sans rien d'autre que des lettres, des chiffres et des tirets.
func demoName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		default:
			if b.Len() > 0 {
				return b.String()
			}
		}
	}
	if b.Len() == 0 {
		return "demo"
	}
	return b.String()
}

func (s *demoSession) print(text string) {
	if s.sink.Data != nil {
		s.sink.Data([]byte(text))
	}
}

func (s *demoSession) prompt() string {
	return "\x1b[32m" + s.host.User + "@" + s.host.Name + "\x1b[0m:\x1b[34m~\x1b[0m$ "
}

func (s *demoSession) Write(p []byte) error {
	select {
	case <-s.done:
		return ErrLost
	default:
	}
	s.mu.Lock()
	var out strings.Builder
	quit := false
	for _, r := range string(p) {
		switch {
		case r == '\r' || r == '\n':
			out.WriteString("\r\n")
			cmd := strings.TrimSpace(string(s.line))
			s.line = s.line[:0]
			if cmd == "exit" || cmd == "logout" || cmd == "quit" {
				quit = true
			} else {
				out.WriteString(s.run(cmd))
				out.WriteString(s.prompt())
			}
		case r == 0x7f || r == 0x08:
			if len(s.line) > 0 {
				s.line = s.line[:len(s.line)-1]
				out.WriteString("\b \b")
			}
		case r == 0x03: // Ctrl+C
			s.line = s.line[:0]
			out.WriteString("^C\r\n" + s.prompt())
		case r == 0x04: // Ctrl+D
			if len(s.line) == 0 {
				quit = true
			}
		case r == 0x0c: // Ctrl+L
			out.WriteString("\x1b[2J\x1b[H" + s.prompt() + string(s.line))
		case r >= 0x20 && r != 0x1b && len(s.line) < 200:
			s.line = append(s.line, r)
			out.WriteRune(r)
		}
		if quit {
			break
		}
	}
	s.mu.Unlock()
	s.print(out.String())
	if quit {
		s.print("logout\r\n")
		s.finish(nil)
	}
	return nil
}

// run retourne la sortie d'une commande, lignes terminées par CR LF.
func (s *demoSession) run(cmd string) string {
	h := s.host
	var lines []string
	switch strings.Join(strings.Fields(cmd), " ") {
	case "":
		return ""
	case "help", "?":
		lines = []string{"hostname  whoami  uname -a  uptime  ip a  ip r  df -h  clear  exit"}
	case "hostname":
		lines = []string{h.Name}
	case "whoami":
		lines = []string{h.User}
	case "uname", "uname -a":
		lines = []string{"Linux " + h.Name + " 6.1.0 #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux"}
	case "uptime":
		lines = []string{" 10:42:07 up 37 days,  4:12,  1 user,  load average: 0.08, 0.05, 0.01"}
	case "ip a", "ip addr", "ifconfig":
		mac := strings.ToLower(h.MAC)
		if mac == "" {
			mac = "02:00:00:00:00:01"
		}
		ip := h.IP
		if ip == "" {
			ip = "192.168.1.10"
		}
		lines = []string{
			"1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536",
			"    inet 127.0.0.1/8 scope host lo",
			"2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500",
			"    link/ether " + mac + " brd ff:ff:ff:ff:ff:ff",
			"    inet " + ip + "/24 brd 192.168.1.255 scope global eth0",
		}
	case "ip r", "ip route":
		lines = []string{"default via 192.168.1.1 dev eth0", "192.168.1.0/24 dev eth0 proto kernel scope link"}
	case "df -h", "df":
		lines = []string{
			"Filesystem      Size  Used Avail Use% Mounted on",
			"/dev/root        29G  6.1G   22G  22% /",
			"tmpfs           1.9G     0  1.9G   0% /dev/shm",
		}
	case "clear":
		return "\x1b[2J\x1b[H"
	default:
		name := strings.Fields(cmd)[0]
		lines = []string{"-sh: " + name + ": command not found (demo)"}
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

func (s *demoSession) Resize(int, int) error { return nil }

func (s *demoSession) Close() error {
	s.finish(nil)
	return nil
}
