//go:build windows

package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	winreg "golang.org/x/sys/windows/registry"
)

// Capture via Npcap, chargé dynamiquement (wpcap.dll) : aucune dépendance au
// démarrage, aucun CGO. Si Npcap est absent ou incomplet, on le signale sans
// rien casser. La DLL est chargée dès que l'interface demande si la capture
// est possible, et le reste : la décharger pendant qu'une lecture est en
// cours planterait le programme. Conséquence : fermer Lanterne avant de
// mettre Npcap à jour.
//
// Les structures ci-dessous reproduisent celles de libpcap pour Windows
// 64 bits ; elles sont identiques sur amd64 et arm64.

type pcapIf struct {
	Next        *pcapIf
	Name        *byte
	Description *byte
	Addresses   *pcapAddr
	Flags       uint32
}

type pcapAddr struct {
	Next      *pcapAddr
	Addr      *syscall.RawSockaddrInet4
	Netmask   *syscall.RawSockaddrInet4
	Broadaddr *syscall.RawSockaddrInet4
	Dstaddr   *syscall.RawSockaddrInet4
}

type pcapPkthdr struct {
	Sec, Usec int32
	Caplen    uint32
	Len       uint32
}

type bpfProgram struct {
	Len   uint32
	Insns uintptr
}

const (
	pcapErrbufSize = 256
	dltEN10MB      = 1 // Ethernet
)

// npcap regroupe les fonctions de wpcap.dll dont on a besoin.
type npcap struct {
	dll windows.Handle

	findAllDevs, freeAllDevs, openLive, closeHandle uintptr
	nextEx, compile, setFilter, freeCode            uintptr
	datalink, libVersion, getErr                    uintptr
	breakLoop                                       uintptr // facultative

	version string
}

var (
	npcapMu   sync.Mutex
	npcapLib  *npcap
	compileMu sync.Mutex // pcap_compile n'est pas réentrant sur les anciennes versions
)

// errNpcapMissing : aucune wpcap.dll aux emplacements où Npcap l'installe.
var errNpcapMissing = errors.New("Npcap n'est pas installé")

// loadNpcap charge wpcap.dll au premier besoin. Un échec n'est pas mémorisé :
// Npcap peut être installé pendant que l'application tourne.
func loadNpcap() (*npcap, error) {
	npcapMu.Lock()
	defer npcapMu.Unlock()
	if npcapLib != nil {
		return npcapLib, nil
	}
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	lastErr := errNpcapMissing
	// Npcap installe sa DLL dans System32\Npcap, et aussi dans System32 en
	// mode « compatible WinPcap ». Chemins absolus uniquement, pour ne jamais
	// charger une DLL posée ailleurs.
	for _, path := range []string{sysDir + `\Npcap\wpcap.dll`, sysDir + `\wpcap.dll`} {
		h, err := windows.LoadLibraryEx(path, 0, windows.LOAD_WITH_ALTERED_SEARCH_PATH)
		if err != nil {
			if e := loadError(path, err); e != nil {
				lastErr = e
			}
			continue
		}
		lib := &npcap{dll: h}
		required := []struct {
			name string
			dst  *uintptr
		}{
			{"pcap_findalldevs", &lib.findAllDevs}, {"pcap_freealldevs", &lib.freeAllDevs},
			{"pcap_open_live", &lib.openLive}, {"pcap_close", &lib.closeHandle},
			{"pcap_next_ex", &lib.nextEx}, {"pcap_compile", &lib.compile},
			{"pcap_setfilter", &lib.setFilter}, {"pcap_freecode", &lib.freeCode},
			{"pcap_datalink", &lib.datalink}, {"pcap_lib_version", &lib.libVersion},
			{"pcap_geterr", &lib.getErr},
		}
		ok := true
		for _, fn := range required {
			addr, err := windows.GetProcAddress(h, fn.name)
			if err != nil || addr == 0 {
				lastErr = fmt.Errorf("%s : fonction %s absente", path, fn.name)
				ok = false
				break
			}
			*fn.dst = addr
		}
		if !ok {
			_ = windows.FreeLibrary(h)
			continue
		}
		if addr, err := windows.GetProcAddress(h, "pcap_breakloop"); err == nil {
			lib.breakLoop = addr
		}
		r, _, _ := syscall.SyscallN(lib.libVersion)
		lib.version = cString(*(**byte)(unsafe.Pointer(&r)), 200)
		npcapLib = lib
		return lib, nil
	}
	return nil, lastErr
}

// loadError explique pourquoi wpcap.dll ne se charge pas. nil quand le
// fichier n'existe simplement pas à cet endroit : ce n'est pas une panne.
func loadError(path string, err error) error {
	switch {
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND), errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		return nil
	case errors.Is(err, windows.ERROR_BAD_EXE_FORMAT):
		return fmt.Errorf("Npcap est installé pour un autre type de processeur que cette version de Lanterne (%s) : utilisez la version de Lanterne qui correspond à votre PC (x64 ou ARM64)", path)
	case errors.Is(err, windows.ERROR_MOD_NOT_FOUND):
		// Aussi rendu quand wpcap.dll est absente : on ne le dit que si elle est là.
		if _, serr := os.Stat(path); serr != nil {
			return nil
		}
		return fmt.Errorf("Npcap est incomplet (%s ne trouve pas Packet.dll) : réinstallez Npcap", path)
	}
	return fmt.Errorf("Npcap est installé mais ne se charge pas (%s : %v)", path, err)
}

// cString copie une chaîne C (terminée par un octet nul) appartenant à la DLL.
func cString(p *byte, max int) string {
	if p == nil {
		return ""
	}
	n := 0
	for n < max && *(*byte)(unsafe.Add(unsafe.Pointer(p), n)) != 0 {
		n++
	}
	return string(unsafe.Slice(p, n))
}

// goString lit une chaîne C dans un tampon Go.
func goString(buf []byte) string {
	for i, c := range buf {
		if c == 0 {
			return string(buf[:i])
		}
	}
	return string(buf)
}

// captureAvailable indique si Npcap est utilisable.
func captureAvailable() (bool, string) {
	lib, err := loadNpcap()
	if err != nil {
		return false, err.Error()
	}
	if reason := adminOnlyBlocked(); reason != "" {
		return false, reason
	}
	if lib.version != "" {
		return true, lib.version
	}
	return true, "Npcap"
}

func captureState() string {
	_, err := loadNpcap()
	return stateOf(err, adminOnlyBlocked())
}

// stateOf traduit le résultat du chargement et le blocage éventuel en un
// code Capture*.
func stateOf(loadErr error, blocked string) string {
	switch {
	case errors.Is(loadErr, errNpcapMissing):
		return CaptureMissing
	case loadErr != nil:
		return CaptureBroken
	case blocked != "":
		return CaptureAdminOnly
	}
	return CaptureOK
}

// findDevice retourne le nom Npcap (\Device\NPF_{GUID}) de l'interface qui
// porte l'adresse locale ; à défaut d'adresse, la première interface IPv4.
func (n *npcap) findDevice(local net.IP) (string, error) {
	var all *pcapIf
	errbuf := make([]byte, pcapErrbufSize)
	r, _, _ := syscall.SyscallN(n.findAllDevs, uintptr(unsafe.Pointer(&all)), uintptr(unsafe.Pointer(&errbuf[0])))
	if int32(r) != 0 {
		return "", fmt.Errorf("pcap_findalldevs : %s", goString(errbuf))
	}
	if all == nil {
		return "", errors.New("Npcap ne voit aucune interface")
	}
	defer syscall.SyscallN(n.freeAllDevs, uintptr(unsafe.Pointer(all)))
	first := ""
	for d, i := all, 0; d != nil && i < 256; d, i = d.Next, i+1 {
		for a, j := d.Addresses, 0; a != nil && j < 64; a, j = a.Next, j+1 {
			if a.Addr == nil || a.Addr.Family != windows.AF_INET {
				continue
			}
			ip := net.IPv4(a.Addr.Addr[0], a.Addr.Addr[1], a.Addr.Addr[2], a.Addr.Addr[3])
			if ip.IsLoopback() || ip.IsUnspecified() {
				continue
			}
			name := cString(d.Name, 512)
			if local != nil && ip.Equal(local) {
				return name, nil
			}
			if first == "" {
				first = name
			}
		}
	}
	if local == nil && first != "" {
		return first, nil
	}
	return "", fmt.Errorf("aucune interface Npcap ne porte l'adresse %v", local)
}

// pcapHandle est une capture ouverte.
type pcapHandle struct {
	lib  *npcap
	ptr  uintptr
	hdr  *pcapPkthdr // renseignés par pcap_next_ex, mémoire de la DLL
	data *byte
}

// open ouvre l'interface avec un délai de lecture court, pour que la boucle
// de capture puisse vérifier régulièrement l'annulation.
func (n *npcap) open(device string, promisc bool) (*pcapHandle, error) {
	dev, err := syscall.BytePtrFromString(device)
	if err != nil {
		return nil, err
	}
	var mode uintptr
	if promisc {
		mode = 1
	}
	errbuf := make([]byte, pcapErrbufSize)
	const snaplen, timeoutMs = 2048, 400
	r, _, _ := syscall.SyscallN(n.openLive, uintptr(unsafe.Pointer(dev)), snaplen, mode, timeoutMs, uintptr(unsafe.Pointer(&errbuf[0])))
	if r == 0 {
		return nil, fmt.Errorf("pcap_open_live : %s", goString(errbuf))
	}
	return &pcapHandle{lib: n, ptr: r}, nil
}

func (h *pcapHandle) close() {
	if h.ptr != 0 {
		syscall.SyscallN(h.lib.closeHandle, h.ptr)
		h.ptr = 0
	}
}

func (h *pcapHandle) lastError(op string) error {
	r, _, _ := syscall.SyscallN(h.lib.getErr, h.ptr)
	return fmt.Errorf("%s : %s", op, cString(*(**byte)(unsafe.Pointer(&r)), pcapErrbufSize))
}

// setFilter compile et applique un filtre BPF.
func (h *pcapHandle) setFilter(expr string) error {
	cexpr, err := syscall.BytePtrFromString(expr)
	if err != nil {
		return err
	}
	prog := new(bpfProgram)
	compileMu.Lock()
	r, _, _ := syscall.SyscallN(h.lib.compile, h.ptr, uintptr(unsafe.Pointer(prog)), uintptr(unsafe.Pointer(cexpr)), 1, 0xffffffff)
	compileMu.Unlock()
	if int32(r) != 0 {
		return h.lastError("pcap_compile")
	}
	defer syscall.SyscallN(h.lib.freeCode, uintptr(unsafe.Pointer(prog)))
	r, _, _ = syscall.SyscallN(h.lib.setFilter, h.ptr, uintptr(unsafe.Pointer(prog)))
	if int32(r) != 0 {
		return h.lastError("pcap_setfilter")
	}
	return nil
}

// next lit la trame suivante. status : 1 = trame lue, 0 = délai écoulé,
// négatif = erreur ou interruption.
func (h *pcapHandle) next() (frame []byte, status int32) {
	r, _, _ := syscall.SyscallN(h.lib.nextEx, h.ptr, uintptr(unsafe.Pointer(&h.hdr)), uintptr(unsafe.Pointer(&h.data)))
	status = int32(r)
	if status < 1 {
		return nil, status
	}
	if h.hdr == nil || h.data == nil {
		return nil, 0
	}
	n := h.hdr.Caplen
	if n == 0 || n > 65535 {
		return nil, 0
	}
	// La mémoire appartient à Npcap et n'est valide que jusqu'à la lecture
	// suivante : on copie.
	frame = make([]byte, n)
	copy(frame, unsafe.Slice(h.data, n))
	return frame, 1
}

// captureFrames capte les trames de l'interface qui porte local et les passe
// à handle jusqu'à la fin de ctx.
//
// Tout ce qui touche le pilote — recherche de l'interface, ouverture, filtre,
// lecture — se fait dans une goroutine à part, qui ferme elle-même la
// capture : si le pilote ne rend pas la main, l'appelant n'attend pas plus de
// captureGrace après la fin de ctx.
func captureFrames(ctx context.Context, local net.IP, filter string, handle func(frame []byte)) error {
	if reason := adminOnlyBlocked(); reason != "" {
		return errors.New(reason)
	}
	lib, err := loadNpcap()
	if err != nil {
		return err
	}
	// pcap_breakloop ne doit jamais chevaucher pcap_close : l'un écrit dans la
	// structure que l'autre libère, et le plantage qui s'ensuit dans la DLL
	// emporte tout le programme. Le verrou les ordonne ; open vaut 0 tant que
	// la capture n'est pas ouverte et dès qu'elle est fermée.
	c := &capture{lib: lib}
	done := make(chan error, 1)
	go func() { done <- c.run(ctx, local, filter, handle) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		c.interrupt()
		select {
		case <-done:
		case <-time.After(captureGrace):
		}
		return nil
	}
}

// captureGrace : attente de la goroutine de capture après la fin du contexte.
const captureGrace = 2 * time.Second

// capture est une écoute en cours.
type capture struct {
	lib  *npcap
	mu   sync.Mutex
	open uintptr // pcap_t ouvert, sous mu
}

// interrupt fait rendre la main à la lecture en cours, s'il y en a une.
func (c *capture) interrupt() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open != 0 && c.lib.breakLoop != 0 {
		syscall.SyscallN(c.lib.breakLoop, c.open)
	}
}

func (c *capture) run(ctx context.Context, local net.IP, filter string, handle func(frame []byte)) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("erreur interne : %v", rec)
		}
	}()
	dev, err := c.lib.findDevice(local)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return nil
	}
	// Le mode promiscuité est nécessaire pour recevoir les trames LLDP/CDP
	// (adresses de groupe) ; certaines cartes Wi-Fi le refusent.
	h, err := c.lib.open(dev, true)
	if err != nil {
		if h, err = c.lib.open(dev, false); err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.open = h.ptr
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.open = 0
		h.close()
		c.mu.Unlock()
	}()
	r, _, _ := syscall.SyscallN(c.lib.datalink, h.ptr)
	if int32(r) != dltEN10MB {
		return fmt.Errorf("type de lien %d non pris en charge (Ethernet attendu)", int32(r))
	}
	if filter != "" {
		if err := h.setFilter(filter); err != nil {
			return err
		}
	}
	noteCapture(nil) // la carte est ouverte : l'écoute fonctionne
	for ctx.Err() == nil {
		frame, status := h.next()
		switch {
		case status == 1 && frame != nil:
			if ctx.Err() == nil {
				handle(frame)
			}
		case status == -2: // pcap_breakloop
			return nil
		case status < 0:
			return h.lastError("pcap_next_ex")
		}
	}
	return nil
}

// adminOnlyBlocked rend une explication quand Npcap a été installé avec
// l'option « réservé aux administrateurs » et que Lanterne ne l'est pas.
// Ouvrir une carte lancerait alors NpcapHelper par une invite UAC que rien
// n'annonce, et bloquerait le scan jusqu'à la réponse : on n'essaie pas.
func adminOnlyBlocked() string {
	return adminOnlyReason(npcapAdminOnly(), windows.GetCurrentProcessToken().IsElevated())
}

func adminOnlyReason(adminOnly, elevated bool) string {
	if !adminOnly || elevated {
		return ""
	}
	return "Npcap est réservé aux administrateurs (option choisie à son installation) : lancez Lanterne en tant qu'administrateur pour écouter LLDP, CDP et ARP"
}

// npcapAdminOnly lit l'option dans le registre : dans les paramètres du
// pilote, où Packet.dll la lit, et dans la clé de l'installeur (programme
// 32 bits, d'où la vue 32 bits du registre).
func npcapAdminOnly() bool {
	keys := []struct {
		path string
		view uint32
	}{
		{`SYSTEM\CurrentControlSet\Services\npcap\Parameters`, 0},
		{`SOFTWARE\Npcap`, winreg.WOW64_32KEY},
		{`SOFTWARE\Npcap`, winreg.WOW64_64KEY},
	}
	for _, key := range keys {
		k, err := winreg.OpenKey(winreg.LOCAL_MACHINE, key.path, winreg.QUERY_VALUE|key.view)
		if err != nil {
			continue
		}
		v, _, err := k.GetIntegerValue("AdminOnly")
		k.Close()
		if err == nil && v == 1 {
			return true
		}
	}
	return false
}
