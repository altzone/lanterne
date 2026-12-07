//go:build windows

package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Capture via Npcap, chargé dynamiquement (wpcap.dll) et seulement quand une
// écoute de niveau 2 est demandée : aucune dépendance au démarrage, aucun
// CGO. Si Npcap est absent ou incomplet, on le signale sans rien casser.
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
	var lastErr error = errors.New("Npcap n'est pas installé")
	// Npcap installe sa DLL dans System32\Npcap, et aussi dans System32 en
	// mode « compatible WinPcap ». Chemins absolus uniquement, pour ne jamais
	// charger une DLL posée ailleurs.
	for _, path := range []string{sysDir + `\Npcap\wpcap.dll`, sysDir + `\wpcap.dll`} {
		h, err := windows.LoadLibraryEx(path, 0, windows.LOAD_WITH_ALTERED_SEARCH_PATH)
		if err != nil {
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
	if lib.version != "" {
		return true, lib.version
	}
	return true, "Npcap"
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

// captureFrames capte les trames de l'interface de la session et les passe à
// handle jusqu'à la fin de ctx.
func captureFrames(ctx context.Context, s *session, filter string, handle func(frame []byte)) error {
	lib, err := loadNpcap()
	if err != nil {
		return err
	}
	dev, err := lib.findDevice(s.opts.LocalIP)
	if err != nil {
		return err
	}
	// Le mode promiscuité est nécessaire pour recevoir les trames LLDP/CDP
	// (adresses de groupe) ; certaines cartes Wi-Fi le refusent.
	h, err := lib.open(dev, true)
	if err != nil {
		if h, err = lib.open(dev, false); err != nil {
			return err
		}
	}
	r, _, _ := syscall.SyscallN(lib.datalink, h.ptr)
	if int32(r) != dltEN10MB {
		h.close()
		return fmt.Errorf("type de lien %d non pris en charge (Ethernet attendu)", int32(r))
	}
	if filter != "" {
		if err := h.setFilter(filter); err != nil {
			h.close()
			return err
		}
	}

	// La boucle tourne dans sa propre goroutine et ferme elle-même la
	// capture : si le pilote ne rend pas la main, la découverte ne reste pas
	// bloquée pour autant.
	// pcap_breakloop ne doit jamais chevaucher pcap_close : l'un écrit dans la
	// structure que l'autre libère, et le plantage qui s'ensuit dans la DLL
	// emporte tout le programme. Le verrou les ordonne ; closed interdit
	// d'interrompre une capture déjà fermée.
	var mu sync.Mutex
	closed := false
	ptr := h.ptr
	done := make(chan error, 1)
	go func() {
		defer func() {
			mu.Lock()
			closed = true
			h.close()
			mu.Unlock()
		}()
		defer func() {
			if rec := recover(); rec != nil {
				done <- fmt.Errorf("erreur interne : %v", rec)
			}
		}()
		for ctx.Err() == nil {
			frame, status := h.next()
			switch {
			case status == 1 && frame != nil:
				if ctx.Err() == nil {
					handle(frame)
				}
			case status == -2: // pcap_breakloop
				done <- nil
				return
			case status < 0:
				done <- h.lastError("pcap_next_ex")
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		mu.Lock()
		if !closed && lib.breakLoop != 0 {
			syscall.SyscallN(lib.breakLoop, ptr)
		}
		mu.Unlock()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		return nil
	}
}
