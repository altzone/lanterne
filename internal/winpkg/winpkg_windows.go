//go:build windows

package winpkg

import (
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32       = windows.NewLazySystemDLL("kernel32.dll")
	procFamilyName = kernel32.NewProc("GetCurrentPackageFamilyName")
	procAppID      = kernel32.NewProc("GetCurrentApplicationUserModelId")

	once          sync.Once
	family, appID string
)

// query appelle une des fonctions « GetCurrent… » du modèle d'application :
// elles remplissent un tampon et rendent une erreur quand le processus n'a
// pas d'identité de paquet, ce qui est le cas de l'exécutable distribué seul.
func query(proc *windows.LazyProc) string {
	if proc.Find() != nil {
		return ""
	}
	buf := make([]uint16, 512)
	n := uint32(len(buf))
	ret, _, _ := proc.Call(uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&buf[0])))
	if uint32(ret) != 0 || n == 0 || int(n) > len(buf) {
		return ""
	}
	return syscall.UTF16ToString(buf[:n])
}

func load() {
	once.Do(func() {
		family = query(procFamilyName)
		if family != "" {
			appID = query(procAppID)
		}
	})
}

// FamilyName rend le nom de famille du paquet (« Editeur.Lanterne_abc123 »),
// ou une chaîne vide quand Lanterne n'est pas installé sous forme de paquet.
func FamilyName() string {
	load()
	return family
}

// AppID rend l'identifiant sous lequel Windows connaît l'application du
// paquet (« <famille>!Lanterne ») : c'est lui qu'il faut présenter pour
// émettre une notification. Vide hors paquet.
func AppID() string {
	load()
	return appID
}
