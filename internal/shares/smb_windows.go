//go:build windows

package shares

import (
	"context"
	"fmt"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/altzone/lanterne/internal/model"
)

// sessionSupported : sous Windows, la session de l'utilisateur en cours sert
// à interroger les serveurs (authentification intégrée).
const sessionSupported = true

var (
	netapi32             = windows.NewLazySystemDLL("netapi32.dll")
	procNetShareEnum     = netapi32.NewProc("NetShareEnum")
	procNetAPIBufferFree = netapi32.NewProc("NetApiBufferFree")
)

// shareInfo1 reproduit la structure SHARE_INFO_1 de l'API Windows.
type shareInfo1 struct {
	netname *uint16
	stype   uint32
	remark  *uint16
}

const (
	maxPreferredLength = 0xFFFFFFFF
	// netEnumRounds borne les reprises quand le serveur répond par morceaux.
	netEnumRounds = 16
)

// sessionState porte le résultat d'une énumération menée dans une goroutine
// qui peut être abandonnée : les appels Windows ne s'interrompent pas.
type sessionState struct {
	mu     sync.Mutex
	shares []model.Share
	err    error
	stop   bool
}

// sessionShares liste les partages de \\host avec la session Windows en cours
// (NetShareEnum niveau 1) puis, si demandé, teste la lecture de la racine de
// chaque partage disque. L'énumération dispose de timeout, les tests du reste
// du contexte ; passé ces délais, la goroutine est abandonnée.
func sessionShares(ctx context.Context, host string, testAccess bool, timeout time.Duration) ([]model.Share, string, error) {
	st := &sessionState{}
	enumerated := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		list, err := netShareEnumWindows(host)
		st.mu.Lock()
		st.shares, st.err = finishShares(list), err
		st.mu.Unlock()
		close(enumerated)
		if err == nil && testAccess {
			st.testAccess(host)
		}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-enumerated:
	case <-timer.C:
		st.abandon()
		return nil, "", &codeError{code: smbErrTimeout}
	case <-ctx.Done():
		st.abandon()
		return nil, "", &codeError{code: smbErrTimeout}
	}

	select {
	case <-done:
	case <-ctx.Done():
	}
	st.abandon()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.err != nil {
		return nil, "", st.err
	}
	return append([]model.Share(nil), st.shares...), currentUser(), nil
}

var (
	currentUserOnce sync.Once
	currentUserName string
)

// currentUser donne le compte de la session en cours, « DOMAINE\nom ». La
// réponse vient du système local, sans interroger d'annuaire.
func currentUser() string {
	currentUserOnce.Do(func() {
		buf := make([]uint16, 512)
		n := uint32(len(buf))
		if err := windows.GetUserNameEx(windows.NameSamCompatible, &buf[0], &n); err == nil {
			currentUserName = cleanText(windows.UTF16ToString(buf), maxNameLen)
		}
	})
	return currentUserName
}

var (
	domainJoinedOnce sync.Once
	domainJoinedYes  bool
)

// domainJoined indique si ce poste est membre d'un domaine : un compte sans
// domaine saisi dans les réglages y est alors complété par celui du poste, et
// ses échecs se comptent sur le contrôleur. La réponse vient du système
// local, sans interroger d'annuaire.
func domainJoined() bool {
	domainJoinedOnce.Do(func() {
		var name *uint16
		var status uint32
		if err := windows.NetGetJoinInformation(nil, &name, &status); err != nil {
			return
		}
		if name != nil {
			windows.NetApiBufferFree((*byte)(unsafe.Pointer(name)))
		}
		domainJoinedYes = status == windows.NetSetupDomainName
	})
	return domainJoinedYes
}

// abandon demande à la goroutine de s'arrêter dès que l'appel en cours rend
// la main.
func (st *sessionState) abandon() {
	st.mu.Lock()
	st.stop = true
	st.mu.Unlock()
}

// testAccess teste un à un les partages disque, tant que l'appelant attend.
func (st *sessionState) testAccess(host string) {
	tested := 0
	for i := 0; ; i++ {
		st.mu.Lock()
		if st.stop || i >= len(st.shares) {
			st.mu.Unlock()
			return
		}
		s := st.shares[i]
		st.mu.Unlock()
		if s.Kind != model.ShareKindDisk {
			continue
		}
		if tested >= maxAccessTests {
			return
		}
		tested++
		access := accessWindows(host, s.Name)
		st.mu.Lock()
		st.shares[i].Access = access
		st.mu.Unlock()
	}
}

// netShareEnumWindows appelle NetShareEnum (niveau 1) et libère chaque tampon
// rendu par le système.
func netShareEnumWindows(host string) ([]model.Share, error) {
	server, err := windows.UTF16PtrFromString(`\\` + host)
	if err != nil {
		return nil, &codeError{code: smbErrOther, detail: "invalid server name"}
	}
	var list []model.Share
	var resume uint32
	for round := 0; round < netEnumRounds; round++ {
		var buf *byte
		var read, total uint32
		status, _, _ := procNetShareEnum.Call(
			uintptr(unsafe.Pointer(server)),
			1,
			uintptr(unsafe.Pointer(&buf)),
			maxPreferredLength,
			uintptr(unsafe.Pointer(&read)),
			uintptr(unsafe.Pointer(&total)),
			uintptr(unsafe.Pointer(&resume)),
		)
		if buf != nil {
			if status == 0 || windows.Errno(status) == windows.ERROR_MORE_DATA {
				for _, e := range unsafe.Slice((*shareInfo1)(unsafe.Pointer(buf)), read) {
					if len(list) >= rpcMaxEntries {
						break
					}
					list = append(list, typedShare(windows.UTF16PtrToString(e.netname), e.stype, windows.UTF16PtrToString(e.remark)))
				}
			}
			procNetAPIBufferFree.Call(uintptr(unsafe.Pointer(buf)))
		}
		switch windows.Errno(status) {
		case 0:
			return list, nil
		case windows.ERROR_MORE_DATA:
			if read == 0 || len(list) >= rpcMaxEntries {
				return list, nil
			}
			continue
		}
		return nil, winError(windows.Errno(status))
	}
	return list, nil
}

// winError classe un code d'erreur Windows.
func winError(code windows.Errno) error {
	switch code {
	case windows.ERROR_ACCESS_DENIED, windows.ERROR_NETWORK_ACCESS_DENIED:
		return &codeError{code: smbErrAccessDenied}
	case windows.ERROR_LOGON_FAILURE, windows.ERROR_INVALID_PASSWORD,
		windows.ERROR_ACCOUNT_RESTRICTION, windows.ERROR_INVALID_LOGON_HOURS,
		windows.ERROR_INVALID_WORKSTATION, windows.ERROR_PASSWORD_EXPIRED,
		windows.ERROR_ACCOUNT_DISABLED, windows.ERROR_ACCOUNT_LOCKED_OUT,
		windows.ERROR_PASSWORD_MUST_CHANGE, windows.ERROR_NO_LOGON_SERVERS:
		return &codeError{code: smbErrLogonFailure}
	case windows.ERROR_SEM_TIMEOUT, windows.WAIT_TIMEOUT:
		return &codeError{code: smbErrTimeout}
	}
	return &codeError{code: smbErrOther, detail: fmt.Sprintf("win32 %d", uint32(code))}
}

// accessWindows lit la première entrée de la racine de \\host\share par
// l'API de fichiers Windows. Lecture seule.
func accessWindows(host, share string) string {
	if !mountable(share) {
		return ""
	}
	pattern, err := windows.UTF16PtrFromString(`\\` + host + `\` + share + `\*`)
	if err != nil {
		return ""
	}
	var data windows.Win32finddata
	h, err := windows.FindFirstFile(pattern, &data)
	if err == nil {
		windows.FindClose(h)
		return model.ShareAccessRead
	}
	switch err {
	case windows.ERROR_FILE_NOT_FOUND, windows.ERROR_NO_MORE_FILES:
		// Racine vide : elle se laisse lister.
		return model.ShareAccessRead
	case windows.ERROR_ACCESS_DENIED, windows.ERROR_NETWORK_ACCESS_DENIED,
		windows.ERROR_LOGON_FAILURE, windows.ERROR_INVALID_PASSWORD,
		windows.ERROR_ACCOUNT_RESTRICTION, windows.ERROR_ACCOUNT_DISABLED:
		return model.ShareAccessDenied
	}
	return ""
}
