//go:build darwin && cgo

package secret

/*
#cgo CFLAGS: -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
#include <string.h>
#include <Security/Security.h>

static OSStatus lt_find(const char *svc, const char *acc, void **data, UInt32 *len) {
	return SecKeychainFindGenericPassword(NULL, (UInt32)strlen(svc), svc, (UInt32)strlen(acc), acc, len, data, NULL);
}

static OSStatus lt_add(const char *svc, const char *acc, const void *data, UInt32 len) {
	return SecKeychainAddGenericPassword(NULL, (UInt32)strlen(svc), svc, (UInt32)strlen(acc), acc, len, data, NULL);
}

static void lt_free(void *data) {
	SecKeychainItemFreeContent(NULL, data);
}
*/
import "C"

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"sync"
	"unsafe"
)

// Sous macOS, les secrets sont chiffrés (AES-256-GCM) par une clé tirée au
// hasard au premier usage et gardée dans le trousseau de l'utilisateur :
// le fichier de réglages seul ne permet pas de les relire.
//
// LANTERNE_NO_KEYCHAIN écarte le trousseau (tests de l'intégration
// continue, où aucune fenêtre ne peut demander l'accord de l'utilisateur).
var available = os.Getenv("LANTERNE_NO_KEYCHAIN") == ""

const prefix = "keychain:"

var (
	keyService = "Lanterne"
	keyAccount = "secrets"

	keyMu sync.Mutex
	key   []byte
)

const (
	errSecItemNotFound  = -25300
	errSecDuplicateItem = -25299
)

func keychainError(st C.OSStatus) error {
	switch st {
	case -128:
		return errors.New("accès au trousseau refusé par l'utilisateur")
	case -25293, -25308:
		return errors.New("trousseau verrouillé ou inaccessible dans cette session")
	}
	return fmt.Errorf("trousseau : erreur %d", int(st))
}

// readKey lit la clé dans le trousseau ; (nil, nil) si elle n'existe pas.
func readKey() ([]byte, error) {
	svc, acc := C.CString(keyService), C.CString(keyAccount)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acc))
	var data unsafe.Pointer
	var n C.UInt32
	st := C.lt_find(svc, acc, &data, &n)
	if st == errSecItemNotFound {
		return nil, nil
	}
	if st != 0 {
		return nil, keychainError(st)
	}
	defer C.lt_free(data)
	k := C.GoBytes(data, C.int(n))
	if len(k) != 32 {
		return nil, errors.New("clé du trousseau invalide")
	}
	return k, nil
}

func addKey(k []byte) error {
	svc, acc := C.CString(keyService), C.CString(keyAccount)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acc))
	buf := C.CBytes(k)
	defer C.free(buf)
	if st := C.lt_add(svc, acc, buf, C.UInt32(len(k))); st != 0 {
		if st == errSecDuplicateItem {
			return errDuplicate
		}
		return keychainError(st)
	}
	return nil
}

var errDuplicate = errors.New("clé déjà présente")

// masterKey rend la clé, créée au premier usage.
func masterKey() ([]byte, error) {
	keyMu.Lock()
	defer keyMu.Unlock()
	if key != nil {
		return key, nil
	}
	k, err := readKey()
	if err != nil {
		return nil, err
	}
	if k == nil {
		k = make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			return nil, err
		}
		if err := addKey(k); errors.Is(err, errDuplicate) {
			// Une autre instance vient de la créer.
			if k, err = readKey(); err != nil || k == nil {
				return nil, errors.New("clé du trousseau introuvable")
			}
		} else if err != nil {
			return nil, err
		}
	}
	key = k
	return k, nil
}

func aead() (cipher.AEAD, error) {
	k, err := masterKey()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func protect(plain []byte) ([]byte, error) {
	g, err := aead()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return g.Seal(nonce, nonce, plain, []byte(prefix)), nil
}

func unprotect(sealed []byte) ([]byte, error) {
	g, err := aead()
	if err != nil {
		return nil, err
	}
	if len(sealed) < g.NonceSize()+g.Overhead() {
		return nil, errors.New("forme chiffrée tronquée")
	}
	return g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], []byte(prefix))
}
