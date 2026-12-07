//go:build !windows

package secret

import "errors"

const available = false

var errUnsupported = errors.New("secret: chiffrement indisponible sur ce système")

func protect([]byte) ([]byte, error)   { return nil, errUnsupported }
func unprotect([]byte) ([]byte, error) { return nil, errUnsupported }
