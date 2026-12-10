//go:build !windows && !(darwin && cgo)

package secret

import "errors"

const available = false

const prefix = "dpapi:"

var errUnsupported = errors.New("secret: chiffrement indisponible sur ce système")

func protect([]byte) ([]byte, error)   { return nil, errUnsupported }
func unprotect([]byte) ([]byte, error) { return nil, errUnsupported }
