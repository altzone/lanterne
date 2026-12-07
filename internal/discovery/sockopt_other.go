//go:build !windows && !linux && !darwin && !freebsd && !netbsd && !openbsd

package discovery

import "syscall"

// reuseControl : pas de partage de port sur cette plateforme.
func reuseControl(network, address string, c syscall.RawConn) error { return nil }
