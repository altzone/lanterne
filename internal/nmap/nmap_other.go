//go:build !windows

package nmap

import "os/exec"

// hideWindow est sans objet hors de Windows.
func hideWindow(*exec.Cmd) {}
