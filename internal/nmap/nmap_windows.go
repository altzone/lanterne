//go:build windows

package nmap

import (
	"os/exec"
	"syscall"
)

// createNoWindow : le processus console est créé sans fenêtre.
const createNoWindow = 0x08000000

// hideWindow évite qu'une console noire apparaisse à chaque lancement de
// Nmap depuis l'application graphique.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}
