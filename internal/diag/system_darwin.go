//go:build darwin

package diag

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// systemInfo nomme la version de macOS (« macOS 15.2 (24C101) »).
func systemInfo() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ver, err := exec.CommandContext(ctx, "/usr/bin/sw_vers", "-productVersion").Output()
	if err != nil {
		return "macOS"
	}
	s := "macOS " + strings.TrimSpace(string(ver))
	if build, err := exec.CommandContext(ctx, "/usr/bin/sw_vers", "-buildVersion").Output(); err == nil {
		s += " (" + strings.TrimSpace(string(build)) + ")"
	}
	return s
}
