//go:build !windows

package diag

import "runtime"

func systemInfo() string { return runtime.GOOS + " (développement)" }
