//go:build !windows && !darwin

package diag

import "runtime"

func systemInfo() string { return runtime.GOOS + " (développement)" }
