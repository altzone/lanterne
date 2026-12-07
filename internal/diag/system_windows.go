//go:build windows

package diag

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/altzone/lanterne/internal/winpkg"
)

// Identifiant du moteur WebView2 dans le registre d'Edge Update.
const webview2Client = `{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`

// Types de machine rendus par IsWow64Process2.
const (
	machineAMD64 = 0x8664
	machineARM64 = 0xAA64
)

func systemInfo() string {
	v := windows.RtlGetVersion()
	name := "Windows 10"
	if v.MajorVersion == 10 && v.BuildNumber >= 22000 {
		name = "Windows 11"
	} else if v.MajorVersion != 10 {
		name = fmt.Sprintf("Windows %d.%d", v.MajorVersion, v.MinorVersion)
	}
	parts := []string{fmt.Sprintf("%s (build %d)", name, v.BuildNumber)}

	// Processeur réel : un exécutable x64 tourne aussi, émulé, sur ARM64.
	var process, native uint16
	if err := windows.IsWow64Process2(windows.CurrentProcess(), &process, &native); err == nil {
		switch native {
		case machineARM64:
			parts = append(parts, "processeur ARM64")
		case machineAMD64:
			parts = append(parts, "processeur x64")
		default:
			parts = append(parts, fmt.Sprintf("processeur 0x%04X", native))
		}
	}

	if wv := webview2Version(); wv != "" {
		parts = append(parts, "WebView2 "+wv)
	} else {
		parts = append(parts, "WebView2 non trouvé dans le registre")
	}

	if windows.GetCurrentProcessToken().IsElevated() {
		parts = append(parts, "droits administrateur")
	} else {
		parts = append(parts, "droits standard")
	}
	if fam := winpkg.FamilyName(); fam != "" {
		parts = append(parts, "paquet "+fam)
	}
	return strings.Join(parts, " ; ")
}

func webview2Version() string {
	keys := []struct {
		root registry.Key
		path string
	}{
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\` + webview2Client},
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\EdgeUpdate\Clients\` + webview2Client},
		{registry.CURRENT_USER, `Software\Microsoft\EdgeUpdate\Clients\` + webview2Client},
	}
	for _, k := range keys {
		key, err := registry.OpenKey(k.root, k.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		v, _, err := key.GetStringValue("pv")
		key.Close()
		if err == nil && v != "" && v != "0.0.0.0" {
			return v
		}
	}
	return ""
}
