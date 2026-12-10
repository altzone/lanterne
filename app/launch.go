package app

import (
	"net"
	"net/netip"
	"net/url"
	"runtime"
	"strconv"
)

// onMac : sous macOS, les programmes externes ne sont pas lancés
// directement. Lanterne confie une adresse (rdp://, smb://, ssh://) à
// « open », qui l'ouvre dans l'application que le Mac associe à son schéma :
// Windows App, le Finder, le Terminal. Une variable, pour que les essais
// couvrent les deux systèmes.
var onMac = runtime.GOOS == "darwin"

// urlHost écrit une adresse IP pour une URL (IPv6 entre crochets).
func urlHost(a netip.Addr) string {
	a = a.Unmap()
	if a.Is6() {
		return "[" + a.String() + "]"
	}
	return a.String()
}

// rdpURL : schéma rdp:// de Windows App (anciennement Microsoft Remote
// Desktop) sur Mac.
func rdpURL(a netip.Addr) string {
	return "rdp://full%20address=s:" + urlHost(a) + ":3389"
}

// smbURL : le Finder monte le partage et demande lui-même l'identifiant.
func smbURL(a netip.Addr, share string) string {
	return (&url.URL{Scheme: "smb", Host: urlHost(a), Path: "/" + share}).String()
}

// sshURL : le Terminal ouvre une session SSH à partir d'une adresse ssh://.
func sshURL(user, host string, port int) string {
	u := &url.URL{Scheme: "ssh", Host: host}
	if ip, err := netip.ParseAddr(host); err == nil {
		u.Host = urlHost(ip)
	}
	if port != 0 && port != 22 {
		u.Host = net.JoinHostPort(host, strconv.Itoa(port))
	}
	if user != "" {
		u.User = url.User(user)
	}
	return u.String()
}
