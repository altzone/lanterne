//go:build !windows

package winpkg

// FamilyName : il n'y a de paquet que sous Windows.
func FamilyName() string { return "" }

// AppID : il n'y a de paquet que sous Windows.
func AppID() string { return "" }
