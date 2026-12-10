//go:build !windows && !linux && !darwin

package netinfo

func kindOf(string) string { return "other" }

func describe(string) string { return "" }

func defaultGateways() (map[string]string, string) { return map[string]string{}, "" }
