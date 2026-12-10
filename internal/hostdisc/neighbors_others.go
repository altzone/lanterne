//go:build !windows && !linux && !darwin

package hostdisc

// Neighbors : table de voisinage non lue sur ce système.
func Neighbors() []Neighbor { return nil }
