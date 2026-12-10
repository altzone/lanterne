//go:build darwin && cgo

package secret

// Les essais ont leur propre entrée dans le trousseau : celle de
// l'application n'est jamais créée par un binaire de test.
func init() { keyAccount = "secrets-essais" }
