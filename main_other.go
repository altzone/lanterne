//go:build !windows

package main

import (
	"fmt"
	"os"
)

// Lanterne est une application Windows. Sur les autres systèmes, seul le
// serveur de développement est disponible.
func main() {
	fmt.Fprintln(os.Stderr, "Lanterne est une application Windows. Pour le développement : go run ./cmd/lanterne-dev")
	os.Exit(1)
}
