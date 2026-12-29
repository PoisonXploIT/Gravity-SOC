//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "Los avisos de escritorio son para Windows. En Linux usa GRAVITY_WEBHOOK_URL en el servidor.")
	os.Exit(1)
}
