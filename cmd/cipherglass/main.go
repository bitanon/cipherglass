// Command cipherglass finds the cryptography in a codebase and shows what a
// quantum computer could break.
package main

import (
	"os"

	"github.com/bitanon/cipherglass/internal/cli"
)

func main() {
	st, err := os.Stdout.Stat()
	color := err == nil && st.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == ""
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr, color))
}
