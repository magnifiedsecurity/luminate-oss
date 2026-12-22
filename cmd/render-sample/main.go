// Command render-sample writes synthetic detector input to stdout.
package main

import (
	"fmt"
	"os"

	"luminate/internal/testfixtures"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: render-sample <fixture.txt>")
		os.Exit(2)
	}
	sample, err := testfixtures.Read(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Print(sample)
}
