// Command golang is a sealed-tier fixture: a module that needs golang.org/x/text and carries no
// vendor directory, so the module is nowhere on the machine and only the proxy could supply it.
package main

import (
	"fmt"
	"os"

	"golang.org/x/text/language"
)

func main() {
	tag, err := language.Parse(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(tag)
}
