package main

import (
	"fmt"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/cli"
	"os"
)

func main() {
	if err := cli.Run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "firewall:", err)
		os.Exit(1)
	}
}
