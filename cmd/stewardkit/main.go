package main

import (
	"os"

	"github.com/mitchell-abbott/stewardkit/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
