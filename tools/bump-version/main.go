// Command bump-version performs strict SemVer bumping, consistency checking, and
// changelog release-notes extraction across StewardKit's 7 managed Go-era files.
package main

import "os"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
