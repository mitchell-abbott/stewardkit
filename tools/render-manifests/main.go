// Command render-manifests verifies built Go release archives and renders
// deterministic checksums.txt and Homebrew Ruby formula.
package main

import "os"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
