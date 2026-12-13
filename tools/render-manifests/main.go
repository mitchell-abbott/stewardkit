// Command render-manifests verifies built Go release archives and renders
// deterministic checksums.txt, Homebrew Ruby formula, and Winget 1.6.0 manifests.
package main

import "os"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
