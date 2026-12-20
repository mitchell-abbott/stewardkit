// Command check-docs-parity verifies deterministic documentation-vs-code parity
// across StewardKit's compiled CLI commands, config schema, harness/blueprint
// registries, PR target-branch rules, and legacy packaging drift guardrails.
package main

import "os"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
