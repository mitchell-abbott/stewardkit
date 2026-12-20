//go:build !race

package testutil

// RaceEnabled reports whether the binary was compiled with Go's race detector (-race).
const RaceEnabled = false
