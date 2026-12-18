// Package version provides the build-time version metadata for stewardkit.
package version

// Version is the semantic version of stewardkit, overrideable at link time via:
//
//	-ldflags "-X github.com/mitchell-abbott/stewardkit/internal/version.Version=1.0.0"
var Version = "1.2.1"

// Formatted returns the canonical CLI version banner.
func Formatted() string {
	return "stewardkit " + Version
}
