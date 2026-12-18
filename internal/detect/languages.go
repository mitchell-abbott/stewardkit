package detect

import (
	"slices"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

// UnsupportedTestFileRE matches recognized test-file conventions for languages
// not yet in the 27-language adapter registry (delegating to testparsers).
var UnsupportedTestFileRE = testparsers.UnsupportedTestFileRe

// SupportedLanguageNames returns the canonical 27 supported test language names in registry order.
func SupportedLanguageNames() []string {
	return testparsers.SupportedLanguageNames()
}

// CompanionFormatNames is the canonical ordered list of all 9 companion format names.
var CompanionFormatNames = slices.Clone(perfspecs.CompanionFormatNames)

// CompanionFormatNamesForPath returns canonical companion format names matching relPath.
func CompanionFormatNamesForPath(relPath string) []string {
	return perfspecs.CompanionFormatNamesForPath(relPath)
}

// matchLanguageInRoot returns the first canonical language matching the file at
// relPosix inside repoRoot, delegating path rules to testparsers.AllLanguageAdapters
// and bounding content probes (Rust, Zig) via fsutil.ReadRegularUTF8InRoot(MaxDetectReadBytes).
func matchLanguageInRoot(repoRoot, relPosix, name string) string {
	var (
		readAttempted bool
		content       string
		readErr       error
	)
	for i := range testparsers.AllLanguageAdapters {
		a := &testparsers.AllLanguageAdapters[i]
		if a.MatchesPathOnly != nil {
			matched, needsContent := a.MatchesPathOnly(name, relPosix)
			if matched {
				return a.Name
			}
			if !needsContent || a.MatchesContent == nil {
				continue
			}
			if !readAttempted {
				content, readErr = fsutil.ReadRegularUTF8InRoot(repoRoot, relPosix, MaxDetectReadBytes)
				readAttempted = true
			}
			if readErr == nil && a.MatchesContent(content) {
				return a.Name
			}
			continue
		}
		if a.MatchesFile != nil && a.MatchesFile(name, relPosix) {
			return a.Name
		}
	}
	return ""
}

// isRustTestFileInRoot classifies a contained regular .rs file as a Rust test file
// by filename, tests/ path, or bounded O_NOFOLLOW UTF-8 attribute scan.
func isRustTestFileInRoot(repoRoot, relPosix, fname string) bool {
	return matchLanguageInRoot(repoRoot, relPosix, fname) == "Rust"
}

// isZigTestFileInRoot classifies a contained regular .zig file as a Zig test file
// by filename, test(s)/ path, or bounded O_NOFOLLOW UTF-8 `test` block scan.
func isZigTestFileInRoot(repoRoot, relPosix, fname string) bool {
	return matchLanguageInRoot(repoRoot, relPosix, fname) == "Zig"
}
