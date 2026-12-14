package testparity

import (
	"regexp"
	"sort"
	"strings"
)

var (
	// Linear-time RE2 pattern stripping full ANSI/C1 escape sequences
	// (CSI, OSC, DCS/SOS/PM/APC, 2-byte ESC, and bare ESC) before control
	// character sanitization, matching internal/cli terminal sanitization.
	stubAnsiEscapeRE = regexp.MustCompile(
		`(?:\x1b\[[0-?]*[ -/]*[@-~]` +
			`|\x{009b}[0-?]*[ -/]*[@-~]` +
			`|\x1b\][^\x07\x1b\x{009c}]*(?:\x07|\x1b\\|\x{009c})?` +
			`|\x{009d}[^\x07\x1b\x{009c}]*(?:\x07|\x1b\\|\x{009c})?` +
			`|(?:\x1b[PX^_]|[\x{0090}\x{0098}\x{009e}\x{009f}])[^\x1b\x{009c}]*(?:\x1b\\|\x{009c})?` +
			`|\x1b[@-Z\\-_]` +
			`|\x1b)`,
	)
	stubLineBreakRE      = regexp.MustCompile(`[\r\n\v\f\x1c-\x1e\x{0085}\x{2028}\x{2029}]+`)
	stubDisallowedCtrlRE = regexp.MustCompile(`[\x00-\x08\x0e-\x1b\x1f\x7f-\x{0084}\x{0086}-\x{009f}\x{061c}\x{200e}\x{200f}\x{202a}-\x{202e}\x{2066}-\x{2069}]+`)
	simpleStubIdentRE    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:-]*$`)
	dynamicMissingRE     = regexp.MustCompile(`^<dynamic test registration(?:\s+#\d+)?>$`)
)

// GroupMissingTestsByFile groups report.Missing by relative file path,
// preserving exact source-file test order for discovered tests.
func GroupMissingTestsByFile(report *TestParityReport) map[string][]string {
	rawByFile := make(map[string][]string)
	for _, item := range report.Missing {
		relFile, name, ok := strings.Cut(item, "::")
		if !ok {
			continue
		}
		rawByFile[relFile] = append(rawByFile[relFile], name)
	}

	files := make([]string, 0, len(rawByFile))
	for f := range rawByFile {
		files = append(files, f)
	}
	sort.Strings(files)

	grouped := make(map[string][]string, len(files))
	for _, relFile := range files {
		missingNames := rawByFile[relFile]
		sourceOrder := report.DiscoveredByFile[relFile]
		if len(sourceOrder) > 0 {
			missingCounts := make(map[string]int, len(missingNames))
			for _, name := range missingNames {
				missingCounts[name]++
			}
			ordered := make([]string, 0, len(missingNames))
			for _, srcName := range sourceOrder {
				if missingCounts[srcName] > 0 {
					ordered = append(ordered, srcName)
					missingCounts[srcName]--
				}
			}
			for _, name := range missingNames {
				if missingCounts[name] > 0 {
					ordered = append(ordered, name)
					missingCounts[name]--
				}
			}
			grouped[relFile] = ordered
		} else {
			copied := make([]string, len(missingNames))
			copy(copied, missingNames)
			grouped[relFile] = copied
		}
	}
	return grouped
}

func sanitizeStubText(text string) string {
	cleaned := stubAnsiEscapeRE.ReplaceAllString(text, "")
	cleaned = stubLineBreakRE.ReplaceAllString(cleaned, " ")
	return stubDisallowedCtrlRE.ReplaceAllString(cleaned, "")
}

func formatStubBullet(name string) string {
	if dynamicMissingRE.MatchString(name) {
		return "- dynamic test registration: Describe behavior protected."
	}
	safeName := sanitizeStubText(name)
	if simpleStubIdentRE.MatchString(safeName) && !strings.Contains(safeName, "::") {
		return "- `" + safeName + "`: Describe behavior protected."
	}
	escaped := strings.ReplaceAll(safeName, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	if strings.ContainsRune(escaped, '`') {
		return `- "` + escaped + `": Describe behavior protected.`
	}
	return "- `\"" + escaped + "\"`: Describe behavior protected."
}

// RenderMissingTestStubsFromGroups renders ready-to-paste docs/tests.md Markdown
// stub sections and bullets from a pre-grouped missing-by-file map in sorted file order.
func RenderMissingTestStubsFromGroups(missingByFile map[string][]string) string {
	if len(missingByFile) == 0 {
		return ""
	}
	files := make([]string, 0, len(missingByFile))
	for f := range missingByFile {
		files = append(files, f)
	}
	sort.Strings(files)

	blocks := make([]string, 0, len(files))
	for _, relFile := range files {
		names := missingByFile[relFile]
		safeFile := strings.TrimSpace(sanitizeStubText(relFile))
		lines := make([]string, 0, len(names)+2)
		lines = append(lines, "### "+safeFile, "")
		for _, name := range names {
			lines = append(lines, formatStubBullet(name))
		}
		blocks = append(blocks, strings.Join(lines, "\n"))
	}
	return strings.Join(blocks, "\n\n") + "\n"
}

// RenderMissingTestStubs renders ready-to-paste docs/tests.md Markdown stub
// sections and bullets for all missing tests in sorted file and source order.
func RenderMissingTestStubs(report *TestParityReport) string {
	return RenderMissingTestStubsFromGroups(GroupMissingTestsByFile(report))
}
