package sweepprep

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

func isInlineUnicodeControl(r rune) bool {
	switch r {
	case 0x061C, // ARABIC LETTER MARK
		0x200E, // LEFT-TO-RIGHT MARK
		0x200F, // RIGHT-TO-LEFT MARK
		0x2028, // LINE SEPARATOR
		0x2029, // PARAGRAPH SEPARATOR
		0x202A, // LEFT-TO-RIGHT EMBEDDING
		0x202B, // RIGHT-TO-LEFT EMBEDDING
		0x202C, // POP DIRECTIONAL FORMATTING
		0x202D, // LEFT-TO-RIGHT OVERRIDE
		0x202E, // RIGHT-TO-LEFT OVERRIDE
		0x2066, // LEFT-TO-RIGHT ISOLATE
		0x2067, // RIGHT-TO-LEFT ISOLATE
		0x2068, // FIRST STRONG ISOLATE
		0x2069: // POP DIRECTIONAL ISOLATE
		return true
	default:
		return false
	}
}

func sanitizeInlineControlChars(value string) string {
	var b strings.Builder
	b.Grow(len(value))
	for _, r := range value {
		switch {
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7F || (r >= 0x80 && r <= 0x9F):
			fmt.Fprintf(&b, `\x%02x`, r)
		case isInlineUnicodeControl(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func maxBacktickRun(s string) int {
	maxRun := 0
	cur := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			cur++
			if cur > maxRun {
				maxRun = cur
			}
		} else {
			cur = 0
		}
	}
	return maxRun
}

// renderInlineCode renders value as a safe CommonMark §6.1 inline code span.
func renderInlineCode(value string) string {
	sanitized := sanitizeInlineControlChars(value)
	maxRun := maxBacktickRun(sanitized)
	delim := strings.Repeat("`", maxRun+1)
	needsSpacePad := strings.HasPrefix(sanitized, "`") ||
		strings.HasSuffix(sanitized, "`") ||
		(strings.HasPrefix(sanitized, " ") &&
			strings.HasSuffix(sanitized, " ") &&
			strings.Trim(sanitized, " ") != "")
	if needsSpacePad {
		return delim + " " + sanitized + " " + delim
	}
	return delim + sanitized + delim
}

// escapeMDCell sanitizes inline control characters and escapes pipes (accounting
// for preceding backslashes) in strictly O(len(value)) single-pass time.
func escapeMDCell(value string) string {
	sanitized := sanitizeInlineControlChars(value)
	if strings.IndexByte(sanitized, '|') < 0 {
		return sanitized
	}
	var b strings.Builder
	b.Grow(len(sanitized) + 8)
	n := len(sanitized)
	for i := 0; i < n; {
		if sanitized[i] == '\\' {
			j := i
			for j < n && sanitized[j] == '\\' {
				j++
			}
			if j < n && sanitized[j] == '|' {
				bsCount := j - i
				for k := 0; k < 2*bsCount+1; k++ {
					b.WriteByte('\\')
				}
				b.WriteByte('|')
				i = j + 1
				continue
			}
			b.WriteString(sanitized[i:j])
			i = j
			continue
		}
		if sanitized[i] == '|' {
			b.WriteString(`\|`)
			i++
			continue
		}
		b.WriteByte(sanitized[i])
		i++
	}
	return b.String()
}

func safeBacktickFence(content string) string {
	n := maxBacktickRun(content) + 1
	if n < 3 {
		n = 3
	}
	return strings.Repeat("`", n)
}

func renderFencedBlock(content, lang string) string {
	fence := safeBacktickFence(content)
	body := content
	if !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	return fence + lang + "\n" + body + fence
}

func formatChangedFileBullet(cf ChangedFile) string {
	statusCode := renderInlineCode(cf.Status)
	if cf.OldPath != nil {
		return fmt.Sprintf("- %s %s -> %s", statusCode, renderInlineCode(*cf.OldPath), renderInlineCode(cf.Path))
	}
	return fmt.Sprintf("- %s %s", statusCode, renderInlineCode(cf.Path))
}

func renderSpecialistBindingsLines(sr *skills.DiffSkillRouting) []string {
	var out []string
	if sr.OrchestrationMode == "single-agent" {
		out = append(out,
			"_Advisory only (`orchestration_mode = single-agent`): subagent delegation "+
				"is inactive; specialist binding and pause checks are not required._",
			"",
		)
	}
	if len(sr.Domains) > 0 {
		out = append(out,
			"| Domain | Matched Specialist | Path | Score |",
			"| --- | --- | --- | --- |",
		)
		for _, dom := range sr.Domains {
			var specCell, pathCell, scoreCell string
			if dom.Matched && len(dom.Matches) > 0 {
				top := dom.Matches[0]
				specCell = escapeMDCell(renderInlineCode(top.Skill.Name))
				pathCell = escapeMDCell(renderInlineCode(top.Skill.Path))
				scoreCell = fmt.Sprintf("%.2f", top.Score)
			} else {
				specCell = "_unmatched_"
				pathCell = "_none_"
				scoreCell = "-"
			}
			out = append(out, fmt.Sprintf(
				"| %s | %s | %s | %s |",
				escapeMDCell(renderInlineCode(dom.Domain)),
				specCell,
				pathCell,
				scoreCell,
			))
		}
		if len(sr.UnmatchedDomains) > 0 {
			unmatchedParts := make([]string, len(sr.UnmatchedDomains))
			for i, d := range sr.UnmatchedDomains {
				unmatchedParts[i] = renderInlineCode(d)
			}
			unmatchedCSV := strings.Join(unmatchedParts, ", ")
			out = append(out, "")
			if sr.PauseRequired && sr.OrchestrationMode != "single-agent" {
				var pauseMsg string
				if sr.OrchestrationMode == "auto" {
					pauseMsg = fmt.Sprintf(
						"- **Pause Required (when delegating):** `require_specialist_skills = true` "+
							"with unmatched domain(s): %s "+
							"(not required under Phased Single-Agent Fallback if harness lacks subagents).",
						unmatchedCSV,
					)
				} else {
					pauseMsg = fmt.Sprintf(
						"- **Pause Required:** `require_specialist_skills = true` with "+
							"unmatched domain(s): %s.",
						unmatchedCSV,
					)
				}
				if sr.RecommendedSpecialistCatalog != "" {
					pauseMsg += " Recommended catalog: " + renderInlineCode(sr.RecommendedSpecialistCatalog)
				}
				out = append(out, pauseMsg)
			} else {
				out = append(out, fmt.Sprintf("- **Unmatched Domains:** %s", unmatchedCSV))
			}
		}
	} else {
		out = append(out, "_No reviewable domains inferred._")
	}
	return out
}

func formatChunkSpecialistsSummary(routing *skills.DiffSkillRouting) string {
	if routing == nil {
		return "_skipped_"
	}
	var matchedNames []string
	seen := make(map[string]bool)
	for _, dom := range routing.Domains {
		if dom.Matched && len(dom.Matches) > 0 {
			name := dom.Matches[0].Skill.Name
			if !seen[name] {
				seen[name] = true
				matchedNames = append(matchedNames, renderInlineCode(name))
			}
		}
	}
	if len(matchedNames) > 0 {
		return strings.Join(matchedNames, ", ")
	}
	if len(routing.UnmatchedDomains) > 0 {
		return "_unmatched_"
	}
	return "_none_"
}

func toPerfTriggerInputs(triggers []skills.PerformanceTrigger) []perfspecs.TriggerInput {
	if len(triggers) == 0 {
		return nil
	}
	inputs := make([]perfspecs.TriggerInput, len(triggers))
	for i, t := range triggers {
		inputs[i] = perfspecs.TriggerInput{
			Category: t.Category,
			Path:     t.Path,
			Reasons:  t.Reasons,
		}
	}
	return inputs
}

// HandoffRenderInput holds all inputs for RenderHandoffBundle.
type HandoffRenderInput struct {
	Mode                      string
	Branch                    string
	BaseRef                   string
	BaseSHA                   string
	HeadSHA                   string
	MergeBase                 *string
	Dirty                     bool
	DirtyFiles                []string
	Checks                    []checks.CheckResult
	SkipChecks                bool
	ReviewableFiles           []ChangedFile
	ExemptFiles               []ChangedFile
	DiffStat                  string
	DiffText                  string
	ZeroChangeExit            bool
	PrevSHA                   *string
	IncrementalDiffStat       string
	IncrementalDiffText       string
	SecurityAuditEnabled      bool
	SecurityAuditRequired     bool
	SecurityTriggers          []skills.SecurityTrigger
	PerformanceAuditEnabled   bool
	PerformanceAuditRequired  bool
	PerformanceTriggers       []skills.PerformanceTrigger
	InteractionRefs           []InteractionRef
	SpecialistRouting         *skills.DiffSkillRouting
	TestResult                *TestRunResult
	PrescreenFindings         []prescreens.PrescreenFinding
	OrchestrationMode         string
}

// RenderHandoffBundle renders the self-contained Frozen Review Handoff Bundle Markdown document,
// unconditionally redacting matched secrets across diffs, grep hits, prescreen snippets, and test output.
func RenderHandoffBundle(in HandoffRenderInput) string {
	return renderHandoffBundle(in, false)
}

func renderHandoffBundle(in HandoffRenderInput, alreadyRedacted bool) string {
	orchMode := in.OrchestrationMode
	if orchMode == "" {
		orchMode = "auto"
	}
	safeDiffStat := in.DiffStat
	safeDiffText := in.DiffText
	safeIncStat := in.IncrementalDiffStat
	safeIncrementalDiffText := in.IncrementalDiffText
	if !alreadyRedacted {
		safeDiffStat = prescreens.RedactSecretsInText(in.DiffStat)
		safeDiffText = prescreens.RedactSecretsInText(in.DiffText)
		safeIncStat = prescreens.RedactSecretsInText(in.IncrementalDiffStat)
		safeIncrementalDiffText = prescreens.RedactSecretsInText(in.IncrementalDiffText)
	}

	wtLabel := "clean"
	if in.Dirty {
		wtLabel = fmt.Sprintf("dirty (%d paths)", len(in.DirtyFiles))
	}
	mergeBaseLine := "- **Merge-Base:** `none`"
	if in.MergeBase != nil && *in.MergeBase != "" {
		mergeBaseLine = fmt.Sprintf("- **Merge-Base:** %s", renderInlineCode(*in.MergeBase))
	}
	zeroLabel := "no"
	if in.ZeroChangeExit {
		zeroLabel = "yes"
	}

	lines := []string{
		"# Frozen Review Handoff Bundle",
		"",
		"> Do not attempt to read .git/; the complete frozen diff is provided below.",
		"",
		fmt.Sprintf("- **Mode:** %s", renderInlineCode(in.Mode)),
		fmt.Sprintf("- **Orchestration Mode:** %s", renderInlineCode(orchMode)),
		fmt.Sprintf("- **Branch:** %s", renderInlineCode(in.Branch)),
		fmt.Sprintf("- **Base:** %s at %s", renderInlineCode(in.BaseRef), renderInlineCode(in.BaseSHA)),
		fmt.Sprintf("- **HEAD:** %s", renderInlineCode(in.HeadSHA)),
		mergeBaseLine,
	}
	if in.PrevSHA != nil {
		lines = append(lines, fmt.Sprintf("- **Previous Checkpoint:** %s", renderInlineCode(*in.PrevSHA)))
	}
	lines = append(lines,
		fmt.Sprintf("- **Working Tree:** %s", wtLabel),
		fmt.Sprintf("- **Zero-Change Exit:** %s", zeroLabel),
		"",
		"## Pre-Sweep Verification",
		"",
	)

	if in.SkipChecks && len(in.Checks) == 0 {
		lines = append(lines, "_Checks skipped via `--skip-checks`._")
	} else {
		if in.SkipChecks {
			lines = append(lines, "_Standard pre-sweep checks skipped via `--skip-checks`._", "")
		}
		lines = append(lines,
			"| Status | Check | Detail |",
			"| --- | --- | --- |",
		)
		for _, chk := range in.Checks {
			lines = append(lines, fmt.Sprintf(
				"| %s | %s | %s |",
				escapeMDCell(chk.Status),
				escapeMDCell(renderInlineCode(chk.Name)),
				escapeMDCell(prescreens.RedactSecretsInText(chk.Detail)),
			))
		}
	}

	lines = append(lines, "", "## Security Audit Trigger", "")
	if !in.SecurityAuditEnabled {
		lines = append(lines, "**Security Audit Required:** disabled (`bar.security_audit = false`)")
	} else if in.SecurityAuditRequired && len(in.SecurityTriggers) > 0 {
		lines = append(lines,
			fmt.Sprintf("**Security Audit Required:** yes (%d trigger(s) detected)", len(in.SecurityTriggers)),
			"",
			"| Category | Path | Reasons |",
			"| --- | --- | --- |",
		)
		for _, trig := range in.SecurityTriggers {
			reasonsText := strings.Join(trig.Reasons, "; ")
			lines = append(lines, fmt.Sprintf(
				"| %s | %s | %s |",
				escapeMDCell(renderInlineCode(trig.Category)),
				escapeMDCell(renderInlineCode(trig.Path)),
				escapeMDCell(reasonsText),
			))
		}
	} else {
		lines = append(lines, "**Security Audit Required:** no (no security-sensitive surfaces detected)")
	}

	lines = append(lines, "", "## Performance Audit Trigger", "")
	if !in.PerformanceAuditEnabled {
		lines = append(lines, "**Performance Audit Required:** disabled (`bar.performance_audit = false`)")
	} else if in.PerformanceAuditRequired && len(in.PerformanceTriggers) > 0 {
		lines = append(lines,
			fmt.Sprintf("**Performance Audit Required:** yes (%d trigger(s) detected)", len(in.PerformanceTriggers)),
		)
		focusDomains := perfspecs.ResolvePerfFocusDomains(toPerfTriggerInputs(in.PerformanceTriggers))
		if len(focusDomains) > 0 {
			lines = append(lines, "", "**Audit Focus Areas:**", "")
			for _, fd := range focusDomains {
				lines = append(lines, fmt.Sprintf("- **%s:** %s", fd[1], fd[2]))
			}
		}
		lines = append(lines,
			"",
			"| Category | Path | Reasons |",
			"| --- | --- | --- |",
		)
		for _, trig := range in.PerformanceTriggers {
			reasonsText := strings.Join(trig.Reasons, "; ")
			lines = append(lines, fmt.Sprintf(
				"| %s | %s | %s |",
				escapeMDCell(renderInlineCode(trig.Category)),
				escapeMDCell(renderInlineCode(trig.Path)),
				escapeMDCell(reasonsText),
			))
		}
	} else {
		lines = append(lines, "**Performance Audit Required:** no (no performance-sensitive surfaces detected)")
	}

	prescreensRan := len(in.PrescreenFindings) > 0
	if !prescreensRan {
		for _, c := range in.Checks {
			if c.Name == "secret_scan" || c.Name == "python_compat" || c.Name == "perf_prescreen" {
				prescreensRan = true
				break
			}
		}
	}
	if prescreensRan {
		lines = append(lines, "", "## Static Pre-Screens", "")
		if len(in.PrescreenFindings) > 0 {
			lines = append(lines,
				"| Severity | Category | Rule | Location | Summary | Snippet |",
				"| --- | --- | --- | --- | --- | --- |",
			)
			for _, pf := range in.PrescreenFindings {
				loc := pf.Path
				if pf.Line != nil {
					loc = fmt.Sprintf("%s:%d", pf.Path, *pf.Line)
				}
				safeSnippet := prescreens.RedactSecretsInText(pf.Snippet)
				lines = append(lines, fmt.Sprintf(
					"| %s | %s | %s | %s | %s | %s |",
					escapeMDCell(pf.Severity),
					escapeMDCell(renderInlineCode(pf.Category)),
					escapeMDCell(renderInlineCode(pf.RuleID)),
					escapeMDCell(renderInlineCode(loc)),
					escapeMDCell(pf.Summary),
					escapeMDCell(renderInlineCode(safeSnippet)),
				))
			}
		} else {
			lines = append(lines, "_No static pre-screen findings._")
		}
	}

	if in.SpecialistRouting != nil {
		lines = append(lines, "", "## Recommended Specialist Bindings", "")
		lines = append(lines, renderSpecialistBindingsLines(in.SpecialistRouting)...)
	}

	if in.TestResult != nil {
		lines = append(lines, "", "## Verification & Test Run", "")
		lines = append(lines, renderTestRunSection(in.TestResult)...)
	}

	lines = append(lines,
		"",
		"## Changed Files",
		"",
		fmt.Sprintf("### Reviewable Files (%d)", len(in.ReviewableFiles)),
		"",
	)
	if len(in.ReviewableFiles) > 0 {
		for _, cf := range in.ReviewableFiles {
			lines = append(lines, formatChangedFileBullet(cf))
		}
	} else {
		lines = append(lines, "_None._")
	}

	lines = append(lines,
		"",
		fmt.Sprintf("### Exempt Files (%d)", len(in.ExemptFiles)),
		"",
	)
	if len(in.ExemptFiles) > 0 {
		for _, cf := range in.ExemptFiles {
			lines = append(lines, formatChangedFileBullet(cf))
		}
	} else {
		lines = append(lines, "_None._")
	}

	lines = append(lines, "", "## Diff Stat", "")
	if safeDiffStat != "" {
		lines = append(lines, renderFencedBlock(safeDiffStat, "text"))
	} else {
		lines = append(lines, "_No non-exempt changes._")
	}

	if in.PrevSHA != nil {
		lines = append(lines,
			"",
			"## Incremental Fix Diff",
			"",
			fmt.Sprintf("- **Range:** %s..%s", renderInlineCode(*in.PrevSHA), renderInlineCode(in.HeadSHA)),
			"",
		)
		if safeIncStat != "" {
			lines = append(lines, renderFencedBlock(safeIncStat, "text"), "")
		}
		if safeIncrementalDiffText != "" {
			lines = append(lines, renderFencedBlock(safeIncrementalDiffText, "diff"))
		} else {
			lines = append(lines, "_No non-exempt changes since previous checkpoint._")
		}
	}

	if len(in.InteractionRefs) > 0 {
		lines = append(lines, "", "## Interaction Surface & Repo-Wide References", "")
		for _, ref := range in.InteractionRefs {
			truncNote := ""
			if ref.TimedOut {
				truncNote = " _(timed out)_"
			} else if ref.Truncated {
				truncNote = " _(truncated)_"
			}
			lines = append(lines,
				fmt.Sprintf("### %s (%s)%s", renderInlineCode(prescreens.RedactSecretsInText(ref.Query)), sanitizeInlineControlChars(ref.Source), truncNote),
				"",
			)
			if len(ref.Matches) > 0 {
				refBody := prescreens.RedactSecretsInText(strings.Join(ref.Matches, "\n"))
				lines = append(lines, renderFencedBlock(refBody, "text"))
			} else if ref.TimedOut {
				lines = append(lines, "_Matches omitted due to grep query timeout._")
			} else if ref.Truncated {
				lines = append(lines, "_Matches omitted due to 32 KiB reference cap._")
			} else {
				lines = append(lines, "_No matches._")
			}
			lines = append(lines, "")
		}
	}

	lines = append(lines, "", "## Full Frozen Diff", "")
	if in.ZeroChangeExit || safeDiffText == "" {
		lines = append(lines, "_No non-exempt changes (zero-change exit)._")
	} else {
		lines = append(lines, renderFencedBlock(safeDiffText, "diff"))
	}

	lines = append(lines, "")
	return strings.Join(lines, "\n")
}

func renderTestRunSection(tr *TestRunResult) []string {
	var statusLabel, exitLabel string
	switch {
	case tr.TimedOut:
		statusLabel = "TIMED OUT"
		exitLabel = "timeout"
	case tr.Passed:
		statusLabel = "PASS"
		if tr.ExitCode != nil {
			exitLabel = strconv.Itoa(*tr.ExitCode)
		} else {
			exitLabel = "None"
		}
	default:
		statusLabel = "FAIL"
		if tr.ExitCode != nil {
			exitLabel = strconv.Itoa(*tr.ExitCode)
		} else {
			exitLabel = "None"
		}
	}
	cmdStr := prescreens.SanitizeSubprocessErrorText(strings.Join(tr.Command, " "))
	lines := []string{
		fmt.Sprintf("- **Command:** %s", renderInlineCode(cmdStr)),
		fmt.Sprintf("- **Status:** %s (exit `%s`, %.2fs)", renderInlineCode(statusLabel), exitLabel, tr.DurationSec),
	}
	if tr.Truncated {
		lines = append(lines, "- **Output:** _truncated to last 16 KiB_")
	}
	lines = append(lines, "")
	if tr.OutputExcerpt != "" {
		safeExcerpt := prescreens.SanitizeSubprocessErrorText(tr.OutputExcerpt)
		lines = append(lines, renderFencedBlock(safeExcerpt, "text"))
	} else {
		lines = append(lines, "_No command output._")
	}
	return lines
}

// BaselineRenderInput holds all inputs for RenderBaselineBundle.
type BaselineRenderInput struct {
	Mode                     string
	Branch                   string
	HeadSHA                  string
	Dirty                    bool
	DirtyFiles               []string
	Checks                   []checks.CheckResult
	SkipChecks               bool
	TotalTrackedFiles        int
	ExcludedFilesCount       int
	TotalBytes               int
	MaxBytes                 int
	Chunks                   []BaselineChunk
	SecurityAuditRequired    bool
	TestRun                  *TestRunResult
	SecurityAuditEnabled     bool
	PerformanceAuditEnabled  bool
	PerformanceAuditRequired bool
	OrchestrationMode        string
}

// RenderBaselineBundle renders the self-contained Baseline Whole-Repo Sweep Bundle Markdown document.
func RenderBaselineBundle(in BaselineRenderInput) string {
	orchMode := in.OrchestrationMode
	if orchMode == "" {
		orchMode = "auto"
	}
	wtLabel := "clean"
	if in.Dirty {
		wtLabel = fmt.Sprintf("dirty (%d paths)", len(in.DirtyFiles))
	}
	secLabel := "no"
	if !in.SecurityAuditEnabled {
		secLabel = "disabled (`bar.security_audit = false`)"
	} else if in.SecurityAuditRequired {
		secLabel = "yes"
	}
	perfLabel := "no"
	if !in.PerformanceAuditEnabled {
		perfLabel = "disabled (`bar.performance_audit = false`)"
	} else if in.PerformanceAuditRequired {
		perfLabel = "yes"
	}

	lines := []string{
		"# Baseline Whole-Repo Sweep Bundle",
		"",
		"> Do not attempt to read .git/; review only the assigned chunk files listed below.",
		"",
		fmt.Sprintf("- **Mode:** %s", renderInlineCode(in.Mode)),
		fmt.Sprintf("- **Orchestration Mode:** %s", renderInlineCode(orchMode)),
		fmt.Sprintf("- **Branch:** %s", renderInlineCode(in.Branch)),
		fmt.Sprintf("- **HEAD:** %s", renderInlineCode(in.HeadSHA)),
		fmt.Sprintf("- **Working Tree:** %s", wtLabel),
		fmt.Sprintf("- **Tracked Files:** %d", in.TotalTrackedFiles),
		fmt.Sprintf("- **Excluded Files:** %d", in.ExcludedFilesCount),
		fmt.Sprintf("- **Total Included Bytes:** %d", in.TotalBytes),
		fmt.Sprintf("- **Max Bytes Per Chunk:** %d", in.MaxBytes),
		fmt.Sprintf("- **Chunks:** %d", len(in.Chunks)),
		fmt.Sprintf("- **Security Audit Required:** %s", secLabel),
		fmt.Sprintf("- **Performance Audit Required:** %s", perfLabel),
		"",
		"## Pre-Sweep Verification",
		"",
	}

	if in.SkipChecks && len(in.Checks) == 0 {
		lines = append(lines, "_Checks skipped via `--skip-checks`._")
	} else {
		if in.SkipChecks {
			lines = append(lines, "_Standard pre-sweep checks skipped via `--skip-checks`._", "")
		}
		lines = append(lines,
			"| Status | Check | Detail |",
			"| --- | --- | --- |",
		)
		for _, chk := range in.Checks {
			lines = append(lines, fmt.Sprintf(
				"| %s | %s | %s |",
				escapeMDCell(chk.Status),
				escapeMDCell(renderInlineCode(chk.Name)),
				escapeMDCell(prescreens.RedactSecretsInText(chk.Detail)),
			))
		}
	}

	lines = append(lines, "", "## Security Audit Trigger", "")
	if !in.SecurityAuditEnabled {
		lines = append(lines, "**Security Audit Required:** disabled (`bar.security_audit = false`)")
	} else if in.SecurityAuditRequired {
		var secChunks []string
		secTriggerCount := 0
		for _, ch := range in.Chunks {
			if ch.SecurityAuditRequired {
				secChunks = append(secChunks, strconv.Itoa(ch.Index))
			}
			secTriggerCount += len(ch.SecurityTriggers)
		}
		lines = append(lines, fmt.Sprintf(
			"**Security Audit Required:** yes (%d trigger(s) across chunk(s): %s)",
			secTriggerCount,
			strings.Join(secChunks, ", "),
		))
	} else {
		lines = append(lines, "**Security Audit Required:** no (no security-sensitive surfaces detected)")
	}

	lines = append(lines, "", "## Performance Audit Trigger", "")
	if !in.PerformanceAuditEnabled {
		lines = append(lines, "**Performance Audit Required:** disabled (`bar.performance_audit = false`)")
	} else if in.PerformanceAuditRequired {
		var perfChunks []string
		var allPerfTriggers []skills.PerformanceTrigger
		for _, ch := range in.Chunks {
			if ch.PerformanceAuditRequired {
				perfChunks = append(perfChunks, strconv.Itoa(ch.Index))
			}
			allPerfTriggers = append(allPerfTriggers, ch.PerformanceTriggers...)
		}
		lines = append(lines, fmt.Sprintf(
			"**Performance Audit Required:** yes (%d trigger(s) across chunk(s): %s)",
			len(allPerfTriggers),
			strings.Join(perfChunks, ", "),
		))
		focusDomains := perfspecs.ResolvePerfFocusDomains(toPerfTriggerInputs(allPerfTriggers))
		if len(focusDomains) > 0 {
			lines = append(lines, "", "**Audit Focus Areas:**", "")
			for _, fd := range focusDomains {
				lines = append(lines, fmt.Sprintf("- **%s:** %s", fd[1], fd[2]))
			}
		}
	} else {
		lines = append(lines, "**Performance Audit Required:** no (no performance-sensitive surfaces detected)")
	}

	if in.TestRun != nil {
		lines = append(lines, "", "## Verification & Test Run", "")
		lines = append(lines, renderTestRunSection(in.TestRun)...)
	}

	lines = append(lines, "", "## Chunk Dispatch Plan", "")
	if len(in.Chunks) == 0 {
		lines = append(lines, "_No non-exempt tracked files to review._")
	} else {
		lines = append(lines,
			"| Chunk | Subsystem | Files | Bytes | Oversized | Security Audit | Performance Audit | Specialists |",
			"| --- | --- | --- | --- | --- | --- | --- | --- |",
		)
		for _, chunk := range in.Chunks {
			specSummary := formatChunkSpecialistsSummary(chunk.SpecialistRouting)
			secCell := "no"
			if !in.SecurityAuditEnabled {
				secCell = "disabled"
			} else if chunk.SecurityAuditRequired {
				secCell = "yes"
			}
			perfCell := "no"
			if !in.PerformanceAuditEnabled {
				perfCell = "disabled"
			} else if chunk.PerformanceAuditRequired {
				perfCell = "yes"
			}
			oversizedCell := "no"
			if chunk.Oversized {
				oversizedCell = "yes"
			}
			lines = append(lines, fmt.Sprintf(
				"| %d | %s | %d | %d | %s | %s | %s | %s |",
				chunk.Index,
				escapeMDCell(renderInlineCode(chunk.Subsystem)),
				len(chunk.Files),
				chunk.TotalBytes,
				oversizedCell,
				secCell,
				perfCell,
				escapeMDCell(specSummary),
			))
		}

		for _, chunk := range in.Chunks {
			safeSub := sanitizeInlineControlChars(chunk.Subsystem)
			chSecLabel := "no"
			if !in.SecurityAuditEnabled {
				chSecLabel = "disabled (`bar.security_audit = false`)"
			} else if chunk.SecurityAuditRequired {
				chSecLabel = "yes"
			}
			chPerfLabel := "no"
			if !in.PerformanceAuditEnabled {
				chPerfLabel = "disabled (`bar.performance_audit = false`)"
			} else if chunk.PerformanceAuditRequired {
				chPerfLabel = "yes"
			}
			oversizedLabel := "no"
			if chunk.Oversized {
				oversizedLabel = "yes"
			}
			lines = append(lines,
				"",
				fmt.Sprintf("### Chunk %d: %s", chunk.Index, renderInlineCode(safeSub)),
				"",
				fmt.Sprintf("- **Subsystem:** %s", renderInlineCode(chunk.Subsystem)),
				fmt.Sprintf("- **Files:** %d", len(chunk.Files)),
				fmt.Sprintf("- **Total Bytes:** %d", chunk.TotalBytes),
				fmt.Sprintf("- **Oversized:** %s", oversizedLabel),
				fmt.Sprintf("- **Security Audit Required:** %s", chSecLabel),
				fmt.Sprintf("- **Performance Audit Required:** %s", chPerfLabel),
			)
			if len(chunk.SecurityTriggers) > 0 {
				lines = append(lines, "", "#### Security Triggers", "", "| Category | Path | Reasons |", "| --- | --- | --- |")
				for _, trig := range chunk.SecurityTriggers {
					lines = append(lines, fmt.Sprintf(
						"| %s | %s | %s |",
						escapeMDCell(renderInlineCode(trig.Category)),
						escapeMDCell(renderInlineCode(trig.Path)),
						escapeMDCell(strings.Join(trig.Reasons, "; ")),
					))
				}
			}
			if len(chunk.PerformanceTriggers) > 0 {
				lines = append(lines, "", "#### Performance Triggers", "", "| Category | Path | Reasons |", "| --- | --- | --- |")
				for _, trig := range chunk.PerformanceTriggers {
					lines = append(lines, fmt.Sprintf(
						"| %s | %s | %s |",
						escapeMDCell(renderInlineCode(trig.Category)),
						escapeMDCell(renderInlineCode(trig.Path)),
						escapeMDCell(strings.Join(trig.Reasons, "; ")),
					))
				}
			}
			if chunk.SpecialistRouting != nil {
				lines = append(lines, "", "#### Recommended Specialist Bindings", "")
				lines = append(lines, renderSpecialistBindingsLines(chunk.SpecialistRouting)...)
			}
			lines = append(lines, "", "#### Assigned Files", "")
			for _, relPath := range chunk.Files {
				lines = append(lines, fmt.Sprintf("- %s", renderInlineCode(relPath)))
			}
		}
	}

	lines = append(lines, "")
	return strings.Join(lines, "\n")
}

// PreCommitRenderInput holds all inputs for RenderPreCommitBundle.
type PreCommitRenderInput struct {
	Mode                     string
	Profile                  string
	Branch                   string
	BaseRef                  string
	BaseSHA                  string
	HeadSHA                  string
	MergeBase                *string
	Dirty                    bool
	DirtyFiles               []string
	Checks                   []checks.CheckResult
	SkipChecks               bool
	ReviewableFiles          []ChangedFile
	ExemptFiles              []ChangedFile
	BlockedFiles             []string
	DiffStat                 string
	DiffText                 string
	ZeroChangeExit           bool
	SecurityAuditEnabled     bool
	SecurityAuditRequired    bool
	SecurityTriggers         []skills.SecurityTrigger
	PerformanceAuditEnabled  bool
	PerformanceAuditRequired bool
	PerformanceTriggers      []skills.PerformanceTrigger
	InteractionRefs          []InteractionRef
	SpecialistRouting        *skills.DiffSkillRouting
	TestResult               *TestRunResult
	PrescreenFindings        []prescreens.PrescreenFinding
	OrchestrationMode        string
	PriorFindings            *PreCommitPriorFindings
	PriorFindingsError       string
}

func renderPriorFindingsSection(pf *PreCommitPriorFindings, errNote string, alreadyRedacted bool) []string {
	var out []string
	if errNote != "" {
		safeErr := prescreens.SanitizeSubprocessErrorText(errNote)
		out = append(out, fmt.Sprintf("> **Warning:** Unable to read active findings ledger: %s", sanitizeInlineControlChars(safeErr)))
		return out
	}
	if pf == nil {
		out = append(out, "_Prior findings summary unavailable._")
		return out
	}

	storageLabel := pf.StorageMode
	if storageLabel == "" {
		storageLabel = "none"
	}
	out = append(out, fmt.Sprintf("- **Storage Mode:** %s", renderInlineCode(storageLabel)))
	if pf.File != "" {
		out = append(out, fmt.Sprintf("- **Ledger File:** %s", renderInlineCode(pf.File)))
	}
	out = append(out, fmt.Sprintf(
		"- **Counts:** %d open | %d follow-up | %d closed | %d dropped",
		pf.OpenCount,
		pf.OpenFollowupCount,
		pf.ClosedCount,
		pf.DroppedCount,
	))

	if pf.FollowupCheckinRequired {
		out = append(out, fmt.Sprintf(
			"- **Follow-Up Check-In Required:** %d open follow-up(s) exceed `hygiene.max_followups_before_checkin` — pause and check in with owner.",
			pf.OpenFollowupCount,
		))
	}
	if len(pf.MissingDropReasons) > 0 {
		idParts := make([]string, len(pf.MissingDropReasons))
		for i, id := range pf.MissingDropReasons {
			if !alreadyRedacted {
				id = prescreens.RedactSecretsInText(id)
			}
			idParts[i] = renderInlineCode(id)
		}
		out = append(out, fmt.Sprintf(
			"- **Missing Drop Reasons:** Dropped finding(s) missing required drop reason: %s",
			strings.Join(idParts, ", "),
		))
	}

	out = append(out, "")
	if len(pf.Items) == 0 {
		if !pf.Exists {
			out = append(out, fmt.Sprintf("_No prior findings ledger present (storage mode: %s)._", renderInlineCode(storageLabel)))
		} else {
			out = append(out, "_No prior active findings recorded in ledger._")
		}
		return out
	}

	out = append(out,
		"Verify uncommitted fixes close open items and introduce zero regressions against previously closed/open/follow-up findings:",
		"",
		"| ID | Category | Triage | Status | Summary |",
		"| --- | --- | --- | --- | --- |",
	)
	for _, rawItem := range pf.Items {
		item := rawItem
		if !alreadyRedacted {
			item = redactFindingItem(rawItem)
		}
		triageCell := item.Triage
		if triageCell == "" {
			triageCell = "-"
		} else {
			triageCell = renderInlineCode(triageCell)
		}
		out = append(out, fmt.Sprintf(
			"| %s | %s | %s | %s | %s |",
			escapeMDCell(renderInlineCode(item.ID)),
			escapeMDCell(renderInlineCode(item.Category)),
			escapeMDCell(triageCell),
			escapeMDCell(renderInlineCode(item.Status)),
			escapeMDCell(item.Summary),
		))
	}
	return out
}

// RenderPreCommitBundle renders the self-contained Pre-Commit Fix-Verification
// Handoff Bundle Markdown document (`stewardkit sweep-prep --pre-commit`),
// unconditionally redacting matched secrets across diffs, stats, grep hits,
// prescreen snippets, prior findings summaries, and test output.
func RenderPreCommitBundle(in PreCommitRenderInput) string {
	return renderPreCommitBundle(in, false)
}

func renderPreCommitBundle(in PreCommitRenderInput, alreadyRedacted bool) string {
	orchMode := in.OrchestrationMode
	if orchMode == "" {
		orchMode = "auto"
	}
	safeDiffStat := in.DiffStat
	safeDiffText := in.DiffText
	if !alreadyRedacted {
		safeDiffStat = prescreens.RedactSecretsInText(in.DiffStat)
		safeDiffText = prescreens.RedactSecretsInText(in.DiffText)
	}

	wtLabel := "clean"
	if in.Dirty {
		wtLabel = fmt.Sprintf("dirty (%d paths)", len(in.DirtyFiles))
	}
	baseSHALabel := in.BaseSHA
	if baseSHALabel == "" {
		if in.HeadSHA != "" {
			baseSHALabel = "(unresolved)"
		} else {
			baseSHALabel = "(unborn)"
		}
	}
	headSHALabel := in.HeadSHA
	if headSHALabel == "" {
		headSHALabel = "(unborn)"
	}
	mergeBaseLine := "- **Merge-Base:** `none`"
	if in.MergeBase != nil && *in.MergeBase != "" {
		mergeBaseLine = fmt.Sprintf("- **Merge-Base:** %s", renderInlineCode(*in.MergeBase))
	}
	zeroLabel := "no"
	if in.ZeroChangeExit {
		zeroLabel = "yes"
	}

	lines := []string{
		"# Pre-Commit Fix-Verification Handoff Bundle",
		"",
		"> Do not attempt to read .git/; the complete uncommitted pre-commit diff and prior findings checklist are provided below.",
		"",
		fmt.Sprintf("- **Mode:** %s", renderInlineCode(in.Mode)),
	}
	if in.Profile != "" {
		lines = append(lines, fmt.Sprintf("- **Profile:** %s", renderInlineCode(in.Profile)))
	}
	lines = append(lines,
		fmt.Sprintf("- **Orchestration Mode:** %s", renderInlineCode(orchMode)),
		"- **Pre-Commit Mode:** yes",
		fmt.Sprintf("- **Branch:** %s", renderInlineCode(in.Branch)),
		fmt.Sprintf("- **Base:** %s at %s", renderInlineCode(in.BaseRef), renderInlineCode(baseSHALabel)),
		fmt.Sprintf("- **HEAD:** %s", renderInlineCode(headSHALabel)),
		mergeBaseLine,
		fmt.Sprintf("- **Working Tree:** %s", wtLabel),
		fmt.Sprintf("- **Zero-Change Exit:** %s", zeroLabel),
		"",
		"## Pre-Sweep Verification",
		"",
	)

	if in.SkipChecks && len(in.Checks) == 0 {
		lines = append(lines, "_Checks skipped via `--skip-checks`._")
	} else {
		if in.SkipChecks {
			lines = append(lines, "_Standard pre-sweep checks skipped via `--skip-checks`._", "")
		}
		lines = append(lines,
			"| Status | Check | Detail |",
			"| --- | --- | --- |",
		)
		for _, chk := range in.Checks {
			lines = append(lines, fmt.Sprintf(
				"| %s | %s | %s |",
				escapeMDCell(chk.Status),
				escapeMDCell(renderInlineCode(chk.Name)),
				escapeMDCell(prescreens.RedactSecretsInText(chk.Detail)),
			))
		}
	}

	lines = append(lines, "", "## Prior Findings Regression Checklist", "")
	lines = append(lines, renderPriorFindingsSection(in.PriorFindings, in.PriorFindingsError, alreadyRedacted)...)

	lines = append(lines, "", "## Security Audit Trigger", "")
	if !in.SecurityAuditEnabled {
		lines = append(lines, "**Security Audit Required:** disabled (`bar.security_audit = false`)")
	} else if in.SecurityAuditRequired && len(in.SecurityTriggers) > 0 {
		lines = append(lines,
			fmt.Sprintf("**Security Audit Required:** yes (%d trigger(s) detected)", len(in.SecurityTriggers)),
			"",
			"| Category | Path | Reasons |",
			"| --- | --- | --- |",
		)
		for _, trig := range in.SecurityTriggers {
			reasonsText := strings.Join(trig.Reasons, "; ")
			lines = append(lines, fmt.Sprintf(
				"| %s | %s | %s |",
				escapeMDCell(renderInlineCode(trig.Category)),
				escapeMDCell(renderInlineCode(trig.Path)),
				escapeMDCell(reasonsText),
			))
		}
	} else {
		lines = append(lines, "**Security Audit Required:** no (no security-sensitive surfaces detected)")
	}

	lines = append(lines, "", "## Performance Audit Trigger", "")
	if !in.PerformanceAuditEnabled {
		lines = append(lines, "**Performance Audit Required:** disabled (`bar.performance_audit = false`)")
	} else if in.PerformanceAuditRequired && len(in.PerformanceTriggers) > 0 {
		lines = append(lines,
			fmt.Sprintf("**Performance Audit Required:** yes (%d trigger(s) detected)", len(in.PerformanceTriggers)),
		)
		focusDomains := perfspecs.ResolvePerfFocusDomains(toPerfTriggerInputs(in.PerformanceTriggers))
		if len(focusDomains) > 0 {
			lines = append(lines, "", "**Audit Focus Areas:**", "")
			for _, fd := range focusDomains {
				lines = append(lines, fmt.Sprintf("- **%s:** %s", fd[1], fd[2]))
			}
		}
		lines = append(lines,
			"",
			"| Category | Path | Reasons |",
			"| --- | --- | --- |",
		)
		for _, trig := range in.PerformanceTriggers {
			reasonsText := strings.Join(trig.Reasons, "; ")
			lines = append(lines, fmt.Sprintf(
				"| %s | %s | %s |",
				escapeMDCell(renderInlineCode(trig.Category)),
				escapeMDCell(renderInlineCode(trig.Path)),
				escapeMDCell(reasonsText),
			))
		}
	} else {
		lines = append(lines, "**Performance Audit Required:** no (no performance-sensitive surfaces detected)")
	}

	prescreensRan := len(in.PrescreenFindings) > 0
	if !prescreensRan {
		for _, c := range in.Checks {
			if c.Name == "secret_scan" || c.Name == "python_compat" || c.Name == "perf_prescreen" {
				prescreensRan = true
				break
			}
		}
	}
	if prescreensRan {
		lines = append(lines, "", "## Static Pre-Screens", "")
		if len(in.PrescreenFindings) > 0 {
			lines = append(lines,
				"| Severity | Category | Rule | Location | Summary | Snippet |",
				"| --- | --- | --- | --- | --- | --- |",
			)
			for _, pf := range in.PrescreenFindings {
				loc := pf.Path
				if pf.Line != nil {
					loc = fmt.Sprintf("%s:%d", pf.Path, *pf.Line)
				}
				safeSnippet := prescreens.RedactSecretsInText(pf.Snippet)
				lines = append(lines, fmt.Sprintf(
					"| %s | %s | %s | %s | %s | %s |",
					escapeMDCell(pf.Severity),
					escapeMDCell(renderInlineCode(pf.Category)),
					escapeMDCell(renderInlineCode(pf.RuleID)),
					escapeMDCell(renderInlineCode(loc)),
					escapeMDCell(pf.Summary),
					escapeMDCell(renderInlineCode(safeSnippet)),
				))
			}
		} else {
			lines = append(lines, "_No static pre-screen findings._")
		}
	}

	if in.SpecialistRouting != nil {
		lines = append(lines, "", "## Recommended Specialist Bindings", "")
		if in.Profile == "light" {
			lines = append(lines,
				"_Light profile (`profile = light`): independent triage is skipped by policy; specialist bindings below remain available for review._",
				"",
			)
		} else if orchMode == "single-agent" {
			lines = append(lines,
				"- **Single-Agent Triage Hat:** `orchestration_mode = single-agent` — perform pre-commit fix-verification triage sequentially against the Prior Findings Regression Checklist without subagent delegation.",
				"",
			)
		}
		lines = append(lines, renderSpecialistBindingsLines(in.SpecialistRouting)...)
	}

	if in.TestResult != nil {
		lines = append(lines, "", "## Verification & Test Run", "")
		lines = append(lines, renderTestRunSection(in.TestResult)...)
	}

	lines = append(lines,
		"",
		"## Changed Files",
		"",
		fmt.Sprintf("### Reviewable Files (%d)", len(in.ReviewableFiles)),
		"",
	)
	if len(in.ReviewableFiles) > 0 {
		for _, cf := range in.ReviewableFiles {
			lines = append(lines, formatChangedFileBullet(cf))
		}
	} else {
		lines = append(lines, "_None._")
	}

	lines = append(lines,
		"",
		fmt.Sprintf("### Exempt Files (%d)", len(in.ExemptFiles)),
		"",
	)
	if len(in.ExemptFiles) > 0 {
		for _, cf := range in.ExemptFiles {
			lines = append(lines, formatChangedFileBullet(cf))
		}
	} else {
		lines = append(lines, "_None._")
	}

	if len(in.BlockedFiles) > 0 {
		lines = append(lines,
			"",
			fmt.Sprintf("### Blocked Files Excluded (%d)", len(in.BlockedFiles)),
			"",
			"_Files matching `git.blocked_staged_globs` are omitted from the diff to prevent secret leakage._",
			"",
		)
		for _, p := range in.BlockedFiles {
			lines = append(lines, fmt.Sprintf("- %s", renderInlineCode(p)))
		}
	}

	lines = append(lines, "", "## Uncommitted Pre-Commit Diff", "")
	if in.ZeroChangeExit || (safeDiffStat == "" && safeDiffText == "") {
		lines = append(lines, "_No non-exempt uncommitted changes (zero-change exit)._")
	} else {
		if safeDiffStat != "" {
			lines = append(lines, "### Diff Stat", "", renderFencedBlock(safeDiffStat, "text"), "")
		}
		if safeDiffText != "" {
			lines = append(lines, "### Diff", "", renderFencedBlock(safeDiffText, "diff"))
		} else {
			lines = append(lines, "_No non-exempt diff content._")
		}
	}

	if len(in.InteractionRefs) > 0 {
		lines = append(lines, "", "## Interaction Surface & Repo-Wide References", "")
		for _, ref := range in.InteractionRefs {
			truncNote := ""
			if ref.TimedOut {
				truncNote = " _(timed out)_"
			} else if ref.Truncated {
				truncNote = " _(truncated)_"
			}
			lines = append(lines,
				fmt.Sprintf("### %s (%s)%s", renderInlineCode(prescreens.RedactSecretsInText(ref.Query)), sanitizeInlineControlChars(ref.Source), truncNote),
				"",
			)
			if len(ref.Matches) > 0 {
				refBody := prescreens.RedactSecretsInText(strings.Join(ref.Matches, "\n"))
				lines = append(lines, renderFencedBlock(refBody, "text"))
			} else if ref.TimedOut {
				lines = append(lines, "_Matches omitted due to grep query timeout._")
			} else if ref.Truncated {
				lines = append(lines, "_Matches omitted due to 32 KiB reference cap._")
			} else {
				lines = append(lines, "_No matches._")
			}
			lines = append(lines, "")
		}
	}

	lines = append(lines, "")
	return strings.Join(lines, "\n")
}
