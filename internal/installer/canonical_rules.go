package installer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/markers"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const (
	// CanonicalRulesMaxPointerLines is the maximum number of non-empty unmanaged
	// prose lines permitted in a secondary harness instruction file before it is
	// flagged as duplicated non-pointer rules prose.
	CanonicalRulesMaxPointerLines = 6

	// CanonicalRulesMaxPointerBytes is the maximum byte length of trimmed
	// unmanaged prose permitted in a secondary harness instruction file before
	// it is flagged as duplicated non-pointer rules prose.
	CanonicalRulesMaxPointerBytes = 500
)

// CanonicalRulesOptions configures CheckCanonicalRules.
type CanonicalRulesOptions struct {
	StrictCanonical bool
	Config          *config.Config
	HomeDir         string
	Env             map[string]string
	Platform        string
}

// CanonicalRuleViolation records one secondary harness instruction file that
// duplicates canonical headings or exceeds the unmanaged pointer threshold.
type CanonicalRuleViolation struct {
	Path               string   `json:"path"`
	DuplicateHeadings  []string `json:"duplicate_headings"`
	UnmanagedLines     int      `json:"unmanaged_lines"`
	UnmanagedBytes     int      `json:"unmanaged_bytes"`
	ExceedsPointerSize bool     `json:"exceeds_pointer_size"`
	Detail             string   `json:"detail"`
}

// RedactedCopy returns a deep, non-mutating copy of CanonicalRuleViolation with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (v CanonicalRuleViolation) RedactedCopy() CanonicalRuleViolation {
	return CanonicalRuleViolation{
		Path:               prescreens.RedactSecretsInText(v.Path),
		DuplicateHeadings:  prescreens.RedactStringSlice(v.DuplicateHeadings),
		UnmanagedLines:     v.UnmanagedLines,
		UnmanagedBytes:     v.UnmanagedBytes,
		ExceedsPointerSize: v.ExceedsPointerSize,
		Detail:             prescreens.RedactSecretsInText(v.Detail),
	}
}

// MarshalJSON serializes CanonicalRuleViolation with SetEscapeHTML(false),
// guaranteed non-nil slices, and defense-in-depth secret redaction.
func (v CanonicalRuleViolation) MarshalJSON() ([]byte, error) {
	type canonicalRuleViolationAlias CanonicalRuleViolation
	return prescreens.MarshalJSONNoEscape(canonicalRuleViolationAlias(v.RedactedCopy()))
}

// CanonicalRulesResult is the structured result returned by CheckCanonicalRules.
type CanonicalRulesResult struct {
	OK            bool                     `json:"ok"`
	Mode          string                   `json:"mode"`
	Status        string                   `json:"status"`
	CanonicalFile string                   `json:"canonical_file"`
	CheckedFiles  []string                 `json:"checked_files"`
	Violations    []CanonicalRuleViolation `json:"violations"`
	Detail        string                   `json:"detail"`
}

// RedactedCopy returns a deep, non-mutating copy of CanonicalRulesResult with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (r *CanonicalRulesResult) RedactedCopy() CanonicalRulesResult {
	if r == nil {
		return CanonicalRulesResult{
			CheckedFiles: []string{},
			Violations:   []CanonicalRuleViolation{},
		}
	}
	viols := make([]CanonicalRuleViolation, len(r.Violations))
	for i, v := range r.Violations {
		viols[i] = v.RedactedCopy()
	}
	return CanonicalRulesResult{
		OK:            r.OK,
		Mode:          prescreens.RedactSecretsInText(r.Mode),
		Status:        prescreens.RedactSecretsInText(r.Status),
		CanonicalFile: prescreens.RedactSecretsInText(r.CanonicalFile),
		CheckedFiles:  prescreens.RedactStringSlice(r.CheckedFiles),
		Violations:    viols,
		Detail:        prescreens.RedactSecretsInText(r.Detail),
	}
}

// MarshalJSON serializes CanonicalRulesResult with SetEscapeHTML(false),
// guaranteed non-nil slices, and defense-in-depth secret redaction.
func (r CanonicalRulesResult) MarshalJSON() ([]byte, error) {
	type canonicalRulesResultAlias CanonicalRulesResult
	return prescreens.MarshalJSONNoEscape(canonicalRulesResultAlias(r.RedactedCopy()))
}

func harnessRepoRuleCandidates(cfg *config.Config) []string {
	allCfg := &config.Config{
		Harnesses:             harnesses.CanonicalIDs(),
		AntigravityFile:       "GEMINI.md",
		JunieLegacyGuidelines: true,
	}
	seen := make(map[string]bool)
	out := make([]string, 0, 8)
	add := func(rel string) {
		if rel == "" || seen[rel] {
			return
		}
		seen[rel] = true
		out = append(out, rel)
	}

	for _, target := range harnesses.RepoManagedTargets(allCfg) {
		add(target.RelPath)
	}
	for _, spec := range harnesses.AllSpecs() {
		if spec.ID == "cursor" {
			add(".cursor/rules/stewardkit.mdc")
		}
	}
	if cfg != nil && strings.TrimSpace(cfg.AntigravityFile) != "" {
		if rel, err := config.ValidateRelPath(cfg.AntigravityFile, "antigravity_file", false); err == nil {
			add(rel)
		}
	}
	return out
}

func readOptionalRuleFileInRoot(rootHandle *os.Root, root, relPath string) (content string, exists bool, err error) {
	if _, err := fsutil.EnsureContained(root, relPath); err != nil {
		return "", false, &config.ConfigError{Msg: err.Error(), Err: err}
	}
	if err := validateExistingAncestorDirs(rootHandle, relPath); err != nil {
		return "", false, err
	}
	info, lerr := rootHandle.Lstat(relPath)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, &config.ConfigError{
			Msg: fmt.Sprintf("unable to inspect rule file %s: %s", prescreens.RedactSecretsInText(relPath), prescreens.RedactSecretsInText(lerr.Error())),
			Err: lerr,
		}
	}
	if fsutil.IsInfoSymlinkOrJunction(info) || !info.Mode().IsRegular() {
		return "", false, &config.ConfigError{
			Msg: fmt.Sprintf("rule file path is not a regular file (symlink or non-regular file rejected): %s", prescreens.RedactSecretsInText(relPath)),
		}
	}
	text, rerr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, relPath, relPath, MaxManagedFileBytes)
	if rerr != nil {
		return "", false, &config.ConfigError{Msg: rerr.Error(), Err: rerr}
	}
	return text, true, nil
}

func stripLeadingFrontmatter(text string) string {
	if loc := emptyFMOnlyRE.FindStringIndex(text); loc != nil {
		return text[loc[1]:]
	}
	if loc := fmOnlyRE.FindStringIndex(text); loc != nil {
		return text[loc[1]:]
	}
	return text
}

func parseCodeFenceOpen(line string) (byte, int, bool) {
	trimmed := strings.TrimLeft(line, " ")
	if len(line)-len(trimmed) > 3 || len(trimmed) == 0 {
		return 0, 0, false
	}
	ch := trimmed[0]
	if ch != '`' && ch != '~' {
		return 0, 0, false
	}
	run := 0
	for run < len(trimmed) && trimmed[run] == ch {
		run++
	}
	if run < 3 {
		return 0, 0, false
	}
	if ch == '`' && strings.IndexByte(trimmed[run:], '`') >= 0 {
		return 0, 0, false
	}
	return ch, run, true
}

func isCodeFenceClose(line string, fenceChar byte, fenceLen int) bool {
	trimmed := strings.TrimLeft(line, " ")
	if len(line)-len(trimmed) > 3 || len(trimmed) == 0 || trimmed[0] != fenceChar {
		return false
	}
	run := 0
	for run < len(trimmed) && trimmed[run] == fenceChar {
		run++
	}
	return run >= fenceLen && strings.Trim(trimmed[run:], " \t") == ""
}

func stripHTMLCommentsFromLine(line string, inComment bool) (string, bool) {
	if !inComment && !strings.Contains(line, "<!--") {
		return line, false
	}
	var b strings.Builder
	b.Grow(len(line))
	i := 0
	for i < len(line) {
		if inComment {
			endIdx := strings.Index(line[i:], "-->")
			if endIdx < 0 {
				return b.String(), true
			}
			i += endIdx + 3
			inComment = false
			continue
		}
		startIdx := strings.Index(line[i:], "<!--")
		if startIdx < 0 {
			b.WriteString(line[i:])
			break
		}
		b.WriteString(line[i : i+startIdx])
		i += startIdx + 4
		inComment = true
	}
	return b.String(), inComment
}

func normalizeH2Heading(trimmedLine string) (display, key string, ok bool) {
	if !strings.HasPrefix(trimmedLine, "##") || len(trimmedLine) < 3 {
		return "", "", false
	}
	if trimmedLine[2] != ' ' && trimmedLine[2] != '\t' {
		return "", "", false
	}
	title := strings.TrimSpace(trimmedLine[2:])
	title = strings.TrimSpace(strings.TrimRight(title, "#"))
	if title == "" {
		return "", "", false
	}
	return title, strings.ToLower(title), true
}

type unmanagedRuleAnalysis struct {
	nonEmptyLines int
	unmanagedByte int
	h2Keys        map[string]string // lower key -> display title
	h2Order       []string          // lower keys in encounter order
}

func analyzeUnmanagedRules(rawText, relPath string) (unmanagedRuleAnalysis, error) {
	normalized := strings.TrimPrefix(rawText, "\xef\xbb\xbf")
	normalized = strings.ReplaceAll(normalized, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	normalized = stripLeadingFrontmatter(normalized)

	stripped, _, err := markers.RemoveManagedBlock(normalized, relPath)
	if err != nil {
		return unmanagedRuleAnalysis{}, err
	}

	out := unmanagedRuleAnalysis{
		h2Keys: make(map[string]string),
	}
	var nonEmpty []string
	var inFence bool
	var fenceChar byte
	var fenceLen int
	inComment := false

	for _, rawLine := range strings.Split(stripped, "\n") {
		if inFence {
			if isCodeFenceClose(rawLine, fenceChar, fenceLen) {
				inFence = false
			}
			if trimmed := strings.TrimSpace(rawLine); trimmed != "" {
				nonEmpty = append(nonEmpty, trimmed)
			}
			continue
		}
		if !inComment {
			if ch, run, opened := parseCodeFenceOpen(rawLine); opened {
				inFence = true
				fenceChar = ch
				fenceLen = run
				nonEmpty = append(nonEmpty, strings.TrimSpace(rawLine))
				continue
			}
		}

		cleanLine, nextComment := stripHTMLCommentsFromLine(rawLine, inComment)
		inComment = nextComment
		trimmed := strings.TrimSpace(cleanLine)
		if trimmed == "" {
			continue
		}
		nonEmpty = append(nonEmpty, trimmed)
		if display, key, isH2 := normalizeH2Heading(trimmed); isH2 {
			if _, exists := out.h2Keys[key]; !exists {
				out.h2Keys[key] = display
				out.h2Order = append(out.h2Order, key)
			}
		}
	}

	out.nonEmptyLines = len(nonEmpty)
	if len(nonEmpty) > 0 {
		out.unmanagedByte = len(strings.Join(nonEmpty, "\n"))
	}
	return out, nil
}

func buildCanonicalViolation(relPath, canonicalFile string, sec unmanagedRuleAnalysis, canonKeys map[string]string) (CanonicalRuleViolation, bool) {
	var dupHeadings []string
	for _, key := range sec.h2Order {
		if _, duplicated := canonKeys[key]; duplicated {
			dupHeadings = append(dupHeadings, sec.h2Keys[key])
		}
	}
	exceeds := sec.nonEmptyLines > CanonicalRulesMaxPointerLines || sec.unmanagedByte > CanonicalRulesMaxPointerBytes
	if len(dupHeadings) == 0 && !exceeds {
		return CanonicalRuleViolation{}, false
	}

	var reasons []string
	if len(dupHeadings) > 0 {
		reasons = append(reasons, fmt.Sprintf("duplicates canonical ## heading(s) from %s: %s", canonicalFile, strings.Join(dupHeadings, ", ")))
	}
	if exceeds {
		reasons = append(reasons, fmt.Sprintf("unmanaged prose exceeds pointer threshold (%d lines / %d bytes; max %d lines / %d bytes)", sec.nonEmptyLines, sec.unmanagedByte, CanonicalRulesMaxPointerLines, CanonicalRulesMaxPointerBytes))
	}
	if dupHeadings == nil {
		dupHeadings = []string{}
	}
	return CanonicalRuleViolation{
		Path:               relPath,
		DuplicateHeadings:  dupHeadings,
		UnmanagedLines:     sec.nonEmptyLines,
		UnmanagedBytes:     sec.unmanagedByte,
		ExceedsPointerSize: exceeds,
		Detail:             fmt.Sprintf("%s: %s — keep unmanaged rules in %s and leave only a short pointer here", relPath, strings.Join(reasons, "; "), canonicalFile),
	}, true
}

// CheckCanonicalRules checks that unmanaged repository rules live in one canonical
// instruction file (`AGENTS.md`, or `GEMINI.md` for Antigravity-only repos) and
// are not duplicated across secondary harness instruction files discovered from
// `internal/harnesses`. Enforces `config.ModeExcluded` fail-closed.
func CheckCanonicalRules(ctx context.Context, repoRoot string, opts CanonicalRulesOptions) (*CanonicalRulesResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	root, err := resolveRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	cfg := opts.Config
	if cfg == nil {
		resolved, loadErr := config.ResolveWithSources(ctx, root, config.LoadOptions{
			HomeDir:  opts.HomeDir,
			Env:      opts.Env,
			Platform: opts.Platform,
		})
		if loadErr != nil {
			return nil, loadErr
		}
		cfg = resolved.Config
	}

	if cfg.Mode == config.ModeExcluded {
		return nil, &config.ConfigError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject {
		return &CanonicalRulesResult{
			OK:           true,
			Mode:         cfg.Mode,
			Status:       checks.StatusPass,
			CheckedFiles: []string{},
			Violations:   []CanonicalRuleViolation{},
			Detail:       "global mode: canonical repo rules check skipped",
		}, nil
	}

	rootExists, err := dirExists(root)
	if err != nil {
		return nil, err
	}
	if !rootExists {
		return &CanonicalRulesResult{
			OK:           true,
			Mode:         cfg.Mode,
			Status:       checks.StatusPass,
			CheckedFiles: []string{},
			Violations:   []CanonicalRuleViolation{},
			Detail:       "skipped: no canonical rules file",
		}, nil
	}

	rootHandle, err := os.OpenRoot(root)
	if err != nil {
		return nil, &config.ConfigError{
			Msg: fmt.Sprintf("unable to open repository root %s: %v", prescreens.RedactSecretsInText(root), err),
			Err: err,
		}
	}
	defer rootHandle.Close()

	canonicalFile := ""
	canonicalText := ""
	for _, cand := range []string{"AGENTS.md", "GEMINI.md"} {
		text, exists, rerr := readOptionalRuleFileInRoot(rootHandle, root, cand)
		if rerr != nil {
			return nil, rerr
		}
		if exists {
			canonicalFile = cand
			canonicalText = text
			break
		}
	}
	if canonicalFile == "" {
		return &CanonicalRulesResult{
			OK:           true,
			Mode:         cfg.Mode,
			Status:       checks.StatusPass,
			CheckedFiles: []string{},
			Violations:   []CanonicalRuleViolation{},
			Detail:       "skipped: no canonical rules file",
		}, nil
	}

	canonAnalysis, err := analyzeUnmanagedRules(canonicalText, canonicalFile)
	if err != nil {
		return nil, err
	}

	candidates := harnessRepoRuleCandidates(cfg)
	checkedFiles := make([]string, 0, len(candidates))
	violations := make([]CanonicalRuleViolation, 0)

	for _, relPath := range candidates {
		if relPath == canonicalFile {
			continue
		}
		secText, exists, rerr := readOptionalRuleFileInRoot(rootHandle, root, relPath)
		if rerr != nil {
			return nil, rerr
		}
		if !exists {
			continue
		}
		checkedFiles = append(checkedFiles, relPath)
		secAnalysis, aerr := analyzeUnmanagedRules(secText, relPath)
		if aerr != nil {
			return nil, aerr
		}
		if viol, found := buildCanonicalViolation(relPath, canonicalFile, secAnalysis, canonAnalysis.h2Keys); found {
			violations = append(violations, viol)
		}
	}

	slices.Sort(checkedFiles)

	if len(violations) == 0 {
		return &CanonicalRulesResult{
			OK:            true,
			Mode:          cfg.Mode,
			Status:        checks.StatusPass,
			CanonicalFile: canonicalFile,
			CheckedFiles:  checkedFiles,
			Violations:    violations,
			Detail:        fmt.Sprintf("canonical rules clean (%s; %d secondary file(s) checked)", canonicalFile, len(checkedFiles)),
		}, nil
	}

	violPaths := make([]string, len(violations))
	for i, v := range violations {
		violPaths[i] = v.Path
	}
	status := checks.StatusWarn
	ok := true
	if opts.StrictCanonical {
		status = checks.StatusFail
		ok = false
	}
	return &CanonicalRulesResult{
		OK:            ok,
		Mode:          cfg.Mode,
		Status:        status,
		CanonicalFile: canonicalFile,
		CheckedFiles:  checkedFiles,
		Violations:    violations,
		Detail:        fmt.Sprintf("unmanaged rules duplicated outside %s in %d secondary file(s): %s", canonicalFile, len(violations), strings.Join(violPaths, ", ")),
	}, nil
}
