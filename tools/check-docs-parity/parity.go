package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/cli"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

const (
	maxDocFileBytes int64 = 4 << 20 // 4 MiB bounded read cap
)

const (
	checkCLICommands         = "cli_commands"
	checkConfigSchema        = "config_schema"
	checkHarnessesBlueprints = "harnesses_and_blueprints"
	checkPRTargetRules       = "pr_target_rules"
	checkNoLegacyPythonDrift = "no_legacy_python_drift"
	fileConfigDoc            = "docs/configuration.md"
	fileHowItWorksDoc        = "docs/how-it-works.md"
	fileIntentDoc            = "docs/intent.md"
	fileREADME               = "README.md"
	fileAgentsMD             = "AGENTS.md"
	fileRulesAgentsMD        = "rules/AGENTS.md"
	fileStewardInitSkill     = "skills/steward-init/SKILL.md"
	fileCheckPRTargetGo      = "tools/check-pr-target/check.go"
)

var (
	legacyDriftRE = regexp.MustCompile(
		`(?i)(?:\b(?:uvx\s+stewardkit|pipx\s+install\s+stewardkit|pip\s+install\s+stewardkit)\b|src/stewardkit/)`,
	)
	headingLineRE              = regexp.MustCompile(`^(#{1,6})\s+(.+?)\s*$`)
	mdFenceRE                  = regexp.MustCompile("^\\s*(`{3,}|~{3,})")
	codeSpanRE                 = regexp.MustCompile("`([^`\\r\\n]+)`")
	stewardkitCmdGroupRE       = regexp.MustCompile(`\bstewardkit\s+([a-z][a-z0-9-]*(?:\s+[a-z][a-z0-9-]*)*)\s*(?:\{([^}\r\n]+)\}|\[([^\]\r\n]*\|[^\]\r\n]*)\])`)
	stewardkitCmdPlainRE       = regexp.MustCompile(`\bstewardkit\s+([a-z][a-z0-9-]*(?:\s+[a-z][a-z0-9-]*)*)`)
	headingStewardkitSectionRE = regexp.MustCompile(`\[stewardkit(?:\.([a-z][a-z0-9_]*))?\]`)
	tomlSectionHeaderRE        = regexp.MustCompile(`^\s*\[stewardkit(?:\.([a-z][a-z0-9_]*))?\]\s*(?:#.*)?$`)
	tomlKeyAssignRE            = regexp.MustCompile(`^\s*#?\s*([a-z][a-z0-9_]*)\s*=`)
	sectionBraceKeysRE         = regexp.MustCompile(`\b([a-z][a-z0-9_]*)\.\{([^}\r\n]+)\}`)
	dottedKeyRE                = regexp.MustCompile(`\b([a-z][a-z0-9_]*)\.([a-z][a-z0-9_]*)\b`)
	cmdTokenRE                 = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	identTokenRE               = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
)

// Violation describes a single documentation-vs-code parity failure.
type Violation struct {
	Check   string `json:"check"`
	File    string `json:"file"`
	Line    int    `json:"line,omitempty"`
	Symbol  string `json:"symbol,omitempty"`
	Message string `json:"message"`
}

// CheckSummary summarizes one deterministic parity check.
type CheckSummary struct {
	Name       string      `json:"name"`
	OK         bool        `json:"ok"`
	Checked    int         `json:"checked"`
	Violations []Violation `json:"violations"`
}

// ParityReport is the structured JSON output of check-docs-parity.
type ParityReport struct {
	OK           bool           `json:"ok"`
	Repo         string         `json:"repo"`
	CheckedFiles []string       `json:"checked_files"`
	Checks       []CheckSummary `json:"checks"`
	Violations   []Violation    `json:"violations"`
}

type repoReader struct {
	rootHandle *os.Root
	cache      map[string]string
	checked    map[string]bool
}

func newRepoReader(rootHandle *os.Root) *repoReader {
	return &repoReader{
		rootHandle: rootHandle,
		cache:      make(map[string]string),
		checked:    make(map[string]bool),
	}
}

func (r *repoReader) readFile(relPath string) (string, error) {
	if cached, ok := r.cache[relPath]; ok {
		return cached, nil
	}
	content, err := fsutil.ReadRegularUTF8InOpenRoot(r.rootHandle, relPath, relPath, maxDocFileBytes)
	if err != nil {
		return "", err
	}
	r.cache[relPath] = content
	r.checked[relPath] = true
	return content, nil
}

func (r *repoReader) checkedFilesSorted() []string {
	out := make([]string, 0, len(r.checked))
	for p := range r.checked {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// listStewardSkillDocs enumerates `skills/steward-*/SKILL.md` strictly inside
// rootHandle without using filepath.Walk/WalkDir or following symlinks/junctions.
func listStewardSkillDocs(rootHandle *os.Root) ([]string, error) {
	linfo, err := rootHandle.Lstat("skills")
	if err != nil {
		return nil, err
	}
	if fsutil.IsInfoSymlinkOrJunction(linfo) {
		return nil, fmt.Errorf("%w: skills", fsutil.ErrSymlinkOrJunction)
	}
	if !linfo.IsDir() {
		return nil, fmt.Errorf("skills is not a directory")
	}

	dir, err := rootHandle.Open("skills")
	if err != nil {
		return nil, err
	}
	defer dir.Close()

	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}

	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "steward-") {
			continue
		}
		subRel := "skills/" + name
		subInfo, statErr := rootHandle.Lstat(subRel)
		if statErr != nil {
			return nil, fmt.Errorf("inspect %s: %w", subRel, statErr)
		}
		if fsutil.IsInfoSymlinkOrJunction(subInfo) {
			return nil, fmt.Errorf("%w: %s", fsutil.ErrSymlinkOrJunction, subRel)
		}
		if !subInfo.IsDir() {
			continue
		}
		paths = append(paths, subRel+"/SKILL.md")
	}
	sort.Strings(paths)
	return paths, nil
}

// CheckDocsParity runs all 5 deterministic docs-vs-code parity checks against repoPath.
func CheckDocsParity(repoPath string) (ParityReport, error) {
	if strings.TrimSpace(repoPath) == "" {
		return ParityReport{}, errors.New("--repo path must not be empty")
	}
	resolvedRepo, err := fsutil.ResolveDirStrictCycles(repoPath)
	if err != nil {
		return ParityReport{}, fmt.Errorf("resolve repo directory %s: %w", repoPath, err)
	}
	rootHandle, err := os.OpenRoot(resolvedRepo)
	if err != nil {
		return ParityReport{}, fmt.Errorf("open repo root %s: %w", resolvedRepo, err)
	}
	defer rootHandle.Close()

	reader := newRepoReader(rootHandle)

	checks := make([]CheckSummary, 0, 5)
	checks = append(checks,
		runCLICommandsCheck(reader),
		runConfigSchemaCheck(reader),
		runHarnessesAndBlueprintsCheck(reader),
		runPRTargetRulesCheck(reader),
		runLegacyPythonDriftCheck(reader),
	)

	allViolations := make([]Violation, 0)
	allOK := true
	for _, chk := range checks {
		if !chk.OK {
			allOK = false
		}
		allViolations = append(allViolations, chk.Violations...)
	}

	return ParityReport{
		OK:           allOK,
		Repo:         resolvedRepo,
		CheckedFiles: reader.checkedFilesSorted(),
		Checks:       checks,
		Violations:   allViolations,
	}, nil
}

// ============================================================================
// Check 1 — Cobra CLI Commands & Subcommands
// ============================================================================

func collectCLICommands() (topGroups []string, allPaths []string) {
	root := cli.NewApp(io.Discard, io.Discard).NewRootCommand()
	topSet := make(map[string]bool)
	pathSet := make(map[string]bool)

	var walk func(cmd *cobra.Command, depth int)
	walk = func(cmd *cobra.Command, depth int) {
		for _, child := range cmd.Commands() {
			name := child.Name()
			if child.Hidden || name == "" || name == "help" || name == "completion" {
				continue
			}
			fullPath := strings.TrimSpace(strings.TrimPrefix(child.CommandPath(), root.Name()))
			if fullPath == "" {
				continue
			}
			if depth == 0 {
				topSet[name] = true
			}
			pathSet[fullPath] = true
			walk(child, depth+1)
		}
	}
	walk(root, 0)

	topGroups = sortedKeys(topSet)
	allPaths = sortedKeys(pathSet)
	return topGroups, allPaths
}

func extractDocumentedCommands(docText string) map[string]bool {
	found := make(map[string]bool)

	addPrefixChain := func(tokens []string) {
		limit := len(tokens)
		if limit > 4 {
			limit = 4
		}
		for k := 1; k <= limit; k++ {
			found[strings.Join(tokens[:k], " ")] = true
		}
	}

	// Expand grouped forms like:
	//   `stewardkit hooks harness {install, check}`
	//   `stewardkit skills cache [list | prune | clear]`
	for _, m := range stewardkitCmdGroupRE.FindAllStringSubmatch(docText, -1) {
		prefixTokens := strings.Fields(m[1])
		if len(prefixTokens) == 0 {
			continue
		}
		addPrefixChain(prefixTokens)
		groupBody := m[2]
		if groupBody == "" {
			groupBody = m[3]
		}
		parts := strings.FieldsFunc(groupBody, func(r rune) bool {
			return r == ',' || r == '|'
		})
		prefixStr := strings.Join(prefixTokens, " ")
		for _, raw := range parts {
			tok := strings.TrimSpace(raw)
			if cmdTokenRE.MatchString(tok) {
				found[prefixStr+" "+tok] = true
			}
		}
	}

	// Capture plain command chains like `stewardkit findings record [repo]`.
	for _, m := range stewardkitCmdPlainRE.FindAllStringSubmatch(docText, -1) {
		tokens := strings.Fields(m[1])
		if len(tokens) == 0 {
			continue
		}
		addPrefixChain(tokens)
	}

	return found
}

func extractReferencedTopCommands(docText string) map[string]bool {
	found := make(map[string]bool)
	for cmd := range extractDocumentedCommands(docText) {
		if first, _, _ := strings.Cut(cmd, " "); cmdTokenRE.MatchString(first) {
			found[first] = true
		}
	}
	for _, m := range codeSpanRE.FindAllStringSubmatch(docText, -1) {
		fields := strings.Fields(strings.TrimSpace(m[1]))
		if len(fields) == 0 {
			continue
		}
		tok := fields[0]
		if tok == "stewardkit" && len(fields) >= 2 {
			tok = fields[1]
		}
		if cmdTokenRE.MatchString(tok) {
			found[tok] = true
		}
	}
	return found
}

func runCLICommandsCheck(reader *repoReader) CheckSummary {
	topGroups, allPaths := collectCLICommands()
	violations := make([]Violation, 0)
	checked := len(allPaths) + len(topGroups)

	cfgDoc, cfgErr := reader.readFile(fileConfigDoc)
	if cfgErr != nil {
		violations = append(violations, Violation{
			Check:   checkCLICommands,
			File:    fileConfigDoc,
			Message: fmt.Sprintf("unable to read %s: %v", fileConfigDoc, cfgErr),
		})
	} else {
		documented := extractDocumentedCommands(cfgDoc)
		for _, cmdPath := range allPaths {
			if !documented[cmdPath] {
				violations = append(violations, Violation{
					Check:   checkCLICommands,
					File:    fileConfigDoc,
					Symbol:  cmdPath,
					Message: fmt.Sprintf("CLI command `stewardkit %s` is not documented in %s", cmdPath, fileConfigDoc),
				})
			}
		}
	}

	initSkill, initErr := reader.readFile(fileStewardInitSkill)
	if initErr != nil {
		violations = append(violations, Violation{
			Check:   checkCLICommands,
			File:    fileStewardInitSkill,
			Message: fmt.Sprintf("unable to read %s: %v", fileStewardInitSkill, initErr),
		})
	} else {
		referenced := extractReferencedTopCommands(initSkill)
		for _, grp := range topGroups {
			if !referenced[grp] {
				violations = append(violations, Violation{
					Check:   checkCLICommands,
					File:    fileStewardInitSkill,
					Symbol:  grp,
					Message: fmt.Sprintf("top-level CLI command group `%s` is not referenced in %s", grp, fileStewardInitSkill),
				})
			}
		}
	}

	return CheckSummary{
		Name:       checkCLICommands,
		OK:         len(violations) == 0,
		Checked:    checked,
		Violations: violations,
	}
}

// ============================================================================
// Check 2 — Config Schema Keys & 8-Key Personal/Machine Allowlist
// ============================================================================

func collectStructSchemaKeys(t reflect.Type, prefix string) []string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil
	}
	out := make([]string, 0, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("toml")
		if tag == "" {
			tag = f.Tag.Get("json")
		}
		if tag == "" || tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name == "" || name == "-" {
			continue
		}
		fullKey := name
		if prefix != "" {
			fullKey = prefix + "." + name
		}
		ft := f.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if ft.Kind() == reflect.Struct {
			out = append(out, collectStructSchemaKeys(ft, fullKey)...)
		} else {
			out = append(out, fullKey)
		}
	}
	return out
}

func collectAllConfigSchemaKeys() []string {
	keySet := make(map[string]bool)
	for _, k := range collectStructSchemaKeys(reflect.TypeOf(config.ConfigDict{}), "") {
		keySet[k] = true
	}
	for _, k := range collectStructSchemaKeys(reflect.TypeOf(config.ProjectlessConfig{}), "projectless") {
		keySet[k] = true
	}
	return sortedKeys(keySet)
}

func collectLocalAllowlistKeys() ([]string, error) {
	keySet := make(map[string]bool)
	for k := range config.LocalAllowedStewardkitKeys {
		keySet[k] = true
	}
	tableMap := map[string]map[string]bool{
		"git":     config.LocalAllowedGitKeys,
		"docs":    config.LocalAllowedDocsKeys,
		"hygiene": config.LocalAllowedHygieneKeys,
	}
	for tbl := range config.LocalAllowedTables {
		allowed, ok := tableMap[tbl]
		if !ok {
			return nil, fmt.Errorf("config.LocalAllowedTables contains unmapped table %q", tbl)
		}
		for k := range allowed {
			keySet[tbl+"."+k] = true
		}
	}
	return sortedKeys(keySet), nil
}

func extractDocumentedConfigKeys(docText string) (sectionedKeys map[string]bool, bareCodeKeys map[string]bool) {
	sectionedKeys = make(map[string]bool)
	bareCodeKeys = make(map[string]bool)

	lines := splitLinesLF(docText)
	inFence := false
	fenceChar := byte(0)
	fenceLen := 0
	inStewardkitTOML := false
	tomlSection := ""

	mdSectionActive := false
	mdSectionLevel := 0
	mdSectionName := ""

	addKey := func(section, key string) {
		if !identTokenRE.MatchString(key) {
			return
		}
		if section == "" {
			sectionedKeys[key] = true
			bareCodeKeys[key] = true
		} else {
			sectionedKeys[section+"."+key] = true
		}
	}

	for _, line := range lines {
		if fm := mdFenceRE.FindStringSubmatch(line); len(fm) == 2 {
			marker := fm[1]
			if !inFence {
				inFence = true
				fenceChar = marker[0]
				fenceLen = len(marker)
				inStewardkitTOML = false
				tomlSection = ""
				continue
			}
			if marker[0] == fenceChar && len(marker) >= fenceLen && strings.TrimSpace(line[len(fm[0]):]) == "" {
				inFence = false
				fenceChar = 0
				fenceLen = 0
				inStewardkitTOML = false
				tomlSection = ""
				continue
			}
		}

		if inFence {
			trimmed := strings.TrimSpace(line)
			if sm := tomlSectionHeaderRE.FindStringSubmatch(line); len(sm) == 2 {
				inStewardkitTOML = true
				tomlSection = sm[1]
				continue
			}
			if strings.HasPrefix(trimmed, "[") {
				inStewardkitTOML = false
				tomlSection = ""
				continue
			}
			if inStewardkitTOML {
				if km := tomlKeyAssignRE.FindStringSubmatch(line); len(km) == 2 {
					addKey(tomlSection, km[1])
				}
			}
			continue
		}

		// Track Markdown headings announcing [stewardkit] or [stewardkit.<section>].
		if hm := headingLineRE.FindStringSubmatch(line); len(hm) == 3 {
			lvl := len(hm[1])
			title := hm[2]
			if sm := headingStewardkitSectionRE.FindStringSubmatch(title); len(sm) == 2 {
				mdSectionActive = true
				mdSectionLevel = lvl
				mdSectionName = sm[1]
			} else if mdSectionActive && lvl <= mdSectionLevel {
				mdSectionActive = false
				mdSectionLevel = 0
				mdSectionName = ""
			}
		}

		// Record explicit dotted keys (`section.key`) anywhere outside fenced blocks.
		for _, dm := range dottedKeyRE.FindAllStringSubmatch(line, -1) {
			addKey(dm[1], dm[2])
		}

		// Record brace-grouped keys (`docs.{timezone,clock_format}`).
		for _, bm := range sectionBraceKeysRE.FindAllStringSubmatch(line, -1) {
			sec := bm[1]
			for _, raw := range strings.Split(bm[2], ",") {
				addKey(sec, strings.TrimSpace(raw))
			}
		}

		// Record bare inline code tokens (`orchestration_mode`, etc.) for top-level keys.
		for _, cm := range codeSpanRE.FindAllStringSubmatch(line, -1) {
			tok := strings.TrimSpace(cm[1])
			if identTokenRE.MatchString(tok) {
				bareCodeKeys[tok] = true
			}
		}

		// Parse Markdown table rows for key-by-key reference tables.
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "|") {
			rawCells := strings.Split(strings.Trim(trimmed, "|"), "|")
			if len(rawCells) >= 2 {
				cell0 := strings.TrimSpace(rawCells[0])
				cell1 := strings.TrimSpace(rawCells[1])
				if sm := headingStewardkitSectionRE.FindStringSubmatch(cell0); len(sm) == 2 {
					for _, cm := range codeSpanRE.FindAllStringSubmatch(cell1, -1) {
						addKey(sm[1], strings.TrimSpace(cm[1]))
					}
				} else if mdSectionActive {
					for _, cm := range codeSpanRE.FindAllStringSubmatch(cell0, -1) {
						addKey(mdSectionName, strings.TrimSpace(cm[1]))
					}
				}
			}
		}
	}

	return sectionedKeys, bareCodeKeys
}

func configKeyDocumented(key string, sectionedKeys, bareCodeKeys map[string]bool) bool {
	if sectionedKeys[key] {
		return true
	}
	if !strings.Contains(key, ".") && bareCodeKeys[key] {
		return true
	}
	return false
}

func runConfigSchemaCheck(reader *repoReader) CheckSummary {
	schemaKeys := collectAllConfigSchemaKeys()
	localKeys, allowErr := collectLocalAllowlistKeys()
	violations := make([]Violation, 0)

	if allowErr != nil {
		violations = append(violations, Violation{
			Check:   checkConfigSchema,
			File:    "internal/config/schema.go",
			Message: allowErr.Error(),
		})
	}

	checked := len(schemaKeys) + 2*len(localKeys)

	cfgDoc, cfgErr := reader.readFile(fileConfigDoc)
	if cfgErr != nil {
		violations = append(violations, Violation{
			Check:   checkConfigSchema,
			File:    fileConfigDoc,
			Message: fmt.Sprintf("unable to read %s: %v", fileConfigDoc, cfgErr),
		})
	} else {
		secKeys, bareKeys := extractDocumentedConfigKeys(cfgDoc)
		for _, key := range schemaKeys {
			if !configKeyDocumented(key, secKeys, bareKeys) {
				violations = append(violations, Violation{
					Check:   checkConfigSchema,
					File:    fileConfigDoc,
					Symbol:  key,
					Message: fmt.Sprintf("config schema key `%s` is not documented in %s", key, fileConfigDoc),
				})
			}
		}

		// Scope the 8-key local-override check to the Allowlisted Local Keys (or
		// enclosing Local Repo Overrides) section when present, excluding individual
		// `[stewardkit.*]` table reference headings.
		localScope := cfgDoc
		if sec, found := extractMarkdownSection(cfgDoc, func(title string) bool {
			if headingStewardkitSectionRE.MatchString(title) {
				return false
			}
			lower := strings.ToLower(title)
			return strings.Contains(lower, "local") && strings.Contains(lower, "allowlist")
		}); found {
			localScope = sec
		} else if sec, found := extractMarkdownSection(cfgDoc, func(title string) bool {
			if headingStewardkitSectionRE.MatchString(title) {
				return false
			}
			lower := strings.ToLower(title)
			return strings.Contains(lower, "local") && strings.Contains(lower, "override")
		}); found {
			localScope = sec
		}
		localSecKeys, localBareKeys := extractDocumentedConfigKeys(localScope)
		for _, key := range localKeys {
			if !configKeyDocumented(key, localSecKeys, localBareKeys) {
				violations = append(violations, Violation{
					Check:   checkConfigSchema,
					File:    fileConfigDoc,
					Symbol:  key,
					Message: fmt.Sprintf("local-override allowlisted key `%s` is not documented in %s local overrides section", key, fileConfigDoc),
				})
			}
		}
	}

	initSkill, initErr := reader.readFile(fileStewardInitSkill)
	if initErr != nil {
		violations = append(violations, Violation{
			Check:   checkConfigSchema,
			File:    fileStewardInitSkill,
			Message: fmt.Sprintf("unable to read %s: %v", fileStewardInitSkill, initErr),
		})
	} else {
		initSecKeys, initBareKeys := extractDocumentedConfigKeys(initSkill)
		for _, key := range localKeys {
			if !configKeyDocumented(key, initSecKeys, initBareKeys) {
				violations = append(violations, Violation{
					Check:   checkConfigSchema,
					File:    fileStewardInitSkill,
					Symbol:  key,
					Message: fmt.Sprintf("local-override allowlisted key `%s` is not documented in %s", key, fileStewardInitSkill),
				})
			}
		}
	}

	return CheckSummary{
		Name:       checkConfigSchema,
		OK:         len(violations) == 0,
		Checked:    checked,
		Violations: violations,
	}
}

// ============================================================================
// Check 3 — Harness Registry & Canonical Specialist Blueprints
// ============================================================================

func extractCodeSpanSet(docText string) map[string]bool {
	spans := make(map[string]bool)
	for _, m := range codeSpanRE.FindAllStringSubmatch(docText, -1) {
		tok := strings.TrimSpace(m[1])
		if tok != "" {
			spans[tok] = true
		}
	}
	return spans
}

func containsWordBounded(text, needle string) bool {
	if needle == "" {
		return false
	}
	searchFrom := 0
	for {
		idx := strings.Index(text[searchFrom:], needle)
		if idx < 0 {
			return false
		}
		absStart := searchFrom + idx
		absEnd := absStart + len(needle)
		leftOK := absStart == 0 || !isIdentByte(text[absStart-1])
		rightOK := absEnd == len(text) || !isIdentByte(text[absEnd])
		if leftOK && rightOK {
			return true
		}
		searchFrom = absStart + 1
	}
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func docMentionsHarness(docText string, codeSpans map[string]bool, spec harnesses.Spec) bool {
	if codeSpans[spec.ID] {
		return true
	}
	return containsWordBounded(docText, spec.DisplayName)
}

func runHarnessesAndBlueprintsCheck(reader *repoReader) CheckSummary {
	specs := harnesses.AllSpecs()
	domains := slices.Clone(skills.CanonicalDomains)
	sort.Strings(domains)

	violations := make([]Violation, 0)
	checked := 2*len(specs) + 2*len(domains)

	readme, readmeErr := reader.readFile(fileREADME)
	if readmeErr != nil {
		violations = append(violations, Violation{
			Check:   checkHarnessesBlueprints,
			File:    fileREADME,
			Message: fmt.Sprintf("unable to read %s: %v", fileREADME, readmeErr),
		})
	} else {
		readmeSpans := extractCodeSpanSet(readme)
		for _, spec := range specs {
			if !docMentionsHarness(readme, readmeSpans, spec) {
				violations = append(violations, Violation{
					Check:   checkHarnessesBlueprints,
					File:    fileREADME,
					Symbol:  spec.ID,
					Message: fmt.Sprintf("harness `%s` (%s) is not documented in %s", spec.ID, spec.DisplayName, fileREADME),
				})
			}
		}
	}

	howItWorks, howErr := reader.readFile(fileHowItWorksDoc)
	if howErr != nil {
		violations = append(violations, Violation{
			Check:   checkHarnessesBlueprints,
			File:    fileHowItWorksDoc,
			Message: fmt.Sprintf("unable to read %s: %v", fileHowItWorksDoc, howErr),
		})
	} else {
		howSpans := extractCodeSpanSet(howItWorks)
		for _, spec := range specs {
			if !docMentionsHarness(howItWorks, howSpans, spec) {
				violations = append(violations, Violation{
					Check:   checkHarnessesBlueprints,
					File:    fileHowItWorksDoc,
					Symbol:  spec.ID,
					Message: fmt.Sprintf("harness `%s` (%s) is not documented in %s", spec.ID, spec.DisplayName, fileHowItWorksDoc),
				})
			}
		}
		for _, dom := range domains {
			if !howSpans[dom] {
				violations = append(violations, Violation{
					Check:   checkHarnessesBlueprints,
					File:    fileHowItWorksDoc,
					Symbol:  dom,
					Message: fmt.Sprintf("canonical specialist blueprint domain `%s` is not documented in %s", dom, fileHowItWorksDoc),
				})
			}
		}
	}

	cfgDoc, cfgErr := reader.readFile(fileConfigDoc)
	if cfgErr != nil {
		violations = append(violations, Violation{
			Check:   checkHarnessesBlueprints,
			File:    fileConfigDoc,
			Message: fmt.Sprintf("unable to read %s: %v", fileConfigDoc, cfgErr),
		})
	} else {
		cfgSpans := extractCodeSpanSet(cfgDoc)
		for _, dom := range domains {
			if !cfgSpans[dom] {
				violations = append(violations, Violation{
					Check:   checkHarnessesBlueprints,
					File:    fileConfigDoc,
					Symbol:  dom,
					Message: fmt.Sprintf("canonical specialist blueprint domain `%s` is not documented in %s", dom, fileConfigDoc),
				})
			}
		}
	}

	return CheckSummary{
		Name:       checkHarnessesBlueprints,
		OK:         len(violations) == 0,
		Checked:    checked,
		Violations: violations,
	}
}

// ============================================================================
// Check 4 — tools/check-pr-target Non-Releasable Paths vs. AGENTS.md
// ============================================================================

type prTargetASTPaths struct {
	NonReleasableRootFiles   []string
	NonReleasablePrefixes    []string
	NonReleasableExact       []string
	ReleasableGitHubExact    []string
	ReleasableGitHubPrefixes []string
	FoundVars                map[string]bool
}

func evalStringExpr(expr ast.Expr) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		v, err := strconv.Unquote(e.Value)
		if err != nil {
			return "", false
		}
		return v, true
	case *ast.ParenExpr:
		return evalStringExpr(e.X)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		lhs, lok := evalStringExpr(e.X)
		rhs, rok := evalStringExpr(e.Y)
		if !lok || !rok {
			return "", false
		}
		return lhs + rhs, true
	default:
		return "", false
	}
}

func extractStringsFromCompositeLit(expr ast.Expr) []string {
	cl, ok := expr.(*ast.CompositeLit)
	if !ok {
		return nil
	}
	seen := make(map[string]bool, len(cl.Elts))
	for _, elt := range cl.Elts {
		switch item := elt.(type) {
		case *ast.KeyValueExpr:
			if s, ok := evalStringExpr(item.Key); ok && s != "" {
				seen[s] = true
			}
		default:
			if s, ok := evalStringExpr(item); ok && s != "" {
				seen[s] = true
			}
		}
	}
	return sortedKeys(seen)
}

func parsePRTargetPaths(src string) (prTargetASTPaths, error) {
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, fileCheckPRTargetGo, src, 0)
	if err != nil {
		return prTargetASTPaths{}, fmt.Errorf("parse %s: %w", fileCheckPRTargetGo, err)
	}

	out := prTargetASTPaths{
		FoundVars: make(map[string]bool),
	}

	for _, decl := range parsed.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				switch name.Name {
				case "nonReleasableRootFiles":
					out.FoundVars[name.Name] = true
					out.NonReleasableRootFiles = extractStringsFromCompositeLit(vs.Values[i])
				case "nonReleasablePrefixes":
					out.FoundVars[name.Name] = true
					out.NonReleasablePrefixes = extractStringsFromCompositeLit(vs.Values[i])
				case "nonReleasableExact":
					out.FoundVars[name.Name] = true
					out.NonReleasableExact = extractStringsFromCompositeLit(vs.Values[i])
				case "releasableGitHubExact":
					out.FoundVars[name.Name] = true
					out.ReleasableGitHubExact = extractStringsFromCompositeLit(vs.Values[i])
				case "releasableGitHubPrefixes":
					out.FoundVars[name.Name] = true
					out.ReleasableGitHubPrefixes = extractStringsFromCompositeLit(vs.Values[i])
				}
			}
		}
	}

	return out, nil
}

func sectionMentionsPath(section string, codeSpans map[string]bool, p string) bool {
	if codeSpans[p] {
		return true
	}
	return containsWordBounded(section, p)
}

func runPRTargetRulesCheck(reader *repoReader) CheckSummary {
	violations := make([]Violation, 0)
	checked := 0

	goSrc, goErr := reader.readFile(fileCheckPRTargetGo)
	if goErr != nil {
		violations = append(violations, Violation{
			Check:   checkPRTargetRules,
			File:    fileCheckPRTargetGo,
			Message: fmt.Sprintf("unable to read %s: %v", fileCheckPRTargetGo, goErr),
		})
		return CheckSummary{Name: checkPRTargetRules, OK: false, Checked: 0, Violations: violations}
	}

	extracted, parseErr := parsePRTargetPaths(goSrc)
	if parseErr != nil {
		violations = append(violations, Violation{
			Check:   checkPRTargetRules,
			File:    fileCheckPRTargetGo,
			Message: parseErr.Error(),
		})
		return CheckSummary{Name: checkPRTargetRules, OK: false, Checked: 0, Violations: violations}
	}

	requiredVars := []struct {
		name string
		vals []string
	}{
		{"nonReleasableRootFiles", extracted.NonReleasableRootFiles},
		{"nonReleasablePrefixes", extracted.NonReleasablePrefixes},
		{"nonReleasableExact", extracted.NonReleasableExact},
		{"releasableGitHubExact", extracted.ReleasableGitHubExact},
		{"releasableGitHubPrefixes", extracted.ReleasableGitHubPrefixes},
	}
	for _, rv := range requiredVars {
		if !extracted.FoundVars[rv.name] || len(rv.vals) == 0 {
			violations = append(violations, Violation{
				Check:   checkPRTargetRules,
				File:    fileCheckPRTargetGo,
				Symbol:  rv.name,
				Message: fmt.Sprintf("expected non-empty var `%s` in %s", rv.name, fileCheckPRTargetGo),
			})
		}
	}

	agentsDoc, agentsErr := reader.readFile(fileAgentsMD)
	if agentsErr != nil {
		violations = append(violations, Violation{
			Check:   checkPRTargetRules,
			File:    fileAgentsMD,
			Message: fmt.Sprintf("unable to read %s: %v", fileAgentsMD, agentsErr),
		})
		return CheckSummary{Name: checkPRTargetRules, OK: false, Checked: 0, Violations: violations}
	}

	section, hasSection := extractMarkdownSection(agentsDoc, func(title string) bool {
		return strings.Contains(strings.ToLower(title), "rolling release branch rules")
	})
	if !hasSection {
		violations = append(violations, Violation{
			Check:   checkPRTargetRules,
			File:    fileAgentsMD,
			Symbol:  "Rolling Release Branch Rules",
			Message: fmt.Sprintf("missing `## Rolling Release Branch Rules` section in %s", fileAgentsMD),
		})
		return CheckSummary{Name: checkPRTargetRules, OK: false, Checked: 0, Violations: violations}
	}

	sectionSpans := extractCodeSpanSet(section)
	sectionLower := strings.ToLower(section)

	nonReleasableAll := make([]string, 0, len(extracted.NonReleasableRootFiles)+len(extracted.NonReleasablePrefixes)+len(extracted.NonReleasableExact))
	nonReleasableAll = append(nonReleasableAll, extracted.NonReleasableRootFiles...)
	nonReleasableAll = append(nonReleasableAll, extracted.NonReleasablePrefixes...)
	nonReleasableAll = append(nonReleasableAll, extracted.NonReleasableExact...)
	sort.Strings(nonReleasableAll)

	for _, p := range nonReleasableAll {
		checked++
		if !sectionMentionsPath(section, sectionSpans, p) {
			violations = append(violations, Violation{
				Check:   checkPRTargetRules,
				File:    fileAgentsMD,
				Symbol:  p,
				Message: fmt.Sprintf("non-releasable path `%s` from %s is missing from %s Rolling Release Branch Rules", p, fileCheckPRTargetGo, fileAgentsMD),
			})
		}
	}

	releasableGH := make([]string, 0, len(extracted.ReleasableGitHubExact)+len(extracted.ReleasableGitHubPrefixes))
	releasableGH = append(releasableGH, extracted.ReleasableGitHubExact...)
	releasableGH = append(releasableGH, extracted.ReleasableGitHubPrefixes...)
	sort.Strings(releasableGH)

	hasCopilotExceptionSummary := strings.Contains(sectionLower, ".github/") && strings.Contains(sectionLower, "copilot")
	for _, p := range releasableGH {
		checked++
		if sectionMentionsPath(section, sectionSpans, p) {
			continue
		}
		lowerP := strings.ToLower(p)
		isCopilotGHPath := strings.HasPrefix(lowerP, ".github/") && (strings.Contains(lowerP, "copilot") || strings.Contains(lowerP, "instructions"))
		if isCopilotGHPath && hasCopilotExceptionSummary {
			continue
		}
		violations = append(violations, Violation{
			Check:   checkPRTargetRules,
			File:    fileAgentsMD,
			Symbol:  p,
			Message: fmt.Sprintf("releasable GitHub exception `%s` from %s is not documented in %s Rolling Release Branch Rules", p, fileCheckPRTargetGo, fileAgentsMD),
		})
	}

	return CheckSummary{
		Name:       checkPRTargetRules,
		OK:         len(violations) == 0,
		Checked:    checked,
		Violations: violations,
	}
}

// ============================================================================
// Check 5 — Zero Legacy Python/PyPI/Packaging Drift Strings
// ============================================================================

func runLegacyPythonDriftCheck(reader *repoReader) CheckSummary {
	violations := make([]Violation, 0)

	targets := []string{
		fileREADME,
		fileAgentsMD,
		fileIntentDoc,
		fileConfigDoc,
		fileHowItWorksDoc,
		fileRulesAgentsMD,
	}

	skillDocs, skillErr := listStewardSkillDocs(reader.rootHandle)
	if skillErr != nil {
		violations = append(violations, Violation{
			Check:   checkNoLegacyPythonDrift,
			File:    "skills",
			Message: fmt.Sprintf("unable to enumerate skills/steward-*/SKILL.md: %v", skillErr),
		})
	} else {
		targets = append(targets, skillDocs...)
	}

	checked := 0
	for _, relPath := range targets {
		// Explicitly exclude historical changelog files.
		if strings.EqualFold(relPath, "CHANGELOG.md") {
			continue
		}
		content, err := reader.readFile(relPath)
		if err != nil {
			violations = append(violations, Violation{
				Check:   checkNoLegacyPythonDrift,
				File:    relPath,
				Message: fmt.Sprintf("unable to read %s: %v", relPath, err),
			})
			continue
		}
		checked++
		lines := splitLinesLF(content)
		for i, line := range lines {
			matches := legacyDriftRE.FindAllString(line, -1)
			for _, m := range matches {
				violations = append(violations, Violation{
					Check:   checkNoLegacyPythonDrift,
					File:    relPath,
					Line:    i + 1,
					Symbol:  m,
					Message: fmt.Sprintf("stale Python/PyPI packaging string %q found in %s:%d", m, relPath, i+1),
				})
			}
		}
	}

	return CheckSummary{
		Name:       checkNoLegacyPythonDrift,
		OK:         len(violations) == 0,
		Checked:    checked,
		Violations: violations,
	}
}

// ============================================================================
// Markdown & Utility Helpers
// ============================================================================

func splitLinesLF(s string) []string {
	norm := strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	return strings.Split(norm, "\n")
}

// extractMarkdownSection returns the Markdown body (including heading line) of
// the first heading whose title satisfies matchTitle, running until the next
// heading of equal or shallower depth outside fenced code blocks.
func extractMarkdownSection(docText string, matchTitle func(title string) bool) (string, bool) {
	lines := splitLinesLF(docText)
	inFence := false
	fenceChar := byte(0)
	fenceLen := 0

	capturing := false
	targetLevel := 0
	var out []string

	for _, line := range lines {
		if fm := mdFenceRE.FindStringSubmatch(line); len(fm) == 2 {
			marker := fm[1]
			if !inFence {
				inFence = true
				fenceChar = marker[0]
				fenceLen = len(marker)
			} else if marker[0] == fenceChar && len(marker) >= fenceLen && strings.TrimSpace(line[len(fm[0]):]) == "" {
				inFence = false
				fenceChar = 0
				fenceLen = 0
			}
			if capturing {
				out = append(out, line)
			}
			continue
		}

		if !inFence {
			if hm := headingLineRE.FindStringSubmatch(line); len(hm) == 3 {
				lvl := len(hm[1])
				title := hm[2]
				if capturing {
					if lvl <= targetLevel {
						break
					}
				} else if matchTitle(title) {
					capturing = true
					targetLevel = lvl
					out = append(out, line)
					continue
				}
			}
		}

		if capturing {
			out = append(out, line)
		}
	}

	if !capturing {
		return "", false
	}
	return strings.Join(out, "\n"), true
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func writeIndentedJSON(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

func emitError(stdout, stderr io.Writer, asJSON bool, err error) int {
	if asJSON {
		_ = writeIndentedJSON(stdout, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
	} else {
		fmt.Fprintf(stderr, "error: %s\n", err.Error())
	}
	return 1
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-docs-parity", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		repoPath string
		asJSON   bool
	)
	fs.StringVar(&repoPath, "repo", ".", "Repository root directory to check.")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON output on stdout.")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected positional argument(s): %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	report, err := CheckDocsParity(repoPath)
	if err != nil {
		return emitError(stdout, stderr, asJSON, err)
	}

	if asJSON {
		if err := writeIndentedJSON(stdout, report); err != nil {
			fmt.Fprintf(stderr, "error: failed to serialize JSON output: %v\n", err)
			return 1
		}
	} else {
		for _, chk := range report.Checks {
			status := "PASS"
			if !chk.OK {
				status = "FAIL"
			}
			fmt.Fprintf(stdout, "%s  %-26s  checked=%d violations=%d\n", status, chk.Name, chk.Checked, len(chk.Violations))
			for _, v := range chk.Violations {
				loc := v.File
				if v.Line > 0 {
					loc = fmt.Sprintf("%s:%d", v.File, v.Line)
				}
				fmt.Fprintf(stderr, "  - [%s] %s: %s\n", v.Check, loc, v.Message)
			}
		}
	}

	if report.OK {
		return 0
	}
	return 1
}
