package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// BackfillResult describes the outcome of a surgical TOML config backfill.
type BackfillResult struct {
	Action  string   // "updated", "unchanged", or "would-update"
	Path    string   // resolved config path when operating on disk
	Content string   // rewritten TOML text (or original when unchanged)
	Changes []string // ordered list of applied or planned changes
	Detail  string   // human-readable summary
	DryRun  bool
	Config  *Config // validated Project Mode config (populated by BackfillProjectConfigTOML)
}

type backfillKeySpec struct {
	key      string
	tomlVal  string
	expected any
}

var (
	userGitBackfillSpecs = []backfillKeySpec{
		{key: "push_policy", tomlVal: tomlStr(DefaultGitPushPolicy), expected: DefaultGitPushPolicy},
	}
)

func projectSpecialistsBackfillSpecs(profile string) []backfillKeySpec {
	def := DefaultSpecialistsConfigForProfile(profile)
	return []backfillKeySpec{
		{key: "tailor_missing", tomlVal: tomlStr(def.TailorMissing), expected: def.TailorMissing},
		{key: "storage", tomlVal: tomlStr(def.Storage), expected: def.Storage},
		{key: "repo_dir", tomlVal: tomlStr(def.RepoDir), expected: def.RepoDir},
		{key: "min_match_score", tomlVal: FormatFloat(def.MinMatchScore), expected: def.MinMatchScore},
		{key: "ttl_days", tomlVal: fmt.Sprintf("%d", def.TTLDays), expected: int64(def.TTLDays)},
		{key: "installed_stale_days", tomlVal: fmt.Sprintf("%d", def.InstalledStaleDays), expected: int64(def.InstalledStaleDays)},
		{key: "architect_handoff", tomlVal: tomlStr(def.ArchitectHandoff), expected: def.ArchitectHandoff},
	}
}

func userSpecialistsBackfillSpecs(profile string) []backfillKeySpec {
	def := DefaultSpecialistsConfigForProfile(profile)
	return []backfillKeySpec{
		{key: "tailor_missing", tomlVal: tomlStr(def.TailorMissing), expected: def.TailorMissing},
		{key: "min_match_score", tomlVal: FormatFloat(def.MinMatchScore), expected: def.MinMatchScore},
		{key: "ttl_days", tomlVal: fmt.Sprintf("%d", def.TTLDays), expected: int64(def.TTLDays)},
		{key: "installed_stale_days", tomlVal: fmt.Sprintf("%d", def.InstalledStaleDays), expected: int64(def.InstalledStaleDays)},
		{key: "model_routing", tomlVal: tomlStr(def.ModelRouting), expected: def.ModelRouting},
		{key: "coordinator_model_routing", tomlVal: tomlStr(def.CoordinatorModelRouting), expected: def.CoordinatorModelRouting},
		{key: "architect_handoff", tomlVal: tomlStr(def.ArchitectHandoff), expected: def.ArchitectHandoff},
	}
}

type tableBackfillTarget struct {
	tableName string
	specs     []backfillKeySpec
}

func resolveBackfillProfile(origParsed map[string]any) string {
	if origWK, ok := origParsed["stewardkit"].(map[string]any); ok {
		if rawProf, hasProf := origWK["profile"]; hasProf {
			if s, isStr := rawProf.(string); isStr && s != "" {
				return s
			}
		}
	}
	return "standard"
}

func barAuditBackfillSpecs(origParsed map[string]any) []backfillKeySpec {
	secMode := DefaultAuditMode
	perfMode := DefaultAuditMode
	if origWK, ok := origParsed["stewardkit"].(map[string]any); ok {
		if origBar, ok := origWK["bar"].(map[string]any); ok {
			if v, isBool := origBar["security_audit"].(bool); isBool && !v {
				secMode = "off"
			}
			if v, isBool := origBar["performance_audit"].(bool); isBool && !v {
				perfMode = "off"
			}
		}
	}
	pdef, ok := ProfileDefaults[resolveBackfillProfile(origParsed)]
	if !ok {
		pdef = ProfileDefaults["standard"]
	}
	return []backfillKeySpec{
		{key: "security_audit_mode", tomlVal: tomlStr(secMode), expected: secMode},
		{key: "security_audit_paths", tomlVal: tomlStrList([]string{}), expected: []any{}},
		{key: "performance_audit_mode", tomlVal: tomlStr(perfMode), expected: perfMode},
		{key: "performance_audit_paths", tomlVal: tomlStrList([]string{}), expected: []any{}},
		{key: "verifier_audit_mode", tomlVal: tomlStr(pdef.BarVerifierAuditMode), expected: pdef.BarVerifierAuditMode},
		{key: "verifier_audit_paths", tomlVal: tomlStrList([]string{}), expected: []any{}},
		{key: "release_audit_mode", tomlVal: tomlStr(pdef.BarReleaseAuditMode), expected: pdef.BarReleaseAuditMode},
		{key: "release_audit_paths", tomlVal: tomlStrList([]string{}), expected: []any{}},
	}
}

func simplifyBackfillSpecs(profile string) []backfillKeySpec {
	def := DefaultSimplifyConfig(profile)
	return []backfillKeySpec{
		{key: "auto_sweep", tomlVal: tomlBool(def.AutoSweep), expected: def.AutoSweep},
		{key: "dedup_prescreen", tomlVal: tomlBool(def.DedupPrescreen), expected: def.DedupPrescreen},
		{key: "min_lines", tomlVal: fmt.Sprintf("%d", def.MinLines), expected: int64(def.MinLines)},
		{key: "test_min_lines", tomlVal: fmt.Sprintf("%d", def.TestMinLines), expected: int64(def.TestMinLines)},
		{key: "min_tokens", tomlVal: fmt.Sprintf("%d", def.MinTokens), expected: int64(def.MinTokens)},
		{key: "ignore_globs", tomlVal: tomlStrList(def.IgnoreGlobs), expected: []any{}},
	}
}

func detectLineEnding(text string) string {
	if strings.Contains(text, "\r\n") {
		return "\r\n"
	}
	return "\n"
}

// --- AST-backed TOML position scanner (github.com/pelletier/go-toml/v2/unstable) ---

func skipTOMLLine(text string, pos int) int {
	n := len(text)
	for pos < n && text[pos] != '\n' {
		pos++
	}
	if pos < n {
		return pos + 1
	}
	return n
}

func tomlPathAt(section, keyPath []string, idx int) string {
	if idx < len(section) {
		return section[idx]
	}
	return keyPath[idx-len(section)]
}

func collectTOMLKeys(expr *unstable.Node, dst []string) ([]string, int) {
	dst = dst[:0]
	lastEnd := -1
	it := expr.Key()
	for it.Next() {
		k := it.Node()
		dst = append(dst, string(k.Data))
		lastEnd = int(k.Raw.Offset + k.Raw.Length)
	}
	return dst, lastEnd
}

func tomlKeyValueValSpan(text string, expr *unstable.Node, lastKeyEnd int) (int, int) {
	kvEnd := int(expr.Raw.Offset + expr.Raw.Length)
	if lastKeyEnd < 0 || kvEnd > len(text) || lastKeyEnd > kvEnd {
		return -1, -1
	}
	if val := expr.Value(); val.Raw.Length > 0 {
		return int(val.Raw.Offset), kvEnd
	}
	// go-toml/v2/unstable v2.4.3 leaves Node.Raw zero on Array nodes; locate '=' after the last key.
	eq := strings.IndexByte(text[lastKeyEnd:kvEnd], '=')
	if eq < 0 {
		return -1, -1
	}
	valStart := lastKeyEnd + eq + 1
	for valStart < kvEnd && (text[valStart] == ' ' || text[valStart] == '\t') {
		valStart++
	}
	if valStart >= kvEnd {
		return -1, -1
	}
	return valStart, kvEnd
}

type tomlScanInfo struct {
	harnessesValStart int
	harnessesValEnd   int

	catalogValStart int
	catalogValEnd   int

	hasTableHeader    bool
	hasSubtableHeader bool
	insertPos         int // end of last assignment inside [stewardkit.<tableName>], or end of its header line

	hasInlineTable bool

	hasDottedInWK   bool
	dottedInsertPos int
	dottedKeyPrefix string // "<tableName>." inside [stewardkit], or "stewardkit.<tableName>." at root
}

func scanTOMLPositions(text, tableName string) (tomlScanInfo, error) {
	info := tomlScanInfo{
		harnessesValStart: -1,
		harnessesValEnd:   -1,
		catalogValStart:   -1,
		catalogValEnd:     -1,
		insertPos:         -1,
		dottedInsertPos:   -1,
	}

	var p unstable.Parser
	p.Reset([]byte(text))

	var section []string
	var keyPath []string

	for p.NextExpression() {
		expr := p.Expression()
		switch expr.Kind {
		case unstable.Table, unstable.ArrayTable:
			var lastKeyEnd int
			section, lastKeyEnd = collectTOMLKeys(expr, section)
			if tableName != "" && len(section) >= 2 && section[0] == "stewardkit" && section[1] == tableName {
				if expr.Kind == unstable.Table && len(section) == 2 {
					info.hasTableHeader = true
					info.insertPos = skipTOMLLine(text, lastKeyEnd)
				} else if len(section) >= 3 {
					info.hasSubtableHeader = true
				}
			}

		case unstable.KeyValue:
			if len(section) > 0 && section[0] != "stewardkit" {
				continue
			}
			var lastKeyEnd int
			keyPath, lastKeyEnd = collectTOMLKeys(expr, keyPath)
			kvEnd := int(expr.Raw.Offset + expr.Raw.Length)
			lineEnd := skipTOMLLine(text, kvEnd)

			fullLen := len(section) + len(keyPath)
			if fullLen == 2 && tomlPathAt(section, keyPath, 0) == "stewardkit" {
				switch tomlPathAt(section, keyPath, 1) {
				case "harnesses":
					if info.harnessesValStart < 0 {
						info.harnessesValStart, info.harnessesValEnd = tomlKeyValueValSpan(text, expr, lastKeyEnd)
					}
				case "recommended_specialist_catalog":
					info.catalogValStart, info.catalogValEnd = tomlKeyValueValSpan(text, expr, lastKeyEnd)
				case tableName:
					if tableName != "" && expr.Value().Kind == unstable.InlineTable {
						info.hasInlineTable = true
					}
				}
			}

			if tableName != "" {
				if len(section) == 2 && section[0] == "stewardkit" && section[1] == tableName {
					info.insertPos = lineEnd
				} else if (len(section) == 0 || (len(section) == 1 && section[0] == "stewardkit")) &&
					fullLen >= 3 &&
					tomlPathAt(section, keyPath, 0) == "stewardkit" &&
					tomlPathAt(section, keyPath, 1) == tableName {
					info.hasDottedInWK = true
					info.dottedInsertPos = lineEnd
					if len(section) == 1 {
						info.dottedKeyPrefix = tableName + "."
					} else {
						info.dottedKeyPrefix = "stewardkit." + tableName + "."
					}
				}
			}
		}
	}

	if err := p.Error(); err != nil {
		return tomlScanInfo{}, wrapConfigError(err, "invalid TOML: %v", err)
	}
	return info, nil
}

// ReplaceTOMLHarnessesWithAll surgically replaces `[stewardkit].harnesses` in TOML text
// with `"all"`, preserving comments, layout, and LF/CRLF line endings, and verifying via
// TOML round-trip that only `stewardkit.harnesses` changed semantically.
func ReplaceTOMLHarnessesWithAll(text string) (string, error) {
	var origParsed map[string]any
	if err := toml.Unmarshal([]byte(text), &origParsed); err != nil {
		return "", wrapConfigError(err, "invalid TOML: %v", err)
	}

	scan, err := scanTOMLPositions(text, "")
	if err != nil {
		return "", err
	}
	if scan.harnessesValStart < 0 {
		return "", newConfigError(
			`unable to safely locate [stewardkit].harnesses in .stewardkit.toml to rewrite to "all" ` +
				`(inline tables such as ` + "`stewardkit = { harnesses = [...] }`" + ` must be updated manually)`,
		)
	}

	updated := text[:scan.harnessesValStart] + `"` + HarnessesAll + `"` + text[scan.harnessesValEnd:]

	var newParsed map[string]any
	if err := toml.Unmarshal([]byte(updated), &newParsed); err != nil {
		return "", wrapConfigError(err, "rewritten .stewardkit.toml failed TOML validation: %v", err)
	}

	origWK, origOK := origParsed["stewardkit"].(map[string]any)
	newWK, newOK := newParsed["stewardkit"].(map[string]any)
	if !origOK || !newOK || newWK["harnesses"] != HarnessesAll {
		return "", newConfigError(`rewritten .stewardkit.toml did not set stewardkit.harnesses = "all"`)
	}

	origOther := copyWithoutKeys(origParsed, "stewardkit")
	newOther := copyWithoutKeys(newParsed, "stewardkit")
	origWKRest := copyWithoutKeys(origWK, "harnesses")
	newWKRest := copyWithoutKeys(newWK, "harnesses")
	if !reflect.DeepEqual(origOther, newOther) || !reflect.DeepEqual(origWKRest, newWKRest) {
		return "", newConfigError("rewritten .stewardkit.toml altered settings outside stewardkit.harnesses; aborting")
	}

	return updated, nil
}

func backfillTOML(
	text string,
	origParsed map[string]any,
	label string,
	targets []tableBackfillTarget,
) (string, map[string]any, []string, bool, error) {
	var origWK map[string]any
	if rawWK, ok := origParsed["stewardkit"]; ok {
		wkMap, isMap := rawWK.(map[string]any)
		if !isMap {
			return "", nil, nil, false, newConfigError("[stewardkit] in %s must be a table", label)
		}
		origWK = wkMap
	}

	needClearCatalog := false
	if origWK != nil {
		if rawCat, ok := origWK["recommended_specialist_catalog"]; ok {
			if s, isStr := rawCat.(string); isStr && strings.TrimSpace(s) == LegacyDefaultSpecialistCatalog {
				needClearCatalog = true
			}
		}
	}

	type pendingTable struct {
		tableName    string
		origTable    map[string]any
		missingSpecs []backfillKeySpec
	}

	pending := make([]pendingTable, 0, len(targets))
	totalMissing := 0
	for _, target := range targets {
		var origTbl map[string]any
		if origWK != nil {
			if rawTbl, ok := origWK[target.tableName]; ok {
				tblMap, isMap := rawTbl.(map[string]any)
				if !isMap {
					return "", nil, nil, false, newConfigError("[stewardkit.%s] in %s must be a table", target.tableName, label)
				}
				origTbl = tblMap
			}
		}
		var missing []backfillKeySpec
		for _, spec := range target.specs {
			if origTbl == nil {
				missing = append(missing, spec)
			} else if _, exists := origTbl[spec.key]; !exists {
				missing = append(missing, spec)
			}
		}
		totalMissing += len(missing)
		pending = append(pending, pendingTable{
			tableName:    target.tableName,
			origTable:    origTbl,
			missingSpecs: missing,
		})
	}

	if !needClearCatalog && totalMissing == 0 {
		return text, origParsed, []string{}, false, nil
	}

	eol := detectLineEnding(text)
	updated := text
	changes := make([]string, 0, totalMissing+1)

	// Step 1: Surgically clear legacy default recommended_specialist_catalog -> ""
	if needClearCatalog {
		scan, err := scanTOMLPositions(updated, "")
		if err != nil {
			return "", nil, nil, false, err
		}
		if scan.catalogValStart < 0 {
			return "", nil, nil, false, newConfigError(
				"unable to safely locate [stewardkit].recommended_specialist_catalog in %s "+
					"(inline tables must be updated manually)",
				label,
			)
		}
		updated = updated[:scan.catalogValStart] + `""` + updated[scan.catalogValEnd:]
		changes = append(changes, `cleared legacy recommended_specialist_catalog default to ""`)
	}

	// Step 2: Surgically insert missing keys or append each target table in order.
	addedByTable := make(map[string][]backfillKeySpec, len(pending))
	for _, pt := range pending {
		if len(pt.missingSpecs) == 0 {
			continue
		}
		addedByTable[pt.tableName] = pt.missingSpecs
		scan, err := scanTOMLPositions(updated, pt.tableName)
		if err != nil {
			return "", nil, nil, false, err
		}
		switch {
		case scan.hasTableHeader && scan.insertPos >= 0:
			var block strings.Builder
			if scan.insertPos > 0 && updated[scan.insertPos-1] != '\n' {
				block.WriteString(eol)
			}
			for _, spec := range pt.missingSpecs {
				block.WriteString(spec.key)
				block.WriteString(" = ")
				block.WriteString(spec.tomlVal)
				block.WriteString(eol)
				changes = append(changes, fmt.Sprintf("added %s.%s = %s", pt.tableName, spec.key, spec.tomlVal))
			}
			updated = updated[:scan.insertPos] + block.String() + updated[scan.insertPos:]

		case scan.hasInlineTable:
			return "", nil, nil, false, newConfigError(
				"unable to backfill missing keys into inline [stewardkit].%s table in %s "+
					"(convert it to a [stewardkit.%s] table manually)",
				pt.tableName, label, pt.tableName,
			)

		case scan.hasDottedInWK && scan.dottedInsertPos >= 0 && scan.dottedKeyPrefix != "":
			var block strings.Builder
			if scan.dottedInsertPos > 0 && updated[scan.dottedInsertPos-1] != '\n' {
				block.WriteString(eol)
			}
			for _, spec := range pt.missingSpecs {
				block.WriteString(scan.dottedKeyPrefix)
				block.WriteString(spec.key)
				block.WriteString(" = ")
				block.WriteString(spec.tomlVal)
				block.WriteString(eol)
				changes = append(changes, fmt.Sprintf("added %s.%s = %s", pt.tableName, spec.key, spec.tomlVal))
			}
			updated = updated[:scan.dottedInsertPos] + block.String() + updated[scan.dottedInsertPos:]

		case pt.origTable != nil && !scan.hasSubtableHeader:
			return "", nil, nil, false, newConfigError(
				"unable to safely locate [stewardkit.%s] in %s "+
					"(inline tables must be updated manually)",
				pt.tableName, label,
			)

		default:
			var block strings.Builder
			if len(updated) > 0 {
				if strings.HasSuffix(updated, "\r\n\r\n") || strings.HasSuffix(updated, "\n\n") {
					// Already separated by a blank line.
				} else if strings.HasSuffix(updated, "\n") {
					block.WriteString(eol)
				} else {
					block.WriteString(eol)
					block.WriteString(eol)
				}
			}
			block.WriteString("[stewardkit.")
			block.WriteString(pt.tableName)
			block.WriteString("]")
			block.WriteString(eol)
			for _, spec := range pt.missingSpecs {
				block.WriteString(spec.key)
				block.WriteString(" = ")
				block.WriteString(spec.tomlVal)
				block.WriteString(eol)
			}
			updated += block.String()
			changes = append(changes, fmt.Sprintf("added [stewardkit.%s] section with defaults", pt.tableName))
		}
	}

	// Step 3: Verify via TOML round-trip that ONLY the intended keys changed semantically.
	newParsed, err := decodeTOMLMap(updated, label)
	if err != nil {
		return "", nil, nil, false, wrapConfigError(err, "rewritten %s failed TOML validation: %v", label, err)
	}
	tableNames := make([]string, 0, len(targets))
	for _, target := range targets {
		tableNames = append(tableNames, target.tableName)
	}
	if err := verifyBackfillSemanticDiff(origParsed, newParsed, label, needClearCatalog, tableNames, addedByTable); err != nil {
		return "", nil, nil, false, err
	}

	return updated, newParsed, changes, true, nil
}

func verifyBackfillSemanticDiff(
	origParsed, newParsed map[string]any,
	label string,
	clearedCatalog bool,
	tableNames []string,
	addedByTable map[string][]backfillKeySpec,
) error {
	origOther := copyWithoutKeys(origParsed, "stewardkit")
	newOther := copyWithoutKeys(newParsed, "stewardkit")
	if !reflect.DeepEqual(origOther, newOther) {
		return newConfigError("rewritten %s altered top-level settings outside [stewardkit]; aborting", label)
	}

	origWK, _ := origParsed["stewardkit"].(map[string]any)
	newWK, ok := newParsed["stewardkit"].(map[string]any)
	if !ok {
		return newConfigError("rewritten %s missing [stewardkit] table; aborting", label)
	}

	exemptWK := make([]string, 0, len(tableNames)+1)
	exemptWK = append(exemptWK, "recommended_specialist_catalog")
	exemptWK = append(exemptWK, tableNames...)
	origWKRest := copyWithoutKeys(origWK, exemptWK...)
	newWKRest := copyWithoutKeys(newWK, exemptWK...)
	if !reflect.DeepEqual(origWKRest, newWKRest) {
		return newConfigError("rewritten %s altered unrelated [stewardkit] settings; aborting", label)
	}

	if clearedCatalog {
		if got, isStr := newWK["recommended_specialist_catalog"].(string); !isStr || got != "" {
			return newConfigError(`rewritten %s did not clear recommended_specialist_catalog to ""`, label)
		}
	} else {
		if !reflect.DeepEqual(origWK["recommended_specialist_catalog"], newWK["recommended_specialist_catalog"]) {
			return newConfigError("rewritten %s unexpectedly altered recommended_specialist_catalog; aborting", label)
		}
	}

	for _, tableName := range tableNames {
		addedSpecs := addedByTable[tableName]
		if len(addedSpecs) == 0 {
			if !reflect.DeepEqual(origWK[tableName], newWK[tableName]) {
				return newConfigError("rewritten %s unexpectedly altered [stewardkit.%s]; aborting", label, tableName)
			}
			continue
		}

		origTbl, _ := origWK[tableName].(map[string]any)
		newTbl, ok := newWK[tableName].(map[string]any)
		if !ok {
			return newConfigError("rewritten %s missing [stewardkit.%s] table; aborting", label, tableName)
		}
		expectedAdded := make(map[string]any, len(addedSpecs))
		for _, spec := range addedSpecs {
			expectedAdded[spec.key] = spec.expected
		}
		for k, origVal := range origTbl {
			newVal, exists := newTbl[k]
			if !exists || !reflect.DeepEqual(origVal, newVal) {
				return newConfigError("rewritten %s altered existing %s.%s setting; aborting", label, tableName, k)
			}
		}
		for k, expectedVal := range expectedAdded {
			newVal, exists := newTbl[k]
			if !exists || !reflect.DeepEqual(newVal, expectedVal) {
				return newConfigError("rewritten %s did not set expected default for %s.%s; aborting", label, tableName, k)
			}
		}
		for k := range newTbl {
			if origTbl != nil {
				if _, existed := origTbl[k]; existed {
					continue
				}
			}
			if _, wasAdded := expectedAdded[k]; !wasAdded {
				return newConfigError("rewritten %s introduced unexpected %s.%s key; aborting", label, tableName, k)
			}
		}
	}
	return nil
}

func copyWithoutKeys(m map[string]any, excludes ...string) map[string]any {
	skip := toSet(excludes...)
	out := make(map[string]any, len(m))
	for k, v := range m {
		if !skip[k] {
			out[k] = v
		}
	}
	return out
}

// BackfillProjectConfigTOML surgically backfills missing [stewardkit.specialists]
// and [stewardkit.simplify] defaults and migrates LegacyDefaultSpecialistCatalog
// to "" in project .stewardkit.toml text, validating the rewritten config in memory
// before returning.
//
// Note: [stewardkit.git].push_policy, [stewardkit.specialists].model_routing, and
// [stewardkit.specialists].coordinator_model_routing are intentionally NOT
// backfilled into shared .stewardkit.toml because writing them into shared config
// would shadow personal ~/.config/stewardkit/config.toml (user) preferences under
// profile -> user -> shared -> local precedence.
func BackfillProjectConfigTOML(text, label string) (*BackfillResult, error) {
	if label == "" {
		label = ConfigFilename
	}
	origParsed, err := decodeTOMLMap(text, label)
	if err != nil {
		return nil, err
	}
	// Validate original config first so invalid schema fails closed.
	origCfg, _, err := parseProjectConfigTOMLMap(origParsed, label, nil)
	if err != nil {
		return nil, err
	}

	backfillProfile := resolveBackfillProfile(origParsed)
	targets := []tableBackfillTarget{
		{tableName: "bar", specs: barAuditBackfillSpecs(origParsed)},
		{tableName: "specialists", specs: projectSpecialistsBackfillSpecs(backfillProfile)},
		{tableName: "simplify", specs: simplifyBackfillSpecs(backfillProfile)},
	}
	updated, newParsed, changes, changed, err := backfillTOML(text, origParsed, label, targets)
	if err != nil {
		return nil, err
	}
	if !changed {
		return &BackfillResult{
			Action:  "unchanged",
			Content: text,
			Changes: []string{},
			Detail:  "config already up to date",
			Config:  origCfg,
		}, nil
	}

	validatedCfg, _, err := parseProjectConfigTOMLMap(newParsed, label, nil)
	if err != nil {
		return nil, wrapConfigError(err, "rewritten %s failed config validation: %v", label, err)
	}
	return &BackfillResult{
		Action:  "updated",
		Content: updated,
		Changes: changes,
		Detail:  strings.Join(changes, "; "),
		Config:  validatedCfg,
	}, nil
}

// BackfillUserConfigTOML surgically backfills missing [stewardkit.git].push_policy,
// Global Mode [stewardkit.specialists] (never repo-only storage/repo_dir), and
// [stewardkit.simplify] defaults and migrates LegacyDefaultSpecialistCatalog to ""
// in user config.toml text, validating the rewritten user config in memory before returning.
func BackfillUserConfigTOML(text, label string) (*BackfillResult, error) {
	if label == "" {
		label = UserConfigFilename
	}
	origParsed, err := decodeTOMLMap(text, label)
	if err != nil {
		return nil, err
	}
	if _, err := parseUserConfigTOMLMap(origParsed, label); err != nil {
		return nil, err
	}

	backfillProfile := resolveBackfillProfile(origParsed)
	targets := []tableBackfillTarget{
		{tableName: "git", specs: userGitBackfillSpecs},
		{tableName: "bar", specs: barAuditBackfillSpecs(origParsed)},
		{tableName: "specialists", specs: userSpecialistsBackfillSpecs(backfillProfile)},
		{tableName: "simplify", specs: simplifyBackfillSpecs(backfillProfile)},
	}
	updated, newParsed, changes, changed, err := backfillTOML(text, origParsed, label, targets)
	if err != nil {
		return nil, err
	}
	if !changed {
		return &BackfillResult{
			Action:  "unchanged",
			Content: text,
			Changes: []string{},
			Detail:  "user config already up to date",
		}, nil
	}

	if _, err := parseUserConfigTOMLMap(newParsed, label); err != nil {
		return nil, wrapConfigError(err, "rewritten %s failed user config validation: %v", label, err)
	}
	return &BackfillResult{
		Action:  "updated",
		Content: updated,
		Changes: changes,
		Detail:  strings.Join(changes, "; "),
	}, nil
}

// BackfillUserConfig surgically backfills the user-level config.toml resolved
// from opts, refusing missing files, symlinks/junctions, non-regular files, and
// dangling/cyclic XDG/APPDATA ancestors. Reads and atomic writes are strictly
// pinned to the resolved parent directory via os.Root.
func BackfillUserConfig(opts ResolveOptions, dryRun bool) (*BackfillResult, error) {
	ucFile, err := UserConfigPath(opts)
	if err != nil {
		return nil, err
	}
	exists, resolvedFile, err := inspectUserConfigPath(ucFile)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, newConfigError("user config not found at %s (run `stewardkit user-config init` to create one)", prescreens.RedactSecretsInText(ucFile))
	}

	resolvedParent := filepath.Dir(resolvedFile)
	base := filepath.Base(resolvedFile)

	rawText, err := fsutil.ReadRegularUTF8InRoot(resolvedParent, base, MaxConfigBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, newConfigError("user config not found at %s (run `stewardkit user-config init` to create one)", prescreens.RedactSecretsInText(ucFile))
		}
		if errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			return nil, newConfigError("refusing to overwrite symlinked user config: %s", prescreens.RedactSecretsInText(ucFile))
		}
		if errors.Is(err, fsutil.ErrNotRegularFile) {
			return nil, newConfigError("user config path must be a regular file: %s", prescreens.RedactSecretsInText(ucFile))
		}
		return nil, wrapConfigError(err, "unable to read %s: %s", prescreens.RedactSecretsInText(ucFile), prescreens.RedactSecretsInText(err.Error()))
	}

	res, err := BackfillUserConfigTOML(rawText, ucFile)
	if err != nil {
		return nil, err
	}
	res.Path = ucFile
	res.DryRun = dryRun

	if res.Action == "unchanged" {
		return res, nil
	}
	if dryRun {
		res.Action = "would-update"
		return res, nil
	}
	if err := fsutil.WriteFileAtomicInRoot(resolvedParent, base, []byte(res.Content), 0); err != nil {
		if errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			return nil, newConfigError("refusing to overwrite symlinked user config: %s", prescreens.RedactSecretsInText(ucFile))
		}
		if errors.Is(err, fsutil.ErrNotRegularFile) {
			return nil, newConfigError("user config path must be a regular file: %s", prescreens.RedactSecretsInText(ucFile))
		}
		return nil, wrapConfigError(err, "unable to write user config %s: %s", prescreens.RedactSecretsInText(ucFile), prescreens.RedactSecretsInText(err.Error()))
	}
	return res, nil
}
