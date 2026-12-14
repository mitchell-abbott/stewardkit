package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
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
	projectSpecialistsBackfillSpecs = []backfillKeySpec{
		{key: "tailor_missing", tomlVal: tomlStr(DefaultSpecialistsTailorMissing), expected: DefaultSpecialistsTailorMissing},
		{key: "storage", tomlVal: tomlStr(DefaultSpecialistsStorage), expected: DefaultSpecialistsStorage},
		{key: "repo_dir", tomlVal: tomlStr(DefaultSpecialistsRepoDir), expected: DefaultSpecialistsRepoDir},
		{key: "min_match_score", tomlVal: FormatFloat(DefaultSpecialistsMinMatchScore), expected: DefaultSpecialistsMinMatchScore},
		{key: "ttl_days", tomlVal: fmt.Sprintf("%d", DefaultSpecialistsTTLDays), expected: int64(DefaultSpecialistsTTLDays)},
		{key: "installed_stale_days", tomlVal: fmt.Sprintf("%d", DefaultSpecialistsInstalledStaleDays), expected: int64(DefaultSpecialistsInstalledStaleDays)},
	}

	userSpecialistsBackfillSpecs = []backfillKeySpec{
		{key: "tailor_missing", tomlVal: tomlStr(DefaultSpecialistsTailorMissing), expected: DefaultSpecialistsTailorMissing},
		{key: "min_match_score", tomlVal: FormatFloat(DefaultSpecialistsMinMatchScore), expected: DefaultSpecialistsMinMatchScore},
		{key: "ttl_days", tomlVal: fmt.Sprintf("%d", DefaultSpecialistsTTLDays), expected: int64(DefaultSpecialistsTTLDays)},
		{key: "installed_stale_days", tomlVal: fmt.Sprintf("%d", DefaultSpecialistsInstalledStaleDays), expected: int64(DefaultSpecialistsInstalledStaleDays)},
	}
)

func detectLineEnding(text string) string {
	if strings.Contains(text, "\r\n") {
		return "\r\n"
	}
	return "\n"
}

// --- Comment- and multiline-string-aware TOML lexical scanner ---

func scanTOMLBasicString(text string, pos int) int {
	n := len(text)
	if strings.HasPrefix(text[pos:], `"""`) {
		j := pos + 3
		for j < n {
			if text[j] == '\\' {
				j += 2
				continue
			}
			if strings.HasPrefix(text[j:], `"""`) {
				runEnd := j + 3
				for runEnd < n && text[runEnd] == '"' {
					runEnd++
				}
				return runEnd
			}
			j++
		}
		return n
	}
	j := pos + 1
	for j < n {
		ch := text[j]
		if ch == '\\' {
			j += 2
			continue
		}
		if ch == '"' {
			return j + 1
		}
		j++
	}
	return n
}

func scanTOMLLiteralString(text string, pos int) int {
	n := len(text)
	if strings.HasPrefix(text[pos:], `'''`) {
		j := pos + 3
		for j < n {
			if strings.HasPrefix(text[j:], `'''`) {
				runEnd := j + 3
				for runEnd < n && text[runEnd] == '\'' {
					runEnd++
				}
				return runEnd
			}
			j++
		}
		return n
	}
	j := pos + 1
	for j < n {
		if text[j] == '\'' {
			return j + 1
		}
		j++
	}
	return n
}

func skipTOMLWS(text string, pos int) int {
	n := len(text)
	for pos < n && (text[pos] == ' ' || text[pos] == '\t') {
		pos++
	}
	return pos
}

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

func isTOMLBareKeyByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '_' || b == '-'
}

func tomlPathAt(section, keyPath []string, idx int) string {
	if idx < len(section) {
		return section[idx]
	}
	return keyPath[idx-len(section)]
}

func parseTOMLKeyPath(text string, pos int) ([]string, int, bool) {
	n := len(text)
	var parts []string
	for {
		pos = skipTOMLWS(text, pos)
		if pos >= n {
			return nil, pos, false
		}
		ch := text[pos]
		switch ch {
		case '"':
			if strings.HasPrefix(text[pos:], `"""`) {
				return nil, pos, false
			}
			end := scanTOMLBasicString(text, pos)
			if end < pos+2 || text[end-1] != '"' {
				return nil, pos, false
			}
			raw := text[pos+1 : end-1]
			if strings.IndexByte(raw, '\\') < 0 {
				if strings.IndexAny(raw, "\r\n") >= 0 {
					return nil, pos, false
				}
				parts = append(parts, raw)
				pos = end
			} else {
				var tmp map[string]any
				if err := toml.Unmarshal([]byte("k = "+text[pos:end]), &tmp); err != nil {
					return nil, pos, false
				}
				s, ok := tmp["k"].(string)
				if !ok {
					return nil, pos, false
				}
				parts = append(parts, s)
				pos = end
			}
		case '\'':
			if strings.HasPrefix(text[pos:], `'''`) {
				return nil, pos, false
			}
			end := scanTOMLLiteralString(text, pos)
			if end < pos+2 || text[end-1] != '\'' {
				return nil, pos, false
			}
			raw := text[pos+1 : end-1]
			if strings.IndexAny(raw, "\r\n") >= 0 {
				return nil, pos, false
			}
			parts = append(parts, raw)
			pos = end
		default:
			start := pos
			for pos < n && isTOMLBareKeyByte(text[pos]) {
				pos++
			}
			if pos == start {
				return nil, pos, false
			}
			parts = append(parts, text[start:pos])
		}
		pos = skipTOMLWS(text, pos)
		if pos < n && text[pos] == '.' {
			pos++
			continue
		}
		return parts, pos, true
	}
}

func scanTOMLValue(text string, pos int) int {
	n := len(text)
	if pos >= n {
		return n
	}
	ch := text[pos]
	if ch == '"' {
		return scanTOMLBasicString(text, pos)
	}
	if ch == '\'' {
		return scanTOMLLiteralString(text, pos)
	}
	if ch == '[' || ch == '{' {
		closeByte := byte(']')
		if ch == '{' {
			closeByte = '}'
		}
		stack := []byte{closeByte}
		j := pos + 1
		for j < n && len(stack) > 0 {
			c := text[j]
			if c == '"' {
				j = scanTOMLBasicString(text, j)
				continue
			}
			if c == '\'' {
				j = scanTOMLLiteralString(text, j)
				continue
			}
			if c == '#' {
				j = skipTOMLLine(text, j)
				continue
			}
			if c == '[' {
				stack = append(stack, ']')
			} else if c == '{' {
				stack = append(stack, '}')
			} else if c == stack[len(stack)-1] {
				stack = stack[:len(stack)-1]
			}
			j++
		}
		return j
	}
	j := pos
	for j < n && text[j] != '#' && text[j] != '\r' && text[j] != '\n' {
		j++
	}
	for j > pos && (text[j-1] == ' ' || text[j-1] == '\t') {
		j--
	}
	return j
}

// ReplaceTOMLHarnessesWithAll surgically replaces `[stewardkit].harnesses` in TOML text
// with `"all"`, preserving comments, layout, and LF/CRLF line endings, and verifying via
// TOML round-trip that only `stewardkit.harnesses` changed semantically.
func ReplaceTOMLHarnessesWithAll(text string) (string, error) {
	var origParsed map[string]any
	if err := toml.Unmarshal([]byte(text), &origParsed); err != nil {
		return "", wrapConfigError(err, "invalid TOML: %v", err)
	}

	n := len(text)
	pos := 0
	var section []string
	matchStart, matchEnd := -1, -1

	for pos < n {
		pos = skipTOMLWS(text, pos)
		if pos >= n {
			break
		}
		ch := text[pos]
		if ch == '\r' || ch == '\n' {
			pos++
			continue
		}
		if ch == '#' {
			pos = skipTOMLLine(text, pos)
			continue
		}
		if ch == '[' {
			offset := 1
			if strings.HasPrefix(text[pos:], "[[") {
				offset = 2
			}
			lineEnd := skipTOMLLine(text, pos)
			if sec, _, ok := parseTOMLKeyPath(text, pos+offset); ok {
				section = sec
			}
			pos = lineEnd
			continue
		}

		keyPath, afterKey, ok := parseTOMLKeyPath(text, pos)
		if !ok {
			pos = skipTOMLLine(text, pos)
			continue
		}
		afterKey = skipTOMLWS(text, afterKey)
		if afterKey >= n || text[afterKey] != '=' {
			pos = skipTOMLLine(text, afterKey)
			continue
		}
		valStart := skipTOMLWS(text, afterKey+1)
		valEnd := scanTOMLValue(text, valStart)

		if len(section) == 0 || section[0] == "stewardkit" {
			fullLen := len(section) + len(keyPath)
			if fullLen == 2 && tomlPathAt(section, keyPath, 0) == "stewardkit" && tomlPathAt(section, keyPath, 1) == "harnesses" {
				matchStart, matchEnd = valStart, valEnd
				break
			}
		}
		pos = skipTOMLLine(text, valEnd)
	}

	if matchStart < 0 {
		return "", newConfigError(
			`unable to safely locate [stewardkit].harnesses in .stewardkit.toml to rewrite to "all" ` +
				`(inline tables such as ` + "`stewardkit = { harnesses = [...] }`" + ` must be updated manually)`,
		)
	}

	updated := text[:matchStart] + `"` + HarnessesAll + `"` + text[matchEnd:]

	var newParsed map[string]any
	if err := toml.Unmarshal([]byte(updated), &newParsed); err != nil {
		return "", wrapConfigError(err, "rewritten .stewardkit.toml failed TOML validation: %v", err)
	}

	origWK, origOK := origParsed["stewardkit"].(map[string]any)
	newWK, newOK := newParsed["stewardkit"].(map[string]any)
	if !origOK || !newOK || newWK["harnesses"] != HarnessesAll {
		return "", newConfigError(`rewritten .stewardkit.toml did not set stewardkit.harnesses = "all"`)
	}

	origOther := copyWithoutKey(origParsed, "stewardkit")
	newOther := copyWithoutKey(newParsed, "stewardkit")
	origWKRest := copyWithoutKey(origWK, "harnesses")
	newWKRest := copyWithoutKey(newWK, "harnesses")
	if !reflect.DeepEqual(origOther, newOther) || !reflect.DeepEqual(origWKRest, newWKRest) {
		return "", newConfigError("rewritten .stewardkit.toml altered settings outside stewardkit.harnesses; aborting")
	}

	return updated, nil
}

type tomlScanInfo struct {
	catalogValStart int
	catalogValEnd   int

	hasSpecTableHeader    bool
	hasSpecSubtableHeader bool
	specInsertPos         int // end of last assignment inside [stewardkit.specialists], or end of its header line

	hasSpecInlineTable bool

	hasSpecDottedInWK   bool
	specDottedInsertPos int
	specDottedKeyPrefix string // "specialists." inside [stewardkit], or "stewardkit.specialists." at root
}

func scanTOMLForBackfill(text string) tomlScanInfo {
	info := tomlScanInfo{
		catalogValStart:     -1,
		catalogValEnd:       -1,
		specInsertPos:       -1,
		specDottedInsertPos: -1,
	}
	n := len(text)
	pos := 0
	var section []string

	for pos < n {
		pos = skipTOMLWS(text, pos)
		if pos >= n {
			break
		}
		ch := text[pos]
		if ch == '\r' || ch == '\n' {
			pos++
			continue
		}
		if ch == '#' {
			pos = skipTOMLLine(text, pos)
			continue
		}
		if ch == '[' {
			offset := 1
			isArrayTable := false
			if strings.HasPrefix(text[pos:], "[[") {
				offset = 2
				isArrayTable = true
			}
			lineEnd := skipTOMLLine(text, pos)
			if sec, _, ok := parseTOMLKeyPath(text, pos+offset); ok {
				section = sec
				if len(sec) >= 2 && sec[0] == "stewardkit" && sec[1] == "specialists" {
					if !isArrayTable && len(sec) == 2 {
						info.hasSpecTableHeader = true
						info.specInsertPos = lineEnd
					} else if len(sec) >= 3 {
						info.hasSpecSubtableHeader = true
					}
				}
			}
			pos = lineEnd
			continue
		}

		keyPath, afterKey, ok := parseTOMLKeyPath(text, pos)
		if !ok {
			pos = skipTOMLLine(text, pos)
			continue
		}
		afterKey = skipTOMLWS(text, afterKey)
		if afterKey >= n || text[afterKey] != '=' {
			pos = skipTOMLLine(text, afterKey)
			continue
		}
		valStart := skipTOMLWS(text, afterKey+1)
		valEnd := scanTOMLValue(text, valStart)
		lineEnd := skipTOMLLine(text, valEnd)

		if len(section) > 0 && section[0] != "stewardkit" {
			pos = lineEnd
			continue
		}

		fullLen := len(section) + len(keyPath)
		if fullLen == 2 && tomlPathAt(section, keyPath, 0) == "stewardkit" {
			second := tomlPathAt(section, keyPath, 1)
			if second == "recommended_specialist_catalog" {
				info.catalogValStart = valStart
				info.catalogValEnd = valEnd
			} else if second == "specialists" && valStart < n && text[valStart] == '{' {
				info.hasSpecInlineTable = true
			}
		}

		if len(section) == 2 && section[0] == "stewardkit" && section[1] == "specialists" {
			info.specInsertPos = lineEnd
		} else if (len(section) == 0 || (len(section) == 1 && section[0] == "stewardkit")) &&
			fullLen >= 3 &&
			tomlPathAt(section, keyPath, 0) == "stewardkit" &&
			tomlPathAt(section, keyPath, 1) == "specialists" {
			info.hasSpecDottedInWK = true
			info.specDottedInsertPos = lineEnd
			if len(section) == 1 {
				info.specDottedKeyPrefix = "specialists."
			} else {
				info.specDottedKeyPrefix = "stewardkit.specialists."
			}
		}
		pos = lineEnd
	}
	return info
}

func backfillTOML(
	text string,
	origParsed map[string]any,
	label string,
	specs []backfillKeySpec,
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

	var origSpec map[string]any
	if origWK != nil {
		if rawSpec, ok := origWK["specialists"]; ok {
			specMap, isMap := rawSpec.(map[string]any)
			if !isMap {
				return "", nil, nil, false, newConfigError("[stewardkit.specialists] in %s must be a table", label)
			}
			origSpec = specMap
		}
	}

	var missingSpecs []backfillKeySpec
	for _, spec := range specs {
		if origSpec == nil {
			missingSpecs = append(missingSpecs, spec)
		} else if _, exists := origSpec[spec.key]; !exists {
			missingSpecs = append(missingSpecs, spec)
		}
	}

	if !needClearCatalog && len(missingSpecs) == 0 {
		return text, origParsed, []string{}, false, nil
	}

	eol := detectLineEnding(text)
	updated := text
	changes := make([]string, 0, len(missingSpecs)+1)
	scan := scanTOMLForBackfill(updated)

	// Step 1: Surgically clear legacy default recommended_specialist_catalog -> ""
	if needClearCatalog {
		if scan.catalogValStart < 0 {
			return "", nil, nil, false, newConfigError(
				"unable to safely locate [stewardkit].recommended_specialist_catalog in %s "+
					"(inline tables must be updated manually)",
				label,
			)
		}
		updated = updated[:scan.catalogValStart] + `""` + updated[scan.catalogValEnd:]
		delta := 2 - (scan.catalogValEnd - scan.catalogValStart)
		if scan.specInsertPos >= scan.catalogValEnd {
			scan.specInsertPos += delta
		}
		if scan.specDottedInsertPos >= scan.catalogValEnd {
			scan.specDottedInsertPos += delta
		}
		changes = append(changes, `cleared legacy recommended_specialist_catalog default to ""`)
	}

	// Step 2: Surgically insert missing [stewardkit.specialists] keys or append table
	if len(missingSpecs) > 0 {
		switch {
		case scan.hasSpecTableHeader && scan.specInsertPos >= 0:
			var block strings.Builder
			if scan.specInsertPos > 0 && updated[scan.specInsertPos-1] != '\n' {
				block.WriteString(eol)
			}
			for _, spec := range missingSpecs {
				block.WriteString(spec.key)
				block.WriteString(" = ")
				block.WriteString(spec.tomlVal)
				block.WriteString(eol)
				changes = append(changes, fmt.Sprintf("added specialists.%s = %s", spec.key, spec.tomlVal))
			}
			updated = updated[:scan.specInsertPos] + block.String() + updated[scan.specInsertPos:]

		case scan.hasSpecInlineTable:
			return "", nil, nil, false, newConfigError(
				"unable to backfill missing keys into inline [stewardkit].specialists table in %s "+
					"(convert it to a [stewardkit.specialists] table manually)",
				label,
			)

		case scan.hasSpecDottedInWK && scan.specDottedInsertPos >= 0 && scan.specDottedKeyPrefix != "":
			var block strings.Builder
			if scan.specDottedInsertPos > 0 && updated[scan.specDottedInsertPos-1] != '\n' {
				block.WriteString(eol)
			}
			for _, spec := range missingSpecs {
				block.WriteString(scan.specDottedKeyPrefix)
				block.WriteString(spec.key)
				block.WriteString(" = ")
				block.WriteString(spec.tomlVal)
				block.WriteString(eol)
				changes = append(changes, fmt.Sprintf("added specialists.%s = %s", spec.key, spec.tomlVal))
			}
			updated = updated[:scan.specDottedInsertPos] + block.String() + updated[scan.specDottedInsertPos:]

		case origSpec != nil && !scan.hasSpecSubtableHeader:
			return "", nil, nil, false, newConfigError(
				"unable to safely locate [stewardkit.specialists] in %s "+
					"(inline tables must be updated manually)",
				label,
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
			block.WriteString("[stewardkit.specialists]")
			block.WriteString(eol)
			for _, spec := range missingSpecs {
				block.WriteString(spec.key)
				block.WriteString(" = ")
				block.WriteString(spec.tomlVal)
				block.WriteString(eol)
			}
			updated += block.String()
			changes = append(changes, "added [stewardkit.specialists] section with defaults")
		}
	}

	// Step 3: Verify via TOML round-trip that ONLY the intended keys changed semantically.
	newParsed, err := decodeTOMLMap(updated, label)
	if err != nil {
		return "", nil, nil, false, wrapConfigError(err, "rewritten %s failed TOML validation: %v", label, err)
	}
	if err := verifyBackfillSemanticDiff(origParsed, newParsed, label, needClearCatalog, missingSpecs); err != nil {
		return "", nil, nil, false, err
	}

	return updated, newParsed, changes, true, nil
}

func verifyBackfillSemanticDiff(
	origParsed, newParsed map[string]any,
	label string,
	clearedCatalog bool,
	addedSpecs []backfillKeySpec,
) error {
	origOther := copyWithoutKey(origParsed, "stewardkit")
	newOther := copyWithoutKey(newParsed, "stewardkit")
	if !reflect.DeepEqual(origOther, newOther) {
		return newConfigError("rewritten %s altered top-level settings outside [stewardkit]; aborting", label)
	}

	origWK, _ := origParsed["stewardkit"].(map[string]any)
	newWK, ok := newParsed["stewardkit"].(map[string]any)
	if !ok {
		return newConfigError("rewritten %s missing [stewardkit] table; aborting", label)
	}

	origWKRest := copyWithoutKeys(origWK, "recommended_specialist_catalog", "specialists")
	newWKRest := copyWithoutKeys(newWK, "recommended_specialist_catalog", "specialists")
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

	if len(addedSpecs) == 0 {
		if !reflect.DeepEqual(origWK["specialists"], newWK["specialists"]) {
			return newConfigError("rewritten %s unexpectedly altered [stewardkit.specialists]; aborting", label)
		}
		return nil
	}

	origSpec, _ := origWK["specialists"].(map[string]any)
	newSpec, ok := newWK["specialists"].(map[string]any)
	if !ok {
		return newConfigError("rewritten %s missing [stewardkit.specialists] table; aborting", label)
	}
	expectedAdded := make(map[string]any, len(addedSpecs))
	for _, spec := range addedSpecs {
		expectedAdded[spec.key] = spec.expected
	}
	for k, origVal := range origSpec {
		newVal, exists := newSpec[k]
		if !exists || !reflect.DeepEqual(origVal, newVal) {
			return newConfigError("rewritten %s altered existing specialists.%s setting; aborting", label, k)
		}
	}
	for k, expectedVal := range expectedAdded {
		newVal, exists := newSpec[k]
		if !exists || !reflect.DeepEqual(newVal, expectedVal) {
			return newConfigError("rewritten %s did not set expected default for specialists.%s; aborting", label, k)
		}
	}
	for k := range newSpec {
		if origSpec != nil {
			if _, existed := origSpec[k]; existed {
				continue
			}
		}
		if _, wasAdded := expectedAdded[k]; !wasAdded {
			return newConfigError("rewritten %s introduced unexpected specialists.%s key; aborting", label, k)
		}
	}
	return nil
}

func copyWithoutKey(m map[string]any, exclude string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if k != exclude {
			out[k] = v
		}
	}
	return out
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
// defaults and migrates LegacyDefaultSpecialistCatalog to "" in project
// .stewardkit.toml text, validating the rewritten config in memory before returning.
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

	updated, newParsed, changes, changed, err := backfillTOML(text, origParsed, label, projectSpecialistsBackfillSpecs)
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

// BackfillUserConfigTOML surgically backfills missing Global Mode
// [stewardkit.specialists] defaults (never repo-only storage/repo_dir) and
// migrates LegacyDefaultSpecialistCatalog to "" in user config.toml text,
// validating the rewritten user config in memory before returning.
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

	updated, newParsed, changes, changed, err := backfillTOML(text, origParsed, label, userSpecialistsBackfillSpecs)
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
		return nil, newConfigError("user config not found at %s (run `stewardkit user-config init` to create one)", ucFile)
	}

	resolvedParent := filepath.Dir(resolvedFile)
	base := filepath.Base(resolvedFile)

	rawText, err := fsutil.ReadRegularUTF8InRoot(resolvedParent, base, MaxConfigBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, newConfigError("user config not found at %s (run `stewardkit user-config init` to create one)", ucFile)
		}
		if errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			return nil, newConfigError("refusing to overwrite symlinked user config: %s", ucFile)
		}
		if errors.Is(err, fsutil.ErrNotRegularFile) {
			return nil, newConfigError("user config path must be a regular file: %s", ucFile)
		}
		return nil, wrapConfigError(err, "unable to read %s: %v", ucFile, err)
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
			return nil, newConfigError("refusing to overwrite symlinked user config: %s", ucFile)
		}
		if errors.Is(err, fsutil.ErrNotRegularFile) {
			return nil, newConfigError("user config path must be a regular file: %s", ucFile)
		}
		return nil, wrapConfigError(err, "unable to write user config %s: %v", ucFile, err)
	}
	return res, nil
}
