package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/pelletier/go-toml/v2/unstable"

	"github.com/mitchell-abbott/maldrek/v3/internal/fsutil"
	"github.com/mitchell-abbott/maldrek/v3/internal/prescreens"
)

const (
	// SchemaURLBase is the canonical prefix for Maldrek-hosted TOML JSON Schemas.
	SchemaURLBase = "https://maldrek.dev/schemas/"
	// SchemaURLProject is the versioned JSON Schema URL for .maldrek.toml.
	SchemaURLProject = "https://maldrek.dev/schemas/v3/maldrek.schema.json"
	// SchemaURLLocal is the versioned JSON Schema URL for .maldrek.local.toml.
	SchemaURLLocal = "https://maldrek.dev/schemas/v3/maldrek-local.schema.json"
	// SchemaURLUser is the versioned JSON Schema URL for user config.toml.
	SchemaURLUser = "https://maldrek.dev/schemas/v3/user-config.schema.json"
	// SchemaURLLatestProject is the floating latest JSON Schema URL for .maldrek.toml.
	SchemaURLLatestProject = "https://maldrek.dev/schemas/maldrek.schema.json"
	// SchemaURLLatestLocal is the floating latest JSON Schema URL for .maldrek.local.toml.
	SchemaURLLatestLocal = "https://maldrek.dev/schemas/maldrek-local.schema.json"
	// SchemaURLLatestUser is the floating latest JSON Schema URL for user config.toml.
	SchemaURLLatestUser = "https://maldrek.dev/schemas/user-config.schema.json"

	legacySchemaURLBase = "https://stewardkit.dev/schemas/"

	autoMigrateRevision          = 2
	userMigrateSentinelFilename  = "config-migrated-v3.json"
	localMigrateSentinelFilename = "local-config-migrated-v3.json"
	maxAutoMigrateSentinelBytes  = 64 * 1024
	utf8BOM                      = "\xef\xbb\xbf"
)

// AutoMigrateOptions configures best-effort personal config auto-migration on upgrade.
type AutoMigrateOptions struct {
	ResolveOptions
	RepoRoot string
}

type fileFingerprint struct {
	Size    int64 `json:"size"`
	MtimeNS int64 `json:"mtime_ns"`
}

type userMigrateSentinel struct {
	Revision   int              `json:"revision"`
	UserConfig *fileFingerprint `json:"user_config,omitempty"`
}

type localMigrateSentinel struct {
	Revision    int              `json:"revision"`
	LocalConfig *fileFingerprint `json:"local_config,omitempty"`
}

// SplitUTF8BOM separates an optional leading UTF-8 byte order mark (\xef\xbb\xbf)
// from s, returning (bom, body) where bom is either "\xef\xbb\xbf" or "".
func SplitUTF8BOM(s string) (bom, body string) {
	if strings.HasPrefix(s, utf8BOM) {
		return utf8BOM, s[len(utf8BOM):]
	}
	return "", s
}

// EnsureSchemaDirective ensures text begins with a Taplo/TOML #:schema directive
// pointing to schemaURL. Existing Maldrek/StewardKit schema URLs are replaced in
// place; custom non-Maldrek #:schema URLs are preserved untouched. Preserves
// optional UTF-8 BOM and dominant LF/CRLF line endings.
func EnsureSchemaDirective(text, schemaURL string) (updated string, changed bool) {
	bom, body := SplitUTF8BOM(text)
	eol := detectLineEnding(body)

	// Scan leading comment and blank lines before the first TOML expression.
	offset := 0
	for offset < len(body) {
		lineEnd := offset
		for lineEnd < len(body) && body[lineEnd] != '\n' {
			lineEnd++
		}
		rawLine := body[offset:lineEnd]
		hasLF := lineEnd < len(body) && body[lineEnd] == '\n'
		lineContent := strings.TrimSuffix(rawLine, "\r")
		trimmed := strings.TrimLeft(lineContent, " \t")

		if trimmed == "" {
			if !hasLF {
				break
			}
			offset = lineEnd + 1
			continue
		}
		if !strings.HasPrefix(trimmed, "#") {
			break
		}
		if strings.HasPrefix(trimmed, "#:schema ") {
			indentLen := len(lineContent) - len(trimmed)
			indent := lineContent[:indentLen]
			existingURL := strings.TrimSpace(strings.TrimPrefix(trimmed, "#:schema "))
			if existingURL == schemaURL {
				return text, false
			}
			if strings.HasPrefix(existingURL, SchemaURLBase) || strings.HasPrefix(existingURL, legacySchemaURLBase) {
				cr := ""
				if strings.HasSuffix(rawLine, "\r") {
					cr = "\r"
				}
				repl := indent + "#:schema " + schemaURL + cr
				return bom + body[:offset] + repl + body[lineEnd:], true
			}
			// Preserve custom non-Maldrek #:schema directive untouched.
			return text, false
		}
		if !hasLF {
			break
		}
		offset = lineEnd + 1
	}

	// No #:schema directive found in the header; prepend one.
	firstLineEnd := strings.IndexByte(body, '\n')
	var firstLine string
	if firstLineEnd >= 0 {
		firstLine = strings.TrimSuffix(body[:firstLineEnd], "\r")
	} else {
		firstLine = strings.TrimSuffix(body, "\r")
	}
	sep := eol
	if strings.HasPrefix(strings.TrimLeft(firstLine, " \t"), "[") {
		sep = eol + eol
	}
	return bom + "#:schema " + schemaURL + sep + body, true
}

func isRetiredKeyInSection(path []string) bool {
	if len(path) == 2 && path[0] == "maldrek" {
		return retiredMaldrekKeys[path[1]]
	}
	if len(path) == 3 && path[0] == "maldrek" && path[1] == "hygiene" {
		return retiredHygieneKeys[path[2]]
	}
	if len(path) == 3 && path[0] == "maldrek" && path[1] == "bar" {
		return retiredBarKeys[path[2]]
	}
	return false
}

func barModeState(origParsed map[string]any, modeKey string) (present bool, val string) {
	wk, ok := origParsed["maldrek"].(map[string]any)
	if !ok {
		return false, ""
	}
	bar, ok := wk["bar"].(map[string]any)
	if !ok {
		return false, ""
	}
	raw, exists := bar[modeKey]
	if !exists {
		return false, ""
	}
	s, isStr := raw.(string)
	if !isStr {
		return true, ""
	}
	return true, s
}

func barAuditBoolKeyToMode(key string) (modeKey string, ok bool) {
	switch key {
	case "security_audit":
		return "security_audit_mode", true
	case "performance_audit":
		return "performance_audit_mode", true
	default:
		return "", false
	}
}

type auditMigrationPlan struct {
	boolIsFalse bool
	modePresent bool
	modeIsAuto  bool
}

func isFalseBoolNode(raw string, node *unstable.Node) bool {
	if node == nil || node.Kind != unstable.Bool {
		return false
	}
	if len(node.Data) > 0 {
		return string(node.Data) == "false"
	}
	start := int(node.Raw.Offset)
	end := start + int(node.Raw.Length)
	if start >= 0 && end <= len(raw) && end > start {
		return strings.TrimSpace(raw[start:end]) == "false"
	}
	return false
}

func trailingCommentSuffix(raw string, kvEnd, lineEnd int) string {
	if kvEnd >= lineEnd || kvEnd < 0 || lineEnd > len(raw) {
		return ""
	}
	return raw[kvEnd:lineEnd]
}

func leadingIndent(raw string, lineStart, kvStart int) string {
	if lineStart < 0 || kvStart < lineStart || kvStart > len(raw) {
		return ""
	}
	return raw[lineStart:kvStart]
}

type retiredTableHeader struct {
	tableKey    string // "hygiene", "bar", "specialists", or "tier_map"
	lineStart   int
	lineEnd     int
	keptCount   int
	keptChild   int
	parentKey   string // optional parent tableKey (e.g. "specialists" for "tier_map")
	wasModified bool   // true if a key/child was dropped from this table during migration
}

func hasFutureSchemaVersion(origParsed map[string]any) bool {
	wk, ok := origParsed["maldrek"].(map[string]any)
	if !ok {
		return false
	}
	rawSV, hasSV := wk["schema_version"]
	if !hasSV {
		return false
	}
	sv, err := parseSchemaVersion(rawSV)
	return err == nil && sv > CurrentSchemaVersion
}

func buildAuditMigrationPlans(origParsed map[string]any) map[string]auditMigrationPlan {
	plans := map[string]auditMigrationPlan{}
	wk, ok := origParsed["maldrek"].(map[string]any)
	if !ok {
		return plans
	}
	bar, ok := wk["bar"].(map[string]any)
	if !ok {
		return plans
	}
	for _, pair := range [][2]string{
		{"security_audit", "security_audit_mode"},
		{"performance_audit", "performance_audit_mode"},
	} {
		rawBool, hasBool := bar[pair[0]]
		if !hasBool {
			continue
		}
		bVal, isBool := rawBool.(bool)
		modePresent, modeVal := barModeState(origParsed, pair[1])
		plans[pair[0]] = auditMigrationPlan{
			boolIsFalse: isBool && !bVal,
			modePresent: modePresent,
			modeIsAuto:  modePresent && strings.EqualFold(strings.TrimSpace(modeVal), "auto"),
		}
	}
	return plans
}

func isAuditModeAutoToOff(leaf string, plans map[string]auditMigrationPlan) bool {
	switch leaf {
	case "security_audit_mode":
		return plans["security_audit"].boolIsFalse && plans["security_audit"].modeIsAuto
	case "performance_audit_mode":
		return plans["performance_audit"].boolIsFalse && plans["performance_audit"].modeIsAuto
	default:
		return false
	}
}

func shouldMigrateAuditBoolToOff(fullPath []string, raw string, val *unstable.Node, plans map[string]auditMigrationPlan) (modeKey string, ok bool) {
	if len(fullPath) != 3 || fullPath[0] != "maldrek" || fullPath[1] != "bar" {
		return "", false
	}
	leaf := fullPath[2]
	modeKey, isAuditBool := barAuditBoolKeyToMode(leaf)
	if !isAuditBool {
		return "", false
	}
	plan := plans[leaf]
	if plan.boolIsFalse && isFalseBoolNode(raw, val) && !plan.modePresent {
		return modeKey, true
	}
	return "", false
}

func tierMapHasDevin(origParsed map[string]any) bool {
	wk, ok := origParsed["maldrek"].(map[string]any)
	if !ok {
		return false
	}
	spec, ok := wk["specialists"].(map[string]any)
	if !ok {
		return false
	}
	tm, ok := spec["tier_map"].(map[string]any)
	if !ok {
		return false
	}
	_, exists := tm["devin"]
	return exists
}

func tierMapHarnessMigrationAction(harness string, hasDevin bool) string {
	canonical, skip := resolveTierMapHarnessKey(harness, func(target string) bool {
		return target == "devin" && hasDevin
	})
	if skip {
		return "drop"
	}
	if canonical != harness && canonical == "devin" {
		return "rename"
	}
	return ""
}

func nthTOMLKeyTokenBounds(expr *unstable.Node, idx int) (start, end int, ok bool) {
	if idx < 0 {
		return 0, 0, false
	}
	i := 0
	it := expr.Key()
	for it.Next() {
		if i == idx {
			k := it.Node()
			s := int(k.Raw.Offset)
			return s, s + int(k.Raw.Length), true
		}
		i++
	}
	return 0, 0, false
}

func migrateHarnessesArrayValues(items []string) (migrated []string, changed bool, replacement string) {
	for _, raw := range items {
		norm := strings.ToLower(strings.TrimSpace(raw))
		if _, retired := RetiredHarnessReason(norm); retired {
			changed = true
			continue
		}
		if _, isAlias := HarnessAliases[norm]; isAlias {
			changed = true
		}
	}
	if !changed {
		return items, false, ""
	}
	seen := make(map[string]bool, len(items))
	migrated = make([]string, 0, len(items))
	for _, raw := range items {
		norm := strings.ToLower(strings.TrimSpace(raw))
		if _, retired := RetiredHarnessReason(norm); retired {
			continue
		}
		canonical := ResolveHarnessAlias(norm)
		if !seen[canonical] {
			seen[canonical] = true
			migrated = append(migrated, canonical)
		}
	}
	if len(migrated) == 0 || setsEqual(toSet(migrated...), ValidHarnesses) {
		return migrated, true, tomlStr(HarnessesAll)
	}
	return migrated, true, tomlStrList(migrated)
}

func migrateHarnessesArrayNode(arrNode *unstable.Node) (repl string, changed bool, summary string) {
	if arrNode == nil || arrNode.Kind != unstable.Array {
		return "", false, ""
	}
	var items []string
	it := arrNode.Children()
	for it.Next() {
		child := it.Node()
		if child.Kind != unstable.String {
			return "", false, ""
		}
		items = append(items, string(child.Data))
	}
	_, changed, repl = migrateHarnessesArrayValues(items)
	if !changed {
		return "", false, ""
	}
	return repl, true, fmt.Sprintf("migrated harnesses to %s", repl)
}

func pruneEmptySectionHeaders(text string, headers []*retiredTableHeader, pruneEmptySpecialists bool) ([]textEdit, []string) {
	pruned := make([]bool, len(headers))
	var edits []textEdit
	var changes []string
	for {
		progressed := false
		for i, h := range headers {
			if pruned[i] {
				continue
			}
			if h.tableKey == "specialists" && !pruneEmptySpecialists {
				continue
			}
			if (h.tableKey == "tier_map" || h.tableKey == "specialists") && !h.wasModified {
				continue
			}
			if h.keptCount != 0 || h.keptChild != 0 {
				continue
			}
			pruned[i] = true
			progressed = true
			end := h.lineEnd
			// Consume one trailing blank line right after the removed header if present.
			if end < len(text) {
				nextLineEnd := skipTOMLLine(text, end)
				if strings.TrimSpace(text[end:nextLineEnd]) == "" {
					end = nextLineEnd
				}
			}
			edits = append(edits, textEdit{start: h.lineStart, end: end, repl: ""})
			label := "[maldrek." + h.tableKey + "]"
			if h.tableKey == "tier_map" {
				label = "[maldrek.specialists.tier_map]"
			}
			changes = append(changes, fmt.Sprintf("removed empty %s section", label))
			if h.parentKey != "" {
				for _, p := range headers {
					if p.tableKey == h.parentKey && p.keptChild > 0 {
						p.keptChild--
						p.wasModified = true
					}
				}
			}
		}
		if !progressed {
			break
		}
	}
	return edits, changes
}

func stripRetiredKeysTOML(
	text string,
	origParsed map[string]any,
	pruneEmptyTables bool,
) (updated string, changes []string, err error) {
	var p unstable.Parser
	p.Reset([]byte(text))

	var section []string
	var edits []textEdit
	var headers []*retiredTableHeader
	var currentHeader *retiredTableHeader
	currentSectionDropped := false

	// When schema_version > CurrentSchemaVersion, preserve schema_version so forward-compat stays intact.
	preserveSchemaVersion := hasFutureSchemaVersion(origParsed)
	plans := buildAuditMigrationPlans(origParsed)
	hasDevin := tierMapHasDevin(origParsed)

	markHeaderModified := func(tableKey string) {
		for _, h := range headers {
			if h.tableKey == tableKey {
				h.wasModified = true
			}
		}
	}

	for p.NextExpression() {
		expr := p.Expression()
		switch expr.Kind {
		case unstable.Table, unstable.ArrayTable:
			span := collectTOMLKeySpan(expr, section)
			section = span.path
			currentHeader = nil
			currentSectionDropped = false

			if len(section) >= 4 && section[0] == "maldrek" && section[1] == "specialists" && section[2] == "tier_map" {
				action := tierMapHarnessMigrationAction(section[3], hasDevin)
				if expr.Kind == unstable.Table && action == "drop" {
					currentSectionDropped = true
					lineStart := 0
					if span.firstKey != nil {
						lineStart = lineStartOf(text, span.firstKeyStart)
					}
					lineEnd := skipTOMLLine(text, span.lastKeyEnd)
					if lineEnd < len(text) {
						nextLineEnd := skipTOMLLine(text, lineEnd)
						if strings.TrimSpace(text[lineEnd:nextLineEnd]) == "" {
							lineEnd = nextLineEnd
						}
					}
					edits = append(edits, textEdit{start: lineStart, end: lineEnd, repl: ""})
					changes = append(changes, fmt.Sprintf("removed retired tier_map.%s section", section[3]))
					markHeaderModified("tier_map")
					markHeaderModified("specialists")
					continue
				}
				if expr.Kind == unstable.Table && action == "rename" {
					if tokStart, tokEnd, ok := nthTOMLKeyTokenBounds(expr, 3); ok {
						edits = append(edits, textEdit{start: tokStart, end: tokEnd, repl: "devin"})
						changes = append(changes, "renamed tier_map.windsurf to tier_map.devin")
					}
				}
				for _, h := range headers {
					if h.tableKey == "tier_map" || h.tableKey == "specialists" {
						h.keptChild++
					}
				}
				continue
			}

			if len(section) >= 2 && section[0] == "maldrek" && (section[1] == "hygiene" || section[1] == "bar" || section[1] == "specialists") {
				if expr.Kind == unstable.Table && len(section) == 2 {
					lineStart := 0
					if span.firstKey != nil {
						lineStart = lineStartOf(text, span.firstKeyStart)
					}
					lineEnd := skipTOMLLine(text, span.lastKeyEnd)
					h := &retiredTableHeader{
						tableKey:  section[1],
						lineStart: lineStart,
						lineEnd:   lineEnd,
					}
					headers = append(headers, h)
					currentHeader = h
				} else if expr.Kind == unstable.Table && len(section) == 3 && section[1] == "specialists" && section[2] == "tier_map" {
					lineStart := 0
					if span.firstKey != nil {
						lineStart = lineStartOf(text, span.firstKeyStart)
					}
					lineEnd := skipTOMLLine(text, span.lastKeyEnd)
					h := &retiredTableHeader{
						tableKey:  "tier_map",
						parentKey: "specialists",
						lineStart: lineStart,
						lineEnd:   lineEnd,
					}
					headers = append(headers, h)
					currentHeader = h
					for _, parent := range headers {
						if parent.tableKey == "specialists" {
							parent.keptChild++
						}
					}
				} else if len(section) >= 3 {
					for _, h := range headers {
						if h.tableKey == section[1] {
							h.keptChild++
						}
					}
				}
			}

		case unstable.KeyValue:
			span := collectTOMLKeySpan(expr, nil)
			fullPath := make([]string, 0, len(section)+len(span.path))
			fullPath = append(fullPath, section...)
			fullPath = append(fullPath, span.path...)

			kvStart, kvEnd := tomlExprBounds(expr, span)
			lineStart := lineStartOf(text, kvStart)
			lineEnd := skipTOMLLine(text, kvEnd)

			if currentSectionDropped {
				edits = append(edits, textEdit{start: lineStart, end: lineEnd, repl: ""})
				continue
			}

			val := expr.Value()

			// Pass 2: [maldrek].harnesses array migration (strip roo/gemini, map windsurf->devin).
			if len(fullPath) == 2 && fullPath[0] == "maldrek" && fullPath[1] == "harnesses" && val != nil && val.Kind == unstable.Array {
				valStart, valEnd := tomlKeyValueValSpan(text, expr, span.lastKeyEnd)
				if valStart >= 0 && valEnd >= valStart {
					if repl, modified, summary := migrateHarnessesArrayNode(val); modified {
						edits = append(edits, textEdit{start: valStart, end: valEnd, repl: repl})
						changes = append(changes, summary)
					}
				}
				if currentHeader != nil {
					currentHeader.keptCount++
				}
				continue
			}

			// Handle inline tables: maldrek, maldrek.hygiene, maldrek.bar, maldrek.specialists, maldrek.specialists.tier_map
			if val != nil && val.Kind == unstable.InlineTable {
				var tableKind string
				if len(fullPath) == 1 && fullPath[0] == "maldrek" {
					tableKind = "maldrek"
				} else if len(fullPath) == 2 && fullPath[0] == "maldrek" && (fullPath[1] == "hygiene" || fullPath[1] == "bar" || fullPath[1] == "specialists") {
					tableKind = fullPath[1]
				} else if len(fullPath) == 3 && fullPath[0] == "maldrek" && fullPath[1] == "specialists" && fullPath[2] == "tier_map" {
					tableKind = "tier_map"
				}
				if tableKind != "" {
					valStart, valEnd := tomlKeyValueValSpan(text, expr, span.lastKeyEnd)
					if valStart >= 0 && valEnd >= valStart {
						repl, inlineChanges, modified := rewriteInlineRetiredTable(text, val, tableKind, plans, preserveSchemaVersion, hasDevin)
						if modified {
							if tableKind == "tier_map" && repl == "{}" {
								edits = append(edits, textEdit{start: lineStart, end: lineEnd, repl: ""})
								changes = append(changes, inlineChanges...)
								if currentHeader != nil {
									currentHeader.wasModified = true
								}
								continue
							}
							edits = append(edits, textEdit{start: valStart, end: valEnd, repl: repl})
							changes = append(changes, inlineChanges...)
							if currentHeader != nil && repl != "{}" {
								currentHeader.keptCount++
							} else if currentHeader != nil {
								currentHeader.wasModified = true
							}
							continue
						}
					}
				}
			}

			// Pass 3: dotted keys under maldrek.specialists.tier_map.{roo,gemini,windsurf}
			if len(fullPath) >= 4 && fullPath[0] == "maldrek" && fullPath[1] == "specialists" && fullPath[2] == "tier_map" {
				action := tierMapHarnessMigrationAction(fullPath[3], hasDevin)
				if action == "drop" {
					edits = append(edits, textEdit{start: lineStart, end: lineEnd, repl: ""})
					changes = append(changes, fmt.Sprintf("removed retired key %s", strings.Join(fullPath[1:], ".")))
					if currentHeader != nil {
						currentHeader.wasModified = true
					}
					continue
				}
				if action == "rename" {
					keyIdx := 3 - len(section)
					if tokStart, tokEnd, ok := nthTOMLKeyTokenBounds(expr, keyIdx); ok {
						edits = append(edits, textEdit{start: tokStart, end: tokEnd, repl: "devin"})
						changes = append(changes, "renamed tier_map.windsurf to tier_map.devin")
					}
					if currentHeader != nil {
						currentHeader.keptCount++
					}
					continue
				}
			}

			// Handle bar.<bool>_mode = "auto" when bar.<bool> = false is also present in this file.
			leaf := fullPath[len(fullPath)-1]
			if len(fullPath) == 3 && fullPath[0] == "maldrek" && fullPath[1] == "bar" && isAuditModeAutoToOff(leaf, plans) {
				valStart, valEnd := tomlKeyValueValSpan(text, expr, span.lastKeyEnd)
				if valStart >= 0 && valEnd >= valStart {
					edits = append(edits, textEdit{start: valStart, end: valEnd, repl: tomlStr("off")})
					changes = append(changes, fmt.Sprintf("migrated bar.%s to \"off\"", leaf))
				}
				if currentHeader != nil {
					currentHeader.keptCount++
				}
				continue
			}

			if !isRetiredKeyInSection(fullPath) || (preserveSchemaVersion && len(fullPath) == 2 && fullPath[0] == "maldrek" && fullPath[1] == "schema_version") {
				if currentHeader != nil {
					currentHeader.keptCount++
				}
				continue
			}

			// Retired key! Check if it's bar.security_audit = false / bar.performance_audit = false with absent *_mode.
			if modeKey, ok := shouldMigrateAuditBoolToOff(fullPath, text, val, plans); ok {
				newKeyText := text[kvStart:span.lastKeyStart] + modeKey
				indent := leadingIndent(text, lineStart, kvStart)
				suffix := trailingCommentSuffix(text, kvEnd, lineEnd)
				edits = append(edits, textEdit{
					start: lineStart,
					end:   lineEnd,
					repl:  indent + newKeyText + ` = "off"` + suffix,
				})
				changes = append(changes, fmt.Sprintf(`migrated bar.%s = false to bar.%s = "off"`, leaf, modeKey))
				if currentHeader != nil {
					currentHeader.keptCount++
				}
				continue
			}

			// Otherwise delete the retired key line entirely.
			edits = append(edits, textEdit{start: lineStart, end: lineEnd, repl: ""})
			labelKey := strings.Join(fullPath[1:], ".")
			changes = append(changes, fmt.Sprintf("removed retired key %s", labelKey))
			if currentHeader != nil {
				currentHeader.wasModified = true
			}
		}
	}

	if pErr := p.Error(); pErr != nil {
		return "", nil, wrapConfigError(pErr, "invalid TOML during migration: %v", pErr)
	}

	// Always prune empty tier_map headers left by migration; prune hygiene/bar/specialists when pruneEmptyTables is true.
	if pruneEmptyTables {
		hdrEdits, hdrChanges := pruneEmptySectionHeaders(text, headers, true)
		edits = append(edits, hdrEdits...)
		changes = append(changes, hdrChanges...)
	} else {
		var tierOnly []*retiredTableHeader
		for _, h := range headers {
			if h.tableKey == "tier_map" {
				tierOnly = append(tierOnly, h)
			}
		}
		hdrEdits, hdrChanges := pruneEmptySectionHeaders(text, tierOnly, false)
		edits = append(edits, hdrEdits...)
		changes = append(changes, hdrChanges...)
	}

	if len(edits) == 0 {
		return text, nil, nil
	}
	return applyTextEdits(text, edits), changes, nil
}

func rewriteInlineRetiredTable(
	raw string,
	tableNode *unstable.Node,
	tableKind string,
	plans map[string]auditMigrationPlan,
	preserveSchemaVersion bool,
	hasDevin bool,
) (string, []string, bool) {
	it := tableNode.Children()
	var kept []string
	var changes []string
	modified := false

	for it.Next() {
		child := it.Node()
		if child.Kind != unstable.KeyValue {
			continue
		}
		span := collectTOMLKeySpan(child, nil)
		start, end := tomlExprBounds(child, span)
		val := child.Value()
		if val != nil && int(val.Raw.Offset+val.Raw.Length) > end {
			end = int(val.Raw.Offset + val.Raw.Length)
		}
		if start < 0 || end > len(raw) || end < start {
			continue
		}

		// Build full path under maldrek.
		var fullPath []string
		switch tableKind {
		case "maldrek":
			fullPath = append([]string{"maldrek"}, span.path...)
		case "tier_map":
			fullPath = append([]string{"maldrek", "specialists", "tier_map"}, span.path...)
		default:
			fullPath = append([]string{"maldrek", tableKind}, span.path...)
		}

		// Handle harnesses = [...] inside inline maldrek = { ... }
		if len(fullPath) == 2 && fullPath[0] == "maldrek" && fullPath[1] == "harnesses" && val != nil && val.Kind == unstable.Array {
			if repl, subMod, summary := migrateHarnessesArrayNode(val); subMod {
				valStart, valEnd := tomlKeyValueValSpan(raw, child, span.lastKeyEnd)
				if valStart >= start && valEnd <= end {
					modified = true
					changes = append(changes, summary)
					kept = append(kept, strings.TrimSpace(raw[start:valStart])+" "+repl)
					continue
				}
			}
		}

		// Handle nested bar/hygiene/specialists inline table inside maldrek = { ... }
		if val != nil && val.Kind == unstable.InlineTable && len(fullPath) == 2 && fullPath[0] == "maldrek" &&
			(fullPath[1] == "hygiene" || fullPath[1] == "bar" || fullPath[1] == "specialists") {
			subRepl, subChanges, subMod := rewriteInlineRetiredTable(raw, val, fullPath[1], plans, preserveSchemaVersion, hasDevin)
			if subMod {
				modified = true
				changes = append(changes, subChanges...)
				valStart, valEnd := tomlKeyValueValSpan(raw, child, span.lastKeyEnd)
				if valStart >= start && valEnd <= end {
					rebuilt := strings.TrimSpace(raw[start:valStart]) + " " + subRepl
					kept = append(kept, rebuilt)
					continue
				}
			}
		}

		// Handle nested tier_map inline table inside specialists = { tier_map = { ... } }
		if val != nil && val.Kind == unstable.InlineTable && len(fullPath) == 3 && fullPath[0] == "maldrek" && fullPath[1] == "specialists" && fullPath[2] == "tier_map" {
			subRepl, subChanges, subMod := rewriteInlineRetiredTable(raw, val, "tier_map", plans, preserveSchemaVersion, hasDevin)
			if subMod {
				modified = true
				changes = append(changes, subChanges...)
				if subRepl == "{}" {
					continue
				}
				valStart, valEnd := tomlKeyValueValSpan(raw, child, span.lastKeyEnd)
				if valStart >= start && valEnd <= end {
					rebuilt := strings.TrimSpace(raw[start:valStart]) + " " + subRepl
					kept = append(kept, rebuilt)
					continue
				}
			}
		}

		// Handle tier_map entries (drop roo/gemini or windsurf when hasDevin; rename windsurf->devin).
		if len(fullPath) >= 4 && fullPath[0] == "maldrek" && fullPath[1] == "specialists" && fullPath[2] == "tier_map" {
			action := tierMapHarnessMigrationAction(fullPath[3], hasDevin)
			if action == "drop" {
				modified = true
				changes = append(changes, fmt.Sprintf("removed retired key %s", strings.Join(fullPath[1:], ".")))
				continue
			}
			if action == "rename" {
				keyIdx := 3 - (len(fullPath) - len(span.path))
				if tokStart, tokEnd, ok := nthTOMLKeyTokenBounds(child, keyIdx); ok && tokStart >= start && tokEnd <= end {
					modified = true
					changes = append(changes, "renamed tier_map.windsurf to tier_map.devin")
					rebuilt := strings.TrimSpace(raw[start:tokStart] + "devin" + raw[tokEnd:end])
					kept = append(kept, rebuilt)
					continue
				}
			}
		}

		keyPrefix := ""
		if span.lastKeyStart > start {
			keyPrefix = raw[start:span.lastKeyStart]
		}
		leaf := fullPath[len(fullPath)-1]

		// Rewrite *_mode = "auto" -> "off" when matching retired bool = false is present.
		if len(fullPath) == 3 && fullPath[0] == "maldrek" && fullPath[1] == "bar" && isAuditModeAutoToOff(leaf, plans) {
			modified = true
			changes = append(changes, fmt.Sprintf(`migrated bar.%s to "off"`, leaf))
			kept = append(kept, fmt.Sprintf(`%s%s = "off"`, keyPrefix, leaf))
			continue
		}

		if isRetiredKeyInSection(fullPath) && !(preserveSchemaVersion && len(fullPath) == 2 && fullPath[0] == "maldrek" && fullPath[1] == "schema_version") {
			modified = true
			if modeKey, ok := shouldMigrateAuditBoolToOff(fullPath, raw, val, plans); ok {
				kept = append(kept, fmt.Sprintf(`%s%s = "off"`, keyPrefix, modeKey))
				changes = append(changes, fmt.Sprintf(`migrated bar.%s = false to bar.%s = "off"`, leaf, modeKey))
				continue
			}
			changes = append(changes, fmt.Sprintf("removed retired key %s", strings.Join(fullPath[1:], ".")))
			continue
		}

		kept = append(kept, strings.TrimSpace(raw[start:end]))
	}
	if !modified {
		return "", nil, false
	}
	if len(kept) == 0 {
		return "{}", changes, true
	}
	return "{ " + strings.Join(kept, ", ") + " }", changes, true
}

func cloneAnyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if sub, ok := v.(map[string]any); ok {
			out[k] = cloneAnyMap(sub)
		} else {
			out[k] = v
		}
	}
	return out
}

func normalizeEmptyMigratedTables(m map[string]any) map[string]any {
	out := cloneAnyMap(m)
	wk, ok := out["maldrek"].(map[string]any)
	if !ok {
		return out
	}
	for _, sub := range []string{"hygiene", "bar"} {
		if tbl, isMap := wk[sub].(map[string]any); isMap && len(tbl) == 0 {
			delete(wk, sub)
		}
	}
	if spec, isMap := wk["specialists"].(map[string]any); isMap {
		if tm, isTM := spec["tier_map"].(map[string]any); isTM && len(tm) == 0 {
			delete(spec, "tier_map")
		}
		if len(spec) == 0 {
			delete(wk, "specialists")
		}
	}
	if len(wk) == 0 {
		delete(out, "maldrek")
	}
	return out
}

func buildExpectedMigratedMap(origParsed map[string]any) map[string]any {
	expected := cloneAnyMap(origParsed)
	wk, ok := expected["maldrek"].(map[string]any)
	if !ok {
		return expected
	}
	preserveSV := hasFutureSchemaVersion(origParsed)
	for k := range retiredMaldrekKeys {
		if preserveSV && k == "schema_version" {
			continue
		}
		delete(wk, k)
	}
	if rawH, hasH := wk["harnesses"]; hasH {
		if items, ok := rawH.([]any); ok {
			strs := make([]string, 0, len(items))
			allStr := true
			for _, elem := range items {
				s, isStr := elem.(string)
				if !isStr {
					allStr = false
					break
				}
				strs = append(strs, s)
			}
			if allStr {
				migrated, changed, _ := migrateHarnessesArrayValues(strs)
				if changed {
					if len(migrated) == 0 || setsEqual(toSet(migrated...), ValidHarnesses) {
						wk["harnesses"] = HarnessesAll
					} else {
						asAny := make([]any, len(migrated))
						for i, s := range migrated {
							asAny[i] = s
						}
						wk["harnesses"] = asAny
					}
				}
			}
		}
	}
	if hyg, ok := wk["hygiene"].(map[string]any); ok {
		stripRetiredKeys(hyg, retiredHygieneKeys)
	}
	if bar, ok := wk["bar"].(map[string]any); ok {
		translateRetiredBarAuditKeys(bar)
	}
	if spec, ok := wk["specialists"].(map[string]any); ok {
		if tm, ok := spec["tier_map"].(map[string]any); ok {
			_, hasDevin := tm["devin"]
			for k := range RetiredHarnesses {
				delete(tm, k)
			}
			if ws, hasWS := tm["windsurf"]; hasWS {
				delete(tm, "windsurf")
				if !hasDevin {
					tm["devin"] = ws
				}
			}
		}
	}
	return expected
}

func migrateConfigTOML(
	text, label, schemaURL string,
	pruneEmptyTables bool,
	validateFn func(string) (*Config, error),
) (*BackfillResult, error) {
	bom, body := SplitUTF8BOM(text)

	origParsed, err := decodeTOMLMap(body, label)
	if err != nil {
		return nil, err
	}
	origCfg, err := validateFn(body)
	if err != nil {
		return nil, err
	}

	updatedBody, stripChanges, err := stripRetiredKeysTOML(body, origParsed, pruneEmptyTables)
	if err != nil {
		return nil, err
	}
	changes := make([]string, 0, len(stripChanges)+1)
	changes = append(changes, stripChanges...)

	updated := bom + updatedBody
	withSchema, schemaChanged := EnsureSchemaDirective(updated, schemaURL)
	if schemaChanged {
		updated = withSchema
		changes = append(changes, fmt.Sprintf("set #:schema %s", schemaURL))
	}

	if len(changes) == 0 {
		return &BackfillResult{
			Action:  "unchanged",
			Content: text,
			Changes: []string{},
			Detail:  "config already up to date",
			Config:  origCfg,
		}, nil
	}

	// Re-decode and verify semantic diff (strip BOM before TOML decode).
	_, updatedNoBOM := SplitUTF8BOM(updated)
	newParsed, err := decodeTOMLMap(updatedNoBOM, label)
	if err != nil {
		return nil, wrapConfigError(err, "migrated %s failed TOML validation: %v", label, err)
	}
	expected := buildExpectedMigratedMap(origParsed)
	if !reflect.DeepEqual(normalizeEmptyMigratedTables(expected), normalizeEmptyMigratedTables(newParsed)) {
		return nil, newConfigError("migrated %s altered settings outside retired keys; aborting", label)
	}
	validatedCfg, err := validateFn(updatedNoBOM)
	if err != nil {
		return nil, wrapConfigError(err, "migrated %s failed config validation: %v", label, err)
	}
	return &BackfillResult{
		Action:  "updated",
		Content: updated,
		Changes: changes,
		Detail:  strings.Join(changes, "; "),
		Config:  validatedCfg,
	}, nil
}

// MigrateProjectConfigTOML strips all 7 retired keys (translating bar.*_audit = false
// to *_audit_mode = "off" where needed) and ensures the versioned #:schema directive
// on .maldrek.toml text.
func MigrateProjectConfigTOML(text, label string) (*BackfillResult, error) {
	if label == "" {
		label = ConfigFilename
	}
	return migrateConfigTOML(text, label, SchemaURLProject, false, func(s string) (*Config, error) {
		return ParseProjectConfigTOML(s, label)
	})
}

// MigrateLocalConfigTOML strips all 7 retired keys (translating bar.*_audit = false
// to *_audit_mode = "off" where needed), prunes empty [maldrek.hygiene]/[maldrek.bar]
// tables, and ensures the versioned #:schema directive on .maldrek.local.toml text.
func MigrateLocalConfigTOML(text, label string) (*BackfillResult, error) {
	if label == "" {
		label = LocalConfigFilename
	}
	return migrateConfigTOML(text, label, SchemaURLLocal, true, func(s string) (*Config, error) {
		if _, err := ValidateLocalConfigTOML(s, label); err != nil {
			return nil, err
		}
		return nil, nil
	})
}

// MigrateUserConfigTOML strips all 7 retired keys (translating bar.*_audit = false
// to *_audit_mode = "off" where needed) and ensures the versioned #:schema directive
// on user config.toml text.
func MigrateUserConfigTOML(text, label string) (*BackfillResult, error) {
	if label == "" {
		label = UserConfigFilename
	}
	return migrateConfigTOML(text, label, SchemaURLUser, false, func(s string) (*Config, error) {
		if _, err := parseUserConfigTOML(s, label); err != nil {
			return nil, err
		}
		return nil, nil
	})
}

// MigrateUserConfigOnUpgrade migrates the user-level config.toml resolved from opts.
// Unlike BackfillUserConfig, it returns Action="absent" if no user config exists
// (never creating one) and Action="skipped" if the target is a symlink/junction.
func MigrateUserConfigOnUpgrade(opts ResolveOptions, dryRun bool) (*BackfillResult, error) {
	ucFile, err := UserConfigPath(opts)
	if err != nil {
		return nil, err
	}
	exists, resolvedFile, err := inspectUserConfigPath(ucFile)
	if err != nil {
		return nil, err
	}
	if !exists {
		return &BackfillResult{
			Action:  "absent",
			Path:    ucFile,
			Changes: []string{},
			Detail:  "user config not present",
			DryRun:  dryRun,
		}, nil
	}
	isLink, err := fsutil.IsSymlinkOrJunction(resolvedFile)
	if err != nil {
		return nil, wrapConfigError(err, "unable to inspect user config %s: %v", ucFile, err)
	}
	if isLink {
		return &BackfillResult{
			Action:  "skipped",
			Path:    ucFile,
			Changes: []string{},
			Detail:  "symlinked user config preserved",
			DryRun:  dryRun,
		}, nil
	}
	return BackfillUserConfig(opts, dryRun)
}

func readRegularFingerprint(path string) (fileFingerprint, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return fileFingerprint{}, false
	}
	return fileFingerprint{
		Size:    info.Size(),
		MtimeNS: info.ModTime().UnixNano(),
	}, true
}

func fingerprintMatches(a *fileFingerprint, b fileFingerprint) bool {
	return a != nil && a.Size == b.Size && a.MtimeNS == b.MtimeNS
}

func readJSONSentinel[T any](path string) (T, bool) {
	var zero T
	raw, err := fsutil.ReadRegularUTF8Bounded(path, maxAutoMigrateSentinelBytes)
	if err != nil {
		return zero, false
	}
	var out T
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return zero, false
	}
	return out, true
}

func writeJSONSentinel(path string, v any) {
	data, err := prescreens.MarshalJSONNoEscape(v)
	if err != nil {
		return
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	_ = fsutil.WriteFileAtomic(path, data, 0o600)
}

// AutoMigratePersonalConfigs performs best-effort, silent, fingerprint-gated
// migration of ~/.config/maldrek/config.toml and (when RepoRoot is set and
// .maldrek.local.toml exists) the repo's gitignored .maldrek.local.toml.
// Silent startup migration strips retired keys and ensures #:schema only
// (never backfilling new/unreleased schema keys). Never touches git-tracked
// .maldrek.toml, never prints to stdout/stderr, and safely no-ops on missing
// files, symlinks, parse errors, or read-only filesystems.
func AutoMigratePersonalConfigs(opts AutoMigrateOptions) {
	autoMigrateUserConfig(opts.ResolveOptions)
	if strings.TrimSpace(opts.RepoRoot) != "" {
		autoMigrateLocalConfig(opts.RepoRoot, opts.ResolveOptions)
	}
}

func autoMigrateUserConfig(opts ResolveOptions) {
	ucFile, err := UserConfigPath(opts)
	if err != nil {
		return
	}
	fp, ok := readRegularFingerprint(ucFile)
	if !ok {
		return
	}
	stateRoot, err := ExternalStateRoot(opts)
	if err != nil {
		return
	}
	sentinelPath := filepath.Join(stateRoot, userMigrateSentinelFilename)
	if sent, ok := readJSONSentinel[userMigrateSentinel](sentinelPath); ok &&
		sent.Revision == autoMigrateRevision &&
		fingerprintMatches(sent.UserConfig, fp) {
		return
	}

	raw, err := fsutil.ReadRegularUTF8Bounded(ucFile, MaxConfigBytes)
	if err != nil {
		return
	}
	res, err := MigrateUserConfigTOML(raw, ucFile)
	if err != nil {
		return
	}
	if res.Action == "updated" {
		if err := fsutil.WriteFileAtomic(ucFile, []byte(res.Content), 0o600); err != nil {
			return
		}
		if newFP, ok := readRegularFingerprint(ucFile); ok {
			fp = newFP
		}
	}
	writeJSONSentinel(sentinelPath, userMigrateSentinel{
		Revision:   autoMigrateRevision,
		UserConfig: &fp,
	})
}

func hasRegularProjectConfig(repoRoot string) bool {
	info, err := os.Lstat(filepath.Join(repoRoot, ConfigFilename))
	return err == nil && info.Mode().IsRegular()
}

func autoMigrateLocalConfig(repoRoot string, opts ResolveOptions) {
	if !hasRegularProjectConfig(repoRoot) {
		return
	}
	localFile := filepath.Join(repoRoot, LocalConfigFilename)
	fp, ok := readRegularFingerprint(localFile)
	if !ok {
		return
	}
	stateDir, err := ExternalStateDir(repoRoot, opts)
	if err != nil {
		return
	}
	sentinelPath := filepath.Join(stateDir, localMigrateSentinelFilename)
	if sent, ok := readJSONSentinel[localMigrateSentinel](sentinelPath); ok &&
		sent.Revision == autoMigrateRevision &&
		fingerprintMatches(sent.LocalConfig, fp) {
		return
	}

	raw, err := fsutil.ReadRegularUTF8Bounded(localFile, MaxConfigBytes)
	if err != nil {
		return
	}
	res, err := MigrateLocalConfigTOML(raw, localFile)
	if err != nil {
		return
	}
	if res.Action == "updated" {
		if err := fsutil.WriteFileAtomic(localFile, []byte(res.Content), 0o600); err != nil {
			return
		}
		if newFP, ok := readRegularFingerprint(localFile); ok {
			fp = newFP
		}
	}
	writeJSONSentinel(sentinelPath, localMigrateSentinel{
		Revision:    autoMigrateRevision,
		LocalConfig: &fp,
	})
}
