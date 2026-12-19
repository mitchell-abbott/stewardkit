package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

const (
	versionGoRel         = "internal/version/version.go"
	pluginRel            = "plugin.json"
	claudePluginRel      = ".claude-plugin/plugin.json"
	claudeMarketplaceRel = ".claude-plugin/marketplace.json"
	readmeRel            = "README.md"
	securityRel          = "SECURITY.md"
	changelogRel         = "CHANGELOG.md"
	stewardkitDirRel     = ".stewardkit"
	specialistsDirRel    = ".stewardkit/specialists"
	specialistSkillFile  = "SKILL.md"

	maxManagedFileBytes = 16 * 1024 * 1024
)

// CheckedFiles lists the 6 version-bearing managed files checked against internal/version/version.go.
var CheckedFiles = []string{
	versionGoRel,
	pluginRel,
	claudePluginRel,
	claudeMarketplaceRel,
	readmeRel,
	securityRel,
}

// AllManagedFiles lists all 7 managed files updated during a release bump.
var AllManagedFiles = []string{
	versionGoRel,
	pluginRel,
	claudePluginRel,
	claudeMarketplaceRel,
	readmeRel,
	securityRel,
	changelogRel,
}

var (
	semverRe              = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	isoDateRe             = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	versionGoRe           = regexp.MustCompile(`(?m)^var Version = "([^"\r\n]+)"$`)
	readmeRevAnyRe        = regexp.MustCompile(`(?m)^([ \t]*rev:[ \t]*)v([^\s]+)([ \t]*)$`)
	securitySupportedRe   = regexp.MustCompile("(?m)^(\\|[ \\t]*`)(\\d+\\.\\d+)(\\.x`[ \\t]*\\|[ \\t]*Yes[ \\t]*\\|[ \\t]*)$")
	securityUnsupportedRe = regexp.MustCompile("(?m)^(\\|[ \\t]*`<[ \\t]*)(\\d+\\.\\d+)(\\.0`[ \\t]*\\|[ \\t]*No[ \\t]*\\|[ \\t]*)$")
	changelogUnreleasedRe     = regexp.MustCompile(`(?m)^## \[Unreleased\][ \t]*$`)
	changelogAnySectionRe     = regexp.MustCompile(`(?m)^## \[([^\]]+)\]`)
	changelogReleaseHeadingRe = regexp.MustCompile(`(?m)^## \[([^\]\n]+)\][ \t]+-[ \t]+[^\n]*$`)
	specialistDomainRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	specialistVersionKeyRe = regexp.MustCompile(`(?m)^[ \t]*stewardkit_version:`)
	specialistVersionRe    = regexp.MustCompile(`(?m)^([ \t]*stewardkit_version:[ \t]*)(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s#\r\n]+))([ \t]*(?:#[^\r\n]*)?)$`)
)

// atomicWriteInRootFn is overridable in unit tests to exercise transactional rollback.
var atomicWriteInRootFn = fsutil.WriteFileAtomicInRoot

// SemVer represents a strict MAJOR.MINOR.PATCH semantic version.
type SemVer struct {
	Major int
	Minor int
	Patch int
}

// String returns the canonical "MAJOR.MINOR.PATCH" representation.
func (v SemVer) String() string {
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// MajorMinor returns "MAJOR.MINOR".
func (v SemVer) MajorMinor() string {
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

// Compare returns -1 if v < other, 0 if equal, +1 if v > other.
func (v SemVer) Compare(other SemVer) int {
	if v.Major != other.Major {
		if v.Major < other.Major {
			return -1
		}
		return 1
	}
	if v.Minor != other.Minor {
		if v.Minor < other.Minor {
			return -1
		}
		return 1
	}
	if v.Patch != other.Patch {
		if v.Patch < other.Patch {
			return -1
		}
		return 1
	}
	return 0
}

// Bump returns the incremented SemVer for "patch", "minor", or "major".
func (v SemVer) Bump(part string) (SemVer, error) {
	switch part {
	case "patch":
		return SemVer{Major: v.Major, Minor: v.Minor, Patch: v.Patch + 1}, nil
	case "minor":
		return SemVer{Major: v.Major, Minor: v.Minor + 1, Patch: 0}, nil
	case "major":
		return SemVer{Major: v.Major + 1, Minor: 0, Patch: 0}, nil
	default:
		return SemVer{}, fmt.Errorf("unsupported bump part %q (expected patch, minor, or major)", part)
	}
}

// ParseSemVer parses a strict MAJOR.MINOR.PATCH string without leading zeros.
func ParseSemVer(raw string) (SemVer, error) {
	matches := semverRe.FindStringSubmatch(raw)
	if matches == nil {
		return SemVer{}, fmt.Errorf("invalid SemVer %q: expected strict MAJOR.MINOR.PATCH without leading zeros", raw)
	}
	maj, err := strconv.Atoi(matches[1])
	if err != nil {
		return SemVer{}, fmt.Errorf("invalid major version in %q: %w", raw, err)
	}
	min, err := strconv.Atoi(matches[2])
	if err != nil {
		return SemVer{}, fmt.Errorf("invalid minor version in %q: %w", raw, err)
	}
	pat, err := strconv.Atoi(matches[3])
	if err != nil {
		return SemVer{}, fmt.Errorf("invalid patch version in %q: %w", raw, err)
	}
	return SemVer{Major: maj, Minor: min, Patch: pat}, nil
}

// ParseISODate strictly validates a YYYY-MM-DD real calendar date.
func ParseISODate(raw string) (string, error) {
	if !isoDateRe.MatchString(raw) {
		return "", fmt.Errorf("invalid date %q: expected YYYY-MM-DD", raw)
	}
	parsed, err := time.Parse("2006-01-02", raw)
	if err != nil || parsed.Format("2006-01-02") != raw {
		return "", fmt.Errorf("invalid calendar date %q", raw)
	}
	return raw, nil
}

func validateRepoRelPath(rel string) error {
	if rel == "" || strings.ContainsRune(rel, 0) {
		return fmt.Errorf("invalid repository-relative path: %q", rel)
	}
	if fsutil.IsAnchoredPath(rel) {
		return fmt.Errorf("path must be repository-relative (got absolute/rooted path): %q", rel)
	}
	parts := strings.Split(strings.ReplaceAll(rel, `\`, "/"), "/")
	nonEmpty := 0
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return fmt.Errorf("path escapes repository root: %q", rel)
		}
		if strings.ContainsRune(seg, ':') {
			return fmt.Errorf("path segment contains forbidden colon/drive specifier: %q", rel)
		}
		nonEmpty++
	}
	if nonEmpty == 0 {
		return fmt.Errorf("invalid empty repository-relative path: %q", rel)
	}
	return nil
}

func assertContainedRepoFile(repoRoot, rel string) (string, error) {
	if err := validateRepoRelPath(rel); err != nil {
		return "", err
	}
	resolved, err := fsutil.EnsureContained(repoRoot, rel)
	if err != nil {
		return "", err
	}
	return resolved, nil
}

func readUTF8FromOpenRoot(rootHandle *os.Root, rel string) (lfText string, eol string, rawBytes []byte, err error) {
	if err := validateRepoRelPath(rel); err != nil {
		return "", "", nil, err
	}
	relSlash := strings.ReplaceAll(rel, `\`, "/")
	text, err := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, relSlash, rel, maxManagedFileBytes)
	if err != nil {
		return "", "", nil, fmt.Errorf("read %s: %w", rel, err)
	}
	rawBytes = []byte(text)
	eol = "\n"
	if strings.Contains(text, "\r\n") {
		eol = "\r\n"
	}
	return strings.ReplaceAll(text, "\r\n", "\n"), eol, rawBytes, nil
}

func readUTF8InRootExact(repoRoot, rel string) (lfText string, eol string, rawBytes []byte, err error) {
	if _, err := assertContainedRepoFile(repoRoot, rel); err != nil {
		return "", "", nil, err
	}
	text, err := fsutil.ReadRegularUTF8InRoot(repoRoot, rel, maxManagedFileBytes)
	if err != nil {
		return "", "", nil, fmt.Errorf("read %s: %w", rel, err)
	}
	rawBytes = []byte(text)
	eol = "\n"
	if strings.Contains(text, "\r\n") {
		eol = "\r\n"
	}
	return strings.ReplaceAll(text, "\r\n", "\n"), eol, rawBytes, nil
}

func restoreEOL(lfText, eol string) string {
	if eol == "\r\n" {
		return strings.ReplaceAll(lfText, "\n", "\r\n")
	}
	return lfText
}

// splitLFLines splits LF-normalized text strictly on '\n', preserving '\n' suffixes.
func splitLFLines(lfText string) []string {
	if lfText == "" {
		return nil
	}
	parts := strings.Split(lfText, "\n")
	lines := make([]string, 0, len(parts))
	for i := 0; i < len(parts)-1; i++ {
		lines = append(lines, parts[i]+"\n")
	}
	if last := parts[len(parts)-1]; last != "" {
		lines = append(lines, last)
	}
	return lines
}

// --- Ordered JSON helpers (preserving exact key order and 2-space formatting) ---

type jsonKV struct {
	Key   string
	Value any
}

type orderedObject struct {
	Entries []jsonKV
	index   map[string]int
}

func (o *orderedObject) ensureIndex() {
	if o.index != nil {
		return
	}
	o.index = make(map[string]int, len(o.Entries))
	for i, kv := range o.Entries {
		o.index[kv.Key] = i
	}
}

func (o *orderedObject) Get(key string) (any, bool) {
	if o.index == nil {
		if len(o.Entries) == 0 {
			return nil, false
		}
		o.ensureIndex()
	}
	if idx, ok := o.index[key]; ok {
		return o.Entries[idx].Value, true
	}
	return nil, false
}

func (o *orderedObject) Set(key string, val any) {
	o.ensureIndex()
	if idx, ok := o.index[key]; ok {
		o.Entries[idx].Value = val
		return
	}
	o.index[key] = len(o.Entries)
	o.Entries = append(o.Entries, jsonKV{Key: key, Value: val})
}

func parseOrderedJSONObject(lfText, relPath string) (*orderedObject, error) {
	dec := json.NewDecoder(strings.NewReader(lfText))
	dec.UseNumber()
	val, err := decodeOrderedValue(dec)
	if err != nil {
		return nil, fmt.Errorf("invalid JSON in %s: %w", relPath, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("invalid JSON in %s: unexpected trailing tokens", relPath)
	}
	obj, ok := val.(*orderedObject)
	if !ok {
		return nil, fmt.Errorf("expected top-level JSON object in %s", relPath)
	}
	return obj, nil
}

func decodeOrderedValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	return decodeOrderedFromToken(dec, tok)
}

func decodeOrderedFromToken(dec *json.Decoder, tok json.Token) (any, error) {
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := &orderedObject{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			keyStr, ok := keyTok.(string)
			if !ok {
				return nil, fmt.Errorf("expected object key string, got %T", keyTok)
			}
			val, err := decodeOrderedValue(dec)
			if err != nil {
				return nil, err
			}
			obj.Set(keyStr, val)
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
			return nil, fmt.Errorf("expected '}', got %v", endTok)
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			elem, err := decodeOrderedValue(dec)
			if err != nil {
				return nil, err
			}
			arr = append(arr, elem)
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
			return nil, fmt.Errorf("expected ']', got %v", endTok)
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected delimiter %q", delim)
	}
}

func marshalJSONScalar(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

func writeOrderedJSON(buf *bytes.Buffer, v any, depth int) error {
	switch val := v.(type) {
	case *orderedObject:
		if len(val.Entries) == 0 {
			buf.WriteString("{}")
			return nil
		}
		buf.WriteString("{\n")
		indent := strings.Repeat("  ", depth+1)
		for i, kv := range val.Entries {
			buf.WriteString(indent)
			kStr, err := marshalJSONScalar(kv.Key)
			if err != nil {
				return err
			}
			buf.WriteString(kStr)
			buf.WriteString(": ")
			if err := writeOrderedJSON(buf, kv.Value, depth+1); err != nil {
				return err
			}
			if i < len(val.Entries)-1 {
				buf.WriteByte(',')
			}
			buf.WriteByte('\n')
		}
		buf.WriteString(strings.Repeat("  ", depth))
		buf.WriteByte('}')
		return nil
	case []any:
		if len(val) == 0 {
			buf.WriteString("[]")
			return nil
		}
		buf.WriteString("[\n")
		indent := strings.Repeat("  ", depth+1)
		for i, elem := range val {
			buf.WriteString(indent)
			if err := writeOrderedJSON(buf, elem, depth+1); err != nil {
				return err
			}
			if i < len(val)-1 {
				buf.WriteByte(',')
			}
			buf.WriteByte('\n')
		}
		buf.WriteString(strings.Repeat("  ", depth))
		buf.WriteByte(']')
		return nil
	default:
		s, err := marshalJSONScalar(val)
		if err != nil {
			return err
		}
		buf.WriteString(s)
		return nil
	}
}

func dumpValidatedOrderedJSON(obj *orderedObject, relPath string) (string, error) {
	var buf bytes.Buffer
	if err := writeOrderedJSON(&buf, obj, 0); err != nil {
		return "", fmt.Errorf("serialize JSON for %s: %w", relPath, err)
	}
	buf.WriteByte('\n')
	out := buf.String()
	var check any
	if err := json.Unmarshal([]byte(out), &check); err != nil {
		return "", fmt.Errorf("serialized invalid JSON for %s: %w", relPath, err)
	}
	return out, nil
}

// --- Per-file readers and edit planners ---

func parseVersionGoInfo(lfText, eol string, rawBytes []byte) (SemVer, string, string, []byte, error) {
	matches := versionGoRe.FindAllStringSubmatch(lfText, -1)
	if len(matches) != 1 {
		return SemVer{}, "", "", nil, fmt.Errorf("expected exactly 1 `var Version = \"...\"` assignment in %s, found %d", versionGoRel, len(matches))
	}
	ver, err := ParseSemVer(matches[0][1])
	if err != nil {
		return SemVer{}, "", "", nil, fmt.Errorf("%s: %w", versionGoRel, err)
	}
	return ver, lfText, eol, rawBytes, nil
}

func readVersionGoInfoFromRoot(rootHandle *os.Root) (SemVer, string, string, []byte, error) {
	lfText, eol, rawBytes, err := readUTF8FromOpenRoot(rootHandle, versionGoRel)
	if err != nil {
		return SemVer{}, "", "", nil, err
	}
	return parseVersionGoInfo(lfText, eol, rawBytes)
}

func planVersionGoEdit(lfText string, oldVer, newVer SemVer) (string, error) {
	locs := versionGoRe.FindAllStringSubmatchIndex(lfText, -1)
	if len(locs) != 1 {
		return "", fmt.Errorf("expected exactly 1 `var Version = \"...\"` assignment in %s, found %d", versionGoRel, len(locs))
	}
	loc := locs[0]
	foundVer := lfText[loc[2]:loc[3]]
	if foundVer != oldVer.String() {
		return "", fmt.Errorf("%s Version is %q, expected %q", versionGoRel, foundVer, oldVer.String())
	}
	updated := lfText[:loc[2]] + newVer.String() + lfText[loc[3]:]
	// Re-verify exact match count and new value.
	reMatches := versionGoRe.FindAllStringSubmatch(updated, -1)
	if len(reMatches) != 1 || reMatches[0][1] != newVer.String() {
		return "", fmt.Errorf("planned edit did not cleanly update Version to %s in %s", newVer.String(), versionGoRel)
	}
	return updated, nil
}

func planPluginJSONEdit(lfText, relPath string, oldVer, newVer SemVer) (string, error) {
	obj, err := parseOrderedJSONObject(lfText, relPath)
	if err != nil {
		return "", err
	}
	rawVer, exists := obj.Get("version")
	found, isStr := rawVer.(string)
	if !exists || !isStr {
		return "", fmt.Errorf("%s is missing string field 'version'", relPath)
	}
	if found != oldVer.String() {
		return "", fmt.Errorf("%s version is %q, expected %q", relPath, found, oldVer.String())
	}
	obj.Set("version", newVer.String())
	return dumpValidatedOrderedJSON(obj, relPath)
}

func planMarketplaceJSONEdit(lfText string, oldVer, newVer SemVer) (string, error) {
	obj, err := parseOrderedJSONObject(lfText, claudeMarketplaceRel)
	if err != nil {
		return "", err
	}

	// Optional top-level "version": if present, validate and update it.
	hasTopVer := false
	if rawTopVer, exists := obj.Get("version"); exists {
		topVer, isStr := rawTopVer.(string)
		if !isStr {
			return "", fmt.Errorf("%s top-level 'version' must be a string", claudeMarketplaceRel)
		}
		if topVer != oldVer.String() {
			return "", fmt.Errorf("%s version is %q, expected %q", claudeMarketplaceRel, topVer, oldVer.String())
		}
		hasTopVer = true
	}

	// Required metadata.version (exact parity with bump_version.py).
	rawMeta, hasMeta := obj.Get("metadata")
	metaObj, metaIsObj := rawMeta.(*orderedObject)
	if !hasMeta || !metaIsObj {
		return "", fmt.Errorf("%s is missing string field 'metadata.version'", claudeMarketplaceRel)
	}
	rawMetaVer, hasMetaVer := metaObj.Get("version")
	metaVer, metaVerIsStr := rawMetaVer.(string)
	if !hasMetaVer || !metaVerIsStr {
		return "", fmt.Errorf("%s is missing string field 'metadata.version'", claudeMarketplaceRel)
	}
	if metaVer != oldVer.String() {
		return "", fmt.Errorf("%s metadata.version is %q, expected %q", claudeMarketplaceRel, metaVer, oldVer.String())
	}

	// Required non-empty plugins array; every plugin must have string version == oldVer.
	rawPlugins, hasPlugins := obj.Get("plugins")
	plugins, pluginsIsArr := rawPlugins.([]any)
	if !hasPlugins || !pluginsIsArr || len(plugins) == 0 {
		return "", fmt.Errorf("%s must contain a non-empty 'plugins' array", claudeMarketplaceRel)
	}
	pluginObjs := make([]*orderedObject, 0, len(plugins))
	for idx, elem := range plugins {
		pObj, isObj := elem.(*orderedObject)
		if !isObj {
			return "", fmt.Errorf("%s plugins[%d] is missing string field 'version'", claudeMarketplaceRel, idx)
		}
		rawPVer, hasPVer := pObj.Get("version")
		pVer, pVerIsStr := rawPVer.(string)
		if !hasPVer || !pVerIsStr {
			return "", fmt.Errorf("%s plugins[%d] is missing string field 'version'", claudeMarketplaceRel, idx)
		}
		if pVer != oldVer.String() {
			return "", fmt.Errorf("%s plugins[%d].version is %q, expected %q", claudeMarketplaceRel, idx, pVer, oldVer.String())
		}
		pluginObjs = append(pluginObjs, pObj)
	}

	if hasTopVer {
		obj.Set("version", newVer.String())
	}
	metaObj.Set("version", newVer.String())
	for _, pObj := range pluginObjs {
		pObj.Set("version", newVer.String())
	}
	return dumpValidatedOrderedJSON(obj, claudeMarketplaceRel)
}

func planReadmeEdit(lfText string, oldVer, newVer SemVer) (string, error) {
	locs := readmeRevAnyRe.FindAllStringSubmatchIndex(lfText, -1)
	if len(locs) == 0 {
		return "", fmt.Errorf("no `rev: v<version>` line found in %s", readmeRel)
	}
	oldStr := oldVer.String()
	var mismatched []string
	for _, loc := range locs {
		found := lfText[loc[4]:loc[5]]
		if found != oldStr {
			mismatched = append(mismatched, found)
		}
	}
	if len(mismatched) > 0 {
		return "", fmt.Errorf("%s has `rev:` version(s) %v != expected %q", readmeRel, mismatched, oldStr)
	}

	newStr := newVer.String()
	var b strings.Builder
	if grow := len(lfText) + len(locs)*(len(newStr)-len(oldStr)); grow > 0 {
		b.Grow(grow)
	}
	last := 0
	for _, loc := range locs {
		b.WriteString(lfText[last:loc[4]])
		b.WriteString(newStr)
		last = loc[5]
	}
	b.WriteString(lfText[last:])
	return b.String(), nil
}

func planSecurityEdit(lfText string, oldVer, newVer SemVer) (string, error) {
	supMatches := securitySupportedRe.FindAllStringSubmatchIndex(lfText, -1)
	if len(supMatches) != 1 {
		return "", fmt.Errorf("expected exactly 1 supported version row in %s, found %d", securityRel, len(supMatches))
	}
	supFound := lfText[supMatches[0][4]:supMatches[0][5]]
	if supFound != oldVer.MajorMinor() {
		return "", fmt.Errorf("%s supported row is `%s.x`, expected `%s.x`", securityRel, supFound, oldVer.MajorMinor())
	}

	unsupMatches := securityUnsupportedRe.FindAllStringSubmatchIndex(lfText, -1)
	if len(unsupMatches) != 1 {
		return "", fmt.Errorf("expected exactly 1 unsupported version row in %s, found %d", securityRel, len(unsupMatches))
	}
	unsupFound := lfText[unsupMatches[0][4]:unsupMatches[0][5]]
	if unsupFound != oldVer.MajorMinor() {
		return "", fmt.Errorf("%s unsupported row is `< %s.0`, expected `< %s.0`", securityRel, unsupFound, oldVer.MajorMinor())
	}

	newMM := newVer.MajorMinor()
	updated := lfText[:supMatches[0][4]] + newMM + lfText[supMatches[0][5]:]
	unsupAfter := securityUnsupportedRe.FindAllStringSubmatchIndex(updated, -1)
	if len(unsupAfter) != 1 {
		return "", fmt.Errorf("expected exactly 1 unsupported version row in %s after supported update", securityRel)
	}
	updated = updated[:unsupAfter[0][4]] + newMM + updated[unsupAfter[0][5]:]
	return updated, nil
}

// trimChangelogBody strips leading and trailing blank lines while preserving leading indentation.
func trimChangelogBody(rawBody string) string {
	lines := splitLFLines(rawBody)
	start := 0
	for start < len(lines) && strings.TrimSpace(lines[start]) == "" {
		start++
	}
	end := len(lines)
	for end > start && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	if start == end {
		return ""
	}
	return strings.TrimRight(strings.Join(lines[start:end], ""), "\n")
}

func planChangelogEdit(lfText string, newVer SemVer, releaseDate string, allowEmpty bool) (string, error) {
	unreleasedMatches := changelogUnreleasedRe.FindAllStringIndex(lfText, -1)
	if len(unreleasedMatches) != 1 {
		return "", fmt.Errorf("expected exactly 1 `## [Unreleased]` heading in %s, found %d", changelogRel, len(unreleasedMatches))
	}

	for _, sec := range changelogAnySectionRe.FindAllStringSubmatch(lfText, -1) {
		if sec[1] == newVer.String() {
			return "", fmt.Errorf("%s already contains a section for [%s]", changelogRel, newVer.String())
		}
	}

	uStart, uEnd := unreleasedMatches[0][0], unreleasedMatches[0][1]
	bodyStart := uEnd
	if bodyStart < len(lfText) && lfText[bodyStart] == '\n' {
		bodyStart++
	}

	bodyEnd := len(lfText)
	if nextLoc := changelogAnySectionRe.FindStringIndex(lfText[bodyStart:]); nextLoc != nil {
		bodyEnd = bodyStart + nextLoc[0]
	}

	trimmedBody := trimChangelogBody(lfText[bodyStart:bodyEnd])
	if trimmedBody == "" && !allowEmpty {
		return "", fmt.Errorf("%s has no release notes under `## [Unreleased]` (pass --allow-empty-changelog to override)", changelogRel)
	}

	prefix := lfText[:uStart]
	suffix := lfText[bodyEnd:]
	newHeading := fmt.Sprintf("## [%s] - %s", newVer.String(), releaseDate)

	var inserted string
	if trimmedBody != "" {
		if suffix != "" {
			inserted = fmt.Sprintf("## [Unreleased]\n\n%s\n\n%s\n\n", newHeading, trimmedBody)
		} else {
			inserted = fmt.Sprintf("## [Unreleased]\n\n%s\n\n%s\n", newHeading, trimmedBody)
		}
	} else {
		if suffix != "" {
			inserted = fmt.Sprintf("## [Unreleased]\n\n%s\n\n", newHeading)
		} else {
			inserted = fmt.Sprintf("## [Unreleased]\n\n%s\n", newHeading)
		}
	}

	return prefix + inserted + suffix, nil
}

// discoverSpecialistSkillsFromRoot inspects .stewardkit/specialists/ within an
// already-open os.Root and returns the sorted list of repo-relative SKILL.md paths.
// Returns (nil, nil) when .stewardkit or .stewardkit/specialists does not exist.
// Fails closed on symlinks/junctions, non-directory entries, invalid domain slugs,
// or missing/non-regular SKILL.md files.
func discoverSpecialistSkillsFromRoot(rootHandle *os.Root) ([]string, error) {
	info, err := rootHandle.Lstat(stewardkitDirRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("inspect %s: %w", stewardkitDirRel, err)
	}
	if fsutil.IsInfoSymlinkOrJunction(info) {
		return nil, fmt.Errorf("%w: %s", fsutil.ErrSymlinkOrJunction, stewardkitDirRel)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", stewardkitDirRel)
	}

	specInfo, err := rootHandle.Lstat(specialistsDirRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("inspect %s: %w", specialistsDirRel, err)
	}
	if fsutil.IsInfoSymlinkOrJunction(specInfo) {
		return nil, fmt.Errorf("%w: %s", fsutil.ErrSymlinkOrJunction, specialistsDirRel)
	}
	if !specInfo.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", specialistsDirRel)
	}

	dirFile, err := rootHandle.Open(specialistsDirRel)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", specialistsDirRel, err)
	}
	defer dirFile.Close()

	openedInfo, err := dirFile.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", specialistsDirRel, err)
	}
	if fsutil.IsInfoSymlinkOrJunction(openedInfo) || !os.SameFile(specInfo, openedInfo) {
		return nil, fmt.Errorf("%w: %s", fsutil.ErrSymlinkOrJunction, specialistsDirRel)
	}
	if !openedInfo.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", specialistsDirRel)
	}

	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		return nil, fmt.Errorf("read directory %s: %w", specialistsDirRel, err)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	skills := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		domainRel := specialistsDirRel + "/" + name
		if entry.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %s", fsutil.ErrSymlinkOrJunction, domainRel)
		}
		entryInfo, lstatErr := rootHandle.Lstat(domainRel)
		if lstatErr != nil {
			return nil, fmt.Errorf("inspect %s: %w", domainRel, lstatErr)
		}
		if fsutil.IsInfoSymlinkOrJunction(entryInfo) {
			return nil, fmt.Errorf("%w: %s", fsutil.ErrSymlinkOrJunction, domainRel)
		}
		if !entryInfo.IsDir() {
			return nil, fmt.Errorf("unexpected non-directory entry in %s: %s", specialistsDirRel, domainRel)
		}
		if !specialistDomainRe.MatchString(name) {
			return nil, fmt.Errorf("invalid specialist domain directory name %q in %s", name, specialistsDirRel)
		}

		skillRel := domainRel + "/" + specialistSkillFile
		skillInfo, skillErr := rootHandle.Lstat(skillRel)
		if skillErr != nil {
			if errors.Is(skillErr, os.ErrNotExist) {
				return nil, fmt.Errorf("missing %s: %w", skillRel, skillErr)
			}
			return nil, fmt.Errorf("inspect %s: %w", skillRel, skillErr)
		}
		if fsutil.IsInfoSymlinkOrJunction(skillInfo) {
			return nil, fmt.Errorf("%w: %s", fsutil.ErrSymlinkOrJunction, skillRel)
		}
		if !skillInfo.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %s", fsutil.ErrNotRegularFile, skillRel)
		}
		skills = append(skills, skillRel)
	}
	return skills, nil
}

func extractSpecialistFrontmatterBounds(lfText, relPath string) (int, int, error) {
	const opening = "---\n"
	if !strings.HasPrefix(lfText, opening) {
		return 0, 0, fmt.Errorf("%s: missing YAML frontmatter opening delimiter", relPath)
	}
	pos := len(opening)
	for pos <= len(lfText) {
		nl := strings.IndexByte(lfText[pos:], '\n')
		var line string
		var nextPos int
		if nl == -1 {
			line = lfText[pos:]
			nextPos = len(lfText) + 1
		} else {
			line = lfText[pos : pos+nl]
			nextPos = pos + nl + 1
		}
		if line == "---" {
			return len(opening), pos, nil
		}
		if nl == -1 {
			break
		}
		pos = nextPos
	}
	return 0, 0, fmt.Errorf("%s: unterminated YAML frontmatter", relPath)
}

func parseSpecialistVersionMatch(frontmatter, relPath string) (string, []int, error) {
	keyLocs := specialistVersionKeyRe.FindAllStringIndex(frontmatter, -1)
	locs := specialistVersionRe.FindAllStringSubmatchIndex(frontmatter, -1)
	if len(keyLocs) != 1 || len(locs) != 1 {
		if len(keyLocs) > len(locs) {
			return "", nil, fmt.Errorf("%s: malformed or duplicate `stewardkit_version` field in YAML frontmatter (found %d key(s), %d valid)", relPath, len(keyLocs), len(locs))
		}
		return "", nil, fmt.Errorf("%s: expected exactly 1 `stewardkit_version` field in YAML frontmatter, found %d", relPath, len(locs))
	}
	loc := locs[0]
	var val string
	switch {
	case loc[4] >= 0:
		val = frontmatter[loc[4]:loc[5]]
	case loc[6] >= 0:
		val = frontmatter[loc[6]:loc[7]]
	case loc[8] >= 0:
		val = frontmatter[loc[8]:loc[9]]
	default:
		return "", nil, fmt.Errorf("%s: empty `stewardkit_version` value in YAML frontmatter", relPath)
	}
	return val, loc, nil
}

func planSpecialistSkillEdit(lfText, relPath string, oldVer, newVer SemVer) (string, error) {
	fmStart, fmEnd, err := extractSpecialistFrontmatterBounds(lfText, relPath)
	if err != nil {
		return "", err
	}
	frontmatter := lfText[fmStart:fmEnd]
	foundVer, loc, err := parseSpecialistVersionMatch(frontmatter, relPath)
	if err != nil {
		return "", err
	}
	if foundVer != oldVer.String() {
		return "", fmt.Errorf("%s: stewardkit_version is %q, expected %q", relPath, foundVer, oldVer.String())
	}
	prefix := frontmatter[loc[2]:loc[3]]
	suffix := frontmatter[loc[10]:loc[11]]
	updatedFM := frontmatter[:loc[0]] + prefix + `"` + newVer.String() + `"` + suffix + frontmatter[loc[1]:]
	updated := lfText[:fmStart] + updatedFM + lfText[fmEnd:]

	// Re-verify updated frontmatter has exactly 1 stewardkit_version == newVer.String().
	reStart, reEnd, err := extractSpecialistFrontmatterBounds(updated, relPath)
	if err != nil {
		return "", fmt.Errorf("planned edit corrupted YAML frontmatter in %s: %w", relPath, err)
	}
	reVer, _, err := parseSpecialistVersionMatch(updated[reStart:reEnd], relPath)
	if err != nil || reVer != newVer.String() {
		return "", fmt.Errorf("planned edit did not cleanly update stewardkit_version to %s in %s", newVer.String(), relPath)
	}
	return updated, nil
}

// ExtractReleaseNotes returns the trimmed Markdown body of `## [<X.Y.Z>] - ...` from CHANGELOG.md.
func ExtractReleaseNotes(repoRoot, versionStr string) (string, error) {
	targetVer, err := ParseSemVer(versionStr)
	if err != nil {
		return "", err
	}
	lfText, _, _, err := readUTF8InRootExact(repoRoot, changelogRel)
	if err != nil {
		return "", err
	}

	wantVer := targetVer.String()
	allMatches := changelogReleaseHeadingRe.FindAllStringSubmatchIndex(lfText, -1)
	var matches [][]int
	for _, m := range allMatches {
		if len(m) >= 4 && lfText[m[2]:m[3]] == wantVer {
			matches = append(matches, m)
		}
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("release section `## [%s] - ...` not found in %s", wantVer, changelogRel)
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("duplicate release section `## [%s] - ...` found in %s", wantVer, changelogRel)
	}

	bodyStart := matches[0][1]
	if bodyStart < len(lfText) && lfText[bodyStart] == '\n' {
		bodyStart++
	}
	bodyEnd := len(lfText)
	if nextLoc := changelogAnySectionRe.FindStringIndex(lfText[bodyStart:]); nextLoc != nil {
		bodyEnd = bodyStart + nextLoc[0]
	}

	notes := trimChangelogBody(lfText[bodyStart:bodyEnd])
	if notes == "" {
		return "", fmt.Errorf("release section `## [%s]` in %s is empty", targetVer.String(), changelogRel)
	}
	return notes, nil
}

// CheckVersions verifies all version-bearing managed files (the 6 core managed files
// plus any repo-stored specialist skills under .stewardkit/specialists/) agree with
// internal/version/version.go.
// Fatal errors (unreadable source-of-truth or symlink/containment violation) return a non-nil error.
// Content drift or missing secondary files are reported in mismatches.
func CheckVersions(repoRoot string) (SemVer, []string, error) {
	ver, _, mismatches, err := checkVersionsWithFiles(repoRoot)
	return ver, mismatches, err
}

func checkVersionsWithFiles(repoRoot string) (SemVer, []string, []string, error) {
	resolvedRoot, err := fsutil.ResolveDirStrictCycles(repoRoot)
	if err != nil {
		return SemVer{}, nil, nil, fmt.Errorf("resolve root %s: %w", repoRoot, err)
	}
	rootHandle, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return SemVer{}, nil, nil, fmt.Errorf("open root %s: %w", resolvedRoot, err)
	}
	defer rootHandle.Close()

	expected, _, _, _, err := readVersionGoInfoFromRoot(rootHandle)
	if err != nil {
		return SemVer{}, nil, nil, err
	}
	expectedStr := expected.String()
	checkedFiles := append([]string(nil), CheckedFiles...)
	mismatches := make([]string, 0)

	// 2 & 3. plugin.json and .claude-plugin/plugin.json
	for _, rel := range []string{pluginRel, claudePluginRel} {
		text, _, _, readErr := readUTF8FromOpenRoot(rootHandle, rel)
		if readErr != nil {
			if errors.Is(readErr, fsutil.ErrSymlinkOrJunction) || errors.Is(readErr, fsutil.ErrPathEscapesRoot) {
				return SemVer{}, nil, nil, readErr
			}
			mismatches = append(mismatches, readErr.Error())
			continue
		}
		obj, parseErr := parseOrderedJSONObject(text, rel)
		if parseErr != nil {
			mismatches = append(mismatches, parseErr.Error())
			continue
		}
		rawVer, exists := obj.Get("version")
		found, isStr := rawVer.(string)
		if !exists || !isStr || found != expectedStr {
			mismatches = append(mismatches, fmt.Sprintf("%s: version is %v, expected %q", rel, rawVer, expectedStr))
		}
	}

	// 4. .claude-plugin/marketplace.json
	if mktText, _, _, readErr := readUTF8FromOpenRoot(rootHandle, claudeMarketplaceRel); readErr != nil {
		if errors.Is(readErr, fsutil.ErrSymlinkOrJunction) || errors.Is(readErr, fsutil.ErrPathEscapesRoot) {
			return SemVer{}, nil, nil, readErr
		}
		mismatches = append(mismatches, readErr.Error())
	} else if mkt, parseErr := parseOrderedJSONObject(mktText, claudeMarketplaceRel); parseErr != nil {
		mismatches = append(mismatches, parseErr.Error())
	} else {
		if rawTopVer, hasTopVer := mkt.Get("version"); hasTopVer {
			topVer, isStr := rawTopVer.(string)
			if !isStr || topVer != expectedStr {
				mismatches = append(mismatches, fmt.Sprintf("%s: version is %v, expected %q", claudeMarketplaceRel, rawTopVer, expectedStr))
			}
		}
		rawMeta, _ := mkt.Get("metadata")
		metaObj, metaIsObj := rawMeta.(*orderedObject)
		var foundMeta any
		if metaIsObj {
			foundMeta, _ = metaObj.Get("version")
		}
		if metaVer, ok := foundMeta.(string); !ok || metaVer != expectedStr {
			mismatches = append(mismatches, fmt.Sprintf("%s: metadata.version is %v, expected %q", claudeMarketplaceRel, foundMeta, expectedStr))
		}
		rawPlugins, _ := mkt.Get("plugins")
		plugins, pluginsIsArr := rawPlugins.([]any)
		if !pluginsIsArr || len(plugins) == 0 {
			mismatches = append(mismatches, fmt.Sprintf("%s: expected non-empty 'plugins' array", claudeMarketplaceRel))
		} else {
			for idx, elem := range plugins {
				var foundPlug any
				if pObj, isObj := elem.(*orderedObject); isObj {
					foundPlug, _ = pObj.Get("version")
				}
				if pVer, ok := foundPlug.(string); !ok || pVer != expectedStr {
					mismatches = append(mismatches, fmt.Sprintf("%s: plugins[%d].version is %v, expected %q", claudeMarketplaceRel, idx, foundPlug, expectedStr))
				}
			}
		}
	}

	// 5. README.md
	if readmeText, _, _, readErr := readUTF8FromOpenRoot(rootHandle, readmeRel); readErr != nil {
		if errors.Is(readErr, fsutil.ErrSymlinkOrJunction) || errors.Is(readErr, fsutil.ErrPathEscapesRoot) {
			return SemVer{}, nil, nil, readErr
		}
		mismatches = append(mismatches, readErr.Error())
	} else {
		revMatches := readmeRevAnyRe.FindAllStringSubmatch(readmeText, -1)
		if len(revMatches) == 0 {
			mismatches = append(mismatches, fmt.Sprintf("%s: no `rev: v<version>` line found", readmeRel))
		} else {
			var bad []string
			for _, m := range revMatches {
				if m[2] != expectedStr {
					bad = append(bad, m[2])
				}
			}
			if len(bad) > 0 {
				mismatches = append(mismatches, fmt.Sprintf("%s: found `rev:` version(s) %v, expected %q", readmeRel, bad, expectedStr))
			}
		}
	}

	// 6. SECURITY.md
	if secText, _, _, readErr := readUTF8FromOpenRoot(rootHandle, securityRel); readErr != nil {
		if errors.Is(readErr, fsutil.ErrSymlinkOrJunction) || errors.Is(readErr, fsutil.ErrPathEscapesRoot) {
			return SemVer{}, nil, nil, readErr
		}
		mismatches = append(mismatches, readErr.Error())
	} else {
		supMatches := securitySupportedRe.FindAllStringSubmatch(secText, -1)
		unsupMatches := securityUnsupportedRe.FindAllStringSubmatch(secText, -1)
		if len(supMatches) != 1 {
			mismatches = append(mismatches, fmt.Sprintf("%s: expected 1 supported row (`<maj>.<min>.x`), found %d", securityRel, len(supMatches)))
		} else if supMatches[0][2] != expected.MajorMinor() {
			mismatches = append(mismatches, fmt.Sprintf("%s: supported row is `%s.x`, expected `%s.x`", securityRel, supMatches[0][2], expected.MajorMinor()))
		}
		if len(unsupMatches) != 1 {
			mismatches = append(mismatches, fmt.Sprintf("%s: expected 1 unsupported row (`< <maj>.<min>.0`), found %d", securityRel, len(unsupMatches)))
		} else if unsupMatches[0][2] != expected.MajorMinor() {
			mismatches = append(mismatches, fmt.Sprintf("%s: unsupported row is `< %s.0`, expected `< %s.0`", securityRel, unsupMatches[0][2], expected.MajorMinor()))
		}
	}

	// 7+. Repo-stored specialist skills (.stewardkit/specialists/<domain>/SKILL.md)
	specialistRels, err := discoverSpecialistSkillsFromRoot(rootHandle)
	if err != nil {
		return SemVer{}, nil, nil, err
	}
	for _, rel := range specialistRels {
		checkedFiles = append(checkedFiles, rel)
		specText, _, _, readErr := readUTF8FromOpenRoot(rootHandle, rel)
		if readErr != nil {
			if errors.Is(readErr, fsutil.ErrSymlinkOrJunction) || errors.Is(readErr, fsutil.ErrPathEscapesRoot) {
				return SemVer{}, nil, nil, readErr
			}
			mismatches = append(mismatches, readErr.Error())
			continue
		}
		fmStart, fmEnd, fmErr := extractSpecialistFrontmatterBounds(specText, rel)
		if fmErr != nil {
			mismatches = append(mismatches, fmErr.Error())
			continue
		}
		foundVer, _, verErr := parseSpecialistVersionMatch(specText[fmStart:fmEnd], rel)
		if verErr != nil {
			mismatches = append(mismatches, verErr.Error())
			continue
		}
		if foundVer != expectedStr {
			mismatches = append(mismatches, fmt.Sprintf("%s: stewardkit_version is %q, expected %q", rel, foundVer, expectedStr))
		}
	}

	return expected, checkedFiles, mismatches, nil
}

// BumpOptions configures a BumpVersion operation.
type BumpOptions struct {
	BumpPart            string
	ExplicitVersion     string
	ReleaseDate         string // empty means UTC today
	AllowEmptyChangelog bool
	DryRun              bool
}

// BumpResult holds the structured output of BumpVersion.
type BumpResult struct {
	OK                 bool     `json:"ok"`
	OldVersion         string   `json:"old_version"`
	NewVersion         string   `json:"new_version"`
	Date               string   `json:"date"`
	DryRun             bool     `json:"dry_run"`
	UpdatedFiles       []string `json:"updated_files"`
	BumpManifestSHA256 string   `json:"bump_manifest_sha256"`
}

type plannedEdit struct {
	rel      string
	oldLF    string
	newLF    string
	eol      string
	origData []byte
}

func computeBumpManifestSHA256(edits []plannedEdit) (string, error) {
	manifest := make(map[string]string, len(edits))
	for _, e := range edits {
		finalBytes := []byte(restoreEOL(e.newLF, e.eol))
		sum := sha256.Sum256(finalBytes)
		manifest[e.rel] = hex.EncodeToString(sum[:])
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(manifest); err != nil {
		return "", err
	}
	digest := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(digest[:]), nil
}

// BumpVersion validates and atomically applies a version bump across all 7 core
// managed files plus any repo-stored specialist skills under .stewardkit/specialists/.
func BumpVersion(repoRoot string, opts BumpOptions) (BumpResult, error) {
	hasBump := opts.BumpPart != ""
	hasVer := opts.ExplicitVersion != ""
	if hasBump == hasVer {
		return BumpResult{}, errors.New("exactly one of --bump or --version must be specified")
	}

	var validatedDate string
	if opts.ReleaseDate != "" {
		d, err := ParseISODate(opts.ReleaseDate)
		if err != nil {
			return BumpResult{}, err
		}
		validatedDate = d
	} else {
		validatedDate = time.Now().UTC().Format("2006-01-02")
	}

	resolvedRoot, err := fsutil.ResolveDirStrictCycles(repoRoot)
	if err != nil {
		return BumpResult{}, fmt.Errorf("resolve root %s: %w", repoRoot, err)
	}
	rootHandle, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return BumpResult{}, fmt.Errorf("open root %s: %w", resolvedRoot, err)
	}
	rootClosed := false
	defer func() {
		if !rootClosed {
			_ = rootHandle.Close()
		}
	}()

	oldVer, verGoLF, verGoEOL, verGoRaw, err := readVersionGoInfoFromRoot(rootHandle)
	if err != nil {
		return BumpResult{}, err
	}

	var newVer SemVer
	if hasBump {
		newVer, err = oldVer.Bump(opts.BumpPart)
		if err != nil {
			return BumpResult{}, err
		}
	} else {
		newVer, err = ParseSemVer(opts.ExplicitVersion)
		if err != nil {
			return BumpResult{}, err
		}
		if newVer.Compare(oldVer) <= 0 {
			return BumpResult{}, fmt.Errorf("target version %s must be strictly greater than current version %s", newVer.String(), oldVer.String())
		}
	}

	// Read and pre-validate ALL managed files (7 core + repo specialists) in memory before touching disk.
	pluginLF, pluginEOL, pluginRaw, err := readUTF8FromOpenRoot(rootHandle, pluginRel)
	if err != nil {
		return BumpResult{}, err
	}
	claudePluginLF, claudePluginEOL, claudePluginRaw, err := readUTF8FromOpenRoot(rootHandle, claudePluginRel)
	if err != nil {
		return BumpResult{}, err
	}
	mktLF, mktEOL, mktRaw, err := readUTF8FromOpenRoot(rootHandle, claudeMarketplaceRel)
	if err != nil {
		return BumpResult{}, err
	}
	readmeLF, readmeEOL, readmeRaw, err := readUTF8FromOpenRoot(rootHandle, readmeRel)
	if err != nil {
		return BumpResult{}, err
	}
	secLF, secEOL, secRaw, err := readUTF8FromOpenRoot(rootHandle, securityRel)
	if err != nil {
		return BumpResult{}, err
	}
	changelogLF, changelogEOL, changelogRaw, err := readUTF8FromOpenRoot(rootHandle, changelogRel)
	if err != nil {
		return BumpResult{}, err
	}
	specialistRels, err := discoverSpecialistSkillsFromRoot(rootHandle)
	if err != nil {
		return BumpResult{}, err
	}
	type specialistSnapshot struct {
		rel string
		lf  string
		eol string
		raw []byte
	}
	specialists := make([]specialistSnapshot, 0, len(specialistRels))
	for _, rel := range specialistRels {
		spLF, spEOL, spRaw, readErr := readUTF8FromOpenRoot(rootHandle, rel)
		if readErr != nil {
			return BumpResult{}, readErr
		}
		specialists = append(specialists, specialistSnapshot{
			rel: rel,
			lf:  spLF,
			eol: spEOL,
			raw: spRaw,
		})
	}
	rootClosed = true
	_ = rootHandle.Close()

	newVerGoLF, err := planVersionGoEdit(verGoLF, oldVer, newVer)
	if err != nil {
		return BumpResult{}, err
	}
	newPluginLF, err := planPluginJSONEdit(pluginLF, pluginRel, oldVer, newVer)
	if err != nil {
		return BumpResult{}, err
	}
	newClaudePluginLF, err := planPluginJSONEdit(claudePluginLF, claudePluginRel, oldVer, newVer)
	if err != nil {
		return BumpResult{}, err
	}
	newMktLF, err := planMarketplaceJSONEdit(mktLF, oldVer, newVer)
	if err != nil {
		return BumpResult{}, err
	}
	newReadmeLF, err := planReadmeEdit(readmeLF, oldVer, newVer)
	if err != nil {
		return BumpResult{}, err
	}
	newSecLF, err := planSecurityEdit(secLF, oldVer, newVer)
	if err != nil {
		return BumpResult{}, err
	}
	newChangelogLF, err := planChangelogEdit(changelogLF, newVer, validatedDate, opts.AllowEmptyChangelog)
	if err != nil {
		return BumpResult{}, err
	}

	planned := []plannedEdit{
		{rel: versionGoRel, oldLF: verGoLF, newLF: newVerGoLF, eol: verGoEOL, origData: verGoRaw},
		{rel: pluginRel, oldLF: pluginLF, newLF: newPluginLF, eol: pluginEOL, origData: pluginRaw},
		{rel: claudePluginRel, oldLF: claudePluginLF, newLF: newClaudePluginLF, eol: claudePluginEOL, origData: claudePluginRaw},
		{rel: claudeMarketplaceRel, oldLF: mktLF, newLF: newMktLF, eol: mktEOL, origData: mktRaw},
		{rel: readmeRel, oldLF: readmeLF, newLF: newReadmeLF, eol: readmeEOL, origData: readmeRaw},
		{rel: securityRel, oldLF: secLF, newLF: newSecLF, eol: secEOL, origData: secRaw},
		{rel: changelogRel, oldLF: changelogLF, newLF: newChangelogLF, eol: changelogEOL, origData: changelogRaw},
	}
	for _, sp := range specialists {
		newSpecLF, planErr := planSpecialistSkillEdit(sp.lf, sp.rel, oldVer, newVer)
		if planErr != nil {
			return BumpResult{}, planErr
		}
		planned = append(planned, plannedEdit{
			rel:      sp.rel,
			oldLF:    sp.lf,
			newLF:    newSpecLF,
			eol:      sp.eol,
			origData: sp.raw,
		})
	}

	updatedFiles := make([]string, 0, len(planned))
	for _, e := range planned {
		if e.newLF != e.oldLF {
			updatedFiles = append(updatedFiles, e.rel)
		}
	}

	manifestSHA, err := computeBumpManifestSHA256(planned)
	if err != nil {
		return BumpResult{}, fmt.Errorf("compute bump manifest digest: %w", err)
	}

	if opts.DryRun {
		return BumpResult{
			OK:                 true,
			OldVersion:         oldVer.String(),
			NewVersion:         newVer.String(),
			Date:               validatedDate,
			DryRun:             true,
			UpdatedFiles:       updatedFiles,
			BumpManifestSHA256: manifestSHA,
		}, nil
	}

	rollback := func(written []plannedEdit) {
		for _, e := range written {
			_ = fsutil.WriteFileAtomicInRoot(repoRoot, e.rel, e.origData, 0)
		}
	}

	written := make([]plannedEdit, 0, len(updatedFiles))
	for _, e := range planned {
		if e.newLF == e.oldLF {
			continue
		}
		if _, err := assertContainedRepoFile(repoRoot, e.rel); err != nil {
			rollback(written)
			return BumpResult{}, err
		}
		payload := []byte(restoreEOL(e.newLF, e.eol))
		if err := atomicWriteInRootFn(repoRoot, e.rel, payload, 0); err != nil {
			rollback(written)
			return BumpResult{}, fmt.Errorf("write %s: %w", e.rel, err)
		}
		written = append(written, e)
	}

	postVer, postMismatches, postErr := CheckVersions(repoRoot)
	if postErr != nil {
		rollback(written)
		return BumpResult{}, fmt.Errorf("post-write version verification failed: %w", postErr)
	}
	if postVer.Compare(newVer) != 0 || len(postMismatches) > 0 {
		rollback(written)
		detail := fmt.Sprintf("got %s", postVer.String())
		if len(postMismatches) > 0 {
			detail = strings.Join(postMismatches, "; ")
		}
		return BumpResult{}, fmt.Errorf("post-write version verification failed: %s", detail)
	}

	return BumpResult{
		OK:                 true,
		OldVersion:         oldVer.String(),
		NewVersion:         newVer.String(),
		Date:               validatedDate,
		DryRun:             false,
		UpdatedFiles:       updatedFiles,
		BumpManifestSHA256: manifestSHA,
	}, nil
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
	fs := flag.NewFlagSet("bump-version", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		repoPath            string
		bumpPart            string
		explicitVersion     string
		checkMode           bool
		extractNotesVer     string
		releaseDate         string
		allowEmptyChangelog bool
		dryRun              bool
		asJSON              bool
	)

	fs.StringVar(&repoPath, "repo", ".", "Path to the repository root (default: .).")
	fs.StringVar(&bumpPart, "bump", "", "Increment the patch, minor, or major SemVer component.")
	fs.StringVar(&explicitVersion, "version", "", "Explicit target SemVer X.Y.Z (must be strictly greater than current version).")
	fs.BoolVar(&checkMode, "check", false, "Verify all version-bearing managed files (including repo-stored specialists under .stewardkit/specialists/) agree with internal/version/version.go.")
	fs.StringVar(&extractNotesVer, "extract-notes", "", "Print the trimmed Markdown release notes for X.Y.Z from CHANGELOG.md.")
	fs.StringVar(&releaseDate, "date", "", "Release date YYYY-MM-DD for CHANGELOG.md (default: UTC today).")
	fs.BoolVar(&allowEmptyChangelog, "allow-empty-changelog", false, "Allow bumping even when `## [Unreleased]` has no notes.")
	fs.BoolVar(&dryRun, "dry-run", false, "Plan and validate all edits without modifying files.")
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON output on stdout.")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if fs.NArg() > 0 {
		return emitError(stdout, stderr, asJSON, fmt.Errorf("unexpected positional argument(s): %s", strings.Join(fs.Args(), " ")))
	}

	seen := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		seen[f.Name] = true
	})

	// Validate exactly one mode is selected.
	var activeModes []string
	if seen["bump"] {
		activeModes = append(activeModes, "--bump")
	}
	if seen["version"] {
		activeModes = append(activeModes, "--version")
	}
	if checkMode {
		activeModes = append(activeModes, "--check")
	}
	if seen["extract-notes"] {
		activeModes = append(activeModes, "--extract-notes")
	}
	if len(activeModes) == 0 {
		return emitError(stdout, stderr, asJSON, errors.New("one of --bump, --version, --check, or --extract-notes is required"))
	}
	if len(activeModes) > 1 {
		sort.Strings(activeModes)
		return emitError(stdout, stderr, asJSON, fmt.Errorf("mutually exclusive flags cannot be combined: %s", strings.Join(activeModes, ", ")))
	}

	// Reject bump-only flags when paired with --check or --extract-notes.
	activeMode := activeModes[0]
	if activeMode == "--check" || activeMode == "--extract-notes" {
		var disallowed []string
		if seen["date"] {
			disallowed = append(disallowed, "--date")
		}
		if allowEmptyChangelog {
			disallowed = append(disallowed, "--allow-empty-changelog")
		}
		if dryRun {
			disallowed = append(disallowed, "--dry-run")
		}
		if len(disallowed) > 0 {
			verb := "is"
			if len(disallowed) > 1 {
				verb = "are"
			}
			return emitError(stdout, stderr, asJSON, fmt.Errorf("bump-only flag(s) %s %s not allowed with %s", strings.Join(disallowed, ", "), verb, activeMode))
		}
	}

	if seen["bump"] {
		switch bumpPart {
		case "patch", "minor", "major":
		default:
			return emitError(stdout, stderr, asJSON, fmt.Errorf("invalid --bump value %q: expected patch, minor, or major", bumpPart))
		}
	}

	if seen["date"] && releaseDate == "" {
		return emitError(stdout, stderr, asJSON, errors.New("invalid date \"\": expected YYYY-MM-DD"))
	}

	resolvedRepo, err := fsutil.ResolveDirStrictCycles(repoPath)
	if err != nil {
		return emitError(stdout, stderr, asJSON, fmt.Errorf("invalid repository root %q: %w", repoPath, err))
	}
	repoInfo, err := os.Stat(resolvedRepo)
	if err != nil || !repoInfo.IsDir() {
		return emitError(stdout, stderr, asJSON, fmt.Errorf("repository root is not a directory: %q", repoPath))
	}

	if checkMode {
		ver, checkedFiles, mismatches, err := checkVersionsWithFiles(resolvedRepo)
		if err != nil {
			return emitError(stdout, stderr, asJSON, err)
		}
		if len(mismatches) > 0 {
			if asJSON {
				_ = writeIndentedJSON(stdout, map[string]any{
					"ok":            false,
					"version":       ver.String(),
					"checked_files": checkedFiles,
					"mismatches":    mismatches,
				})
			} else {
				fmt.Fprintf(stderr, "Version drift detected (%s = %s):\n", versionGoRel, ver.String())
				for _, item := range mismatches {
					fmt.Fprintf(stderr, "  - %s\n", item)
				}
			}
			return 1
		}
		if asJSON {
			_ = writeIndentedJSON(stdout, map[string]any{
				"ok":            true,
				"version":       ver.String(),
				"checked_files": checkedFiles,
			})
		} else {
			fmt.Fprintf(stdout, "OK: all %d managed files match version %s\n", len(checkedFiles), ver.String())
		}
		return 0
	}

	if seen["extract-notes"] {
		notes, err := ExtractReleaseNotes(resolvedRepo, extractNotesVer)
		if err != nil {
			return emitError(stdout, stderr, asJSON, err)
		}
		if asJSON {
			_ = writeIndentedJSON(stdout, map[string]any{
				"ok":      true,
				"version": extractNotesVer,
				"notes":   notes,
			})
		} else {
			fmt.Fprintln(stdout, notes)
		}
		return 0
	}

	if seen["version"] && explicitVersion == "" {
		return emitError(stdout, stderr, asJSON, errors.New("invalid SemVer \"\": expected strict MAJOR.MINOR.PATCH without leading zeros"))
	}

	res, err := BumpVersion(resolvedRepo, BumpOptions{
		BumpPart:            bumpPart,
		ExplicitVersion:     explicitVersion,
		ReleaseDate:         releaseDate,
		AllowEmptyChangelog: allowEmptyChangelog,
		DryRun:              dryRun,
	})
	if err != nil {
		return emitError(stdout, stderr, asJSON, err)
	}

	if asJSON {
		if err := writeIndentedJSON(stdout, res); err != nil {
			fmt.Fprintf(stderr, "error: failed to serialize JSON output: %v\n", err)
			return 1
		}
	} else {
		modeLabel := ""
		if res.DryRun {
			modeLabel = " (dry-run)"
		}
		fmt.Fprintf(stdout, "Bumped version %s -> %s%s\n", res.OldVersion, res.NewVersion, modeLabel)
		for _, rel := range res.UpdatedFiles {
			fmt.Fprintf(stdout, "  - %s\n", rel)
		}
	}
	return 0
}
