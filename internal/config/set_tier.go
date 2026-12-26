package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2/unstable"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// SetTierMapOptions configures SetUserConfigTierMap and SetUserConfigTierMapTOML.
type SetTierMapOptions struct {
	Harness string
	Tier    string   // mutually exclusive with Domain
	Domain  string   // mutually exclusive with Tier
	Models  []string // mutually exclusive with Remove
	Remove  bool     // mutually exclusive with Models
	DryRun  bool
}

// SetTierMapResult summarizes the outcome of a surgical tier_map update.
type SetTierMapResult struct {
	Action  string   // "updated", "removed", "unchanged", "would-update", "would-remove"
	Path    string   // resolved user config path when operating on disk
	Content string   // rewritten TOML text (or original when unchanged)
	Harness string   // validated canonical harness ID
	Target  string   // e.g. "tier_map.antigravity.flagship" or "tier_map.antigravity.domains.security-audit"
	Models  []string // normalized model list (empty when removed or absent)
	Detail  string   // human-readable summary
	DryRun  bool
}

func formatTierMapTOMLValue(models []string) string {
	if len(models) == 1 {
		return tomlStr(models[0])
	}
	return tomlStrList(models)
}

type validatedTierMapTarget struct {
	harness    string
	tier       string
	domain     string
	tablePath  []string
	keyName    string
	fullPath   []string
	targetName string
	models     []string
	remove     bool
}

func validateSetTierMapOptions(opts SetTierMapOptions) (validatedTierMapTarget, error) {
	harness := strings.ToLower(strings.TrimSpace(opts.Harness))
	if harness == "" || !slices.Contains(ValidHarnesses, harness) {
		return validatedTierMapTarget{}, newConfigError(
			"unknown harness %q; allowed values: %s",
			prescreens.RedactSecretsInText(opts.Harness),
			strings.Join(ValidHarnesses, ", "),
		)
	}

	hasTier := strings.TrimSpace(opts.Tier) != ""
	hasDomain := strings.TrimSpace(opts.Domain) != ""
	if hasTier == hasDomain {
		return validatedTierMapTarget{}, newConfigError("specify exactly one of --tier or --domain")
	}
	if opts.Remove && len(opts.Models) > 0 {
		return validatedTierMapTarget{}, newConfigError("cannot combine --model with --remove")
	}
	if !opts.Remove && len(opts.Models) == 0 {
		return validatedTierMapTarget{}, newConfigError("specify at least one --model or pass --remove")
	}

	target := validatedTierMapTarget{
		harness: harness,
		remove:  opts.Remove,
	}
	if hasTier {
		tier := strings.TrimSpace(opts.Tier)
		if !IsValidModelTier(tier) {
			return validatedTierMapTarget{}, newConfigError(
				"invalid tier %q; allowed values: %s",
				prescreens.RedactSecretsInText(opts.Tier),
				strings.Join(ValidModelTiers, ", "),
			)
		}
		target.tier = tier
		target.tablePath = []string{"stewardkit", "specialists", "tier_map", harness}
		target.keyName = tier
		target.fullPath = []string{"stewardkit", "specialists", "tier_map", harness, tier}
		target.targetName = fmt.Sprintf("tier_map.%s.%s", harness, tier)
	} else {
		slug, err := ValidateDomainSlugSyntax(opts.Domain)
		if err != nil {
			return validatedTierMapTarget{}, err
		}
		target.domain = slug
		target.tablePath = []string{"stewardkit", "specialists", "tier_map", harness, "domains"}
		target.keyName = slug
		target.fullPath = []string{"stewardkit", "specialists", "tier_map", harness, "domains", slug}
		target.targetName = fmt.Sprintf("tier_map.%s.domains.%s", harness, slug)
	}

	if !opts.Remove {
		models, err := ValidateTierMapModels(opts.Models, "specialists."+target.targetName)
		if err != nil {
			return validatedTierMapTarget{}, err
		}
		target.models = models
	} else {
		target.models = []string{}
	}
	return target, nil
}

type tierMapTableSpan struct {
	section         []string
	headerLineStart int
	headerLineEnd   int
	lastKVEnd       int
	kvCount         int
}

type tierMapKVMatch struct {
	lineStart int
	lineEnd   int
	valStart  int
	valEnd    int
}

type tierMapScanResult struct {
	tables      []tierMapTableSpan
	targetTable int // index into tables, or -1
	kvMatch     *tierMapKVMatch
	inlineErr   string
}

func lineStartOf(text string, pos int) int {
	if pos < 0 {
		return 0
	}
	if pos > len(text) {
		pos = len(text)
	}
	for pos > 0 && text[pos-1] != '\n' {
		pos--
	}
	return pos
}

func isPathPrefix(prefix, full []string) bool {
	if len(prefix) == 0 || len(prefix) > len(full) {
		return false
	}
	for i := range prefix {
		if prefix[i] != full[i] {
			return false
		}
	}
	return true
}

func collectTOMLKeysWithBounds(expr *unstable.Node, dst []string) ([]string, int, int) {
	dst = dst[:0]
	firstStart := -1
	lastEnd := -1
	it := expr.Key()
	for it.Next() {
		k := it.Node()
		if firstStart < 0 {
			firstStart = int(k.Raw.Offset)
		}
		dst = append(dst, string(k.Data))
		lastEnd = int(k.Raw.Offset + k.Raw.Length)
	}
	return dst, firstStart, lastEnd
}

func scanTOMLForTierMap(text string, targetTablePath, targetFullPath []string) (tierMapScanResult, error) {
	res := tierMapScanResult{
		targetTable: -1,
	}

	var p unstable.Parser
	p.Reset([]byte(text))

	var section []string
	var keyPath []string
	curTableIdx := -1

	for p.NextExpression() {
		expr := p.Expression()
		switch expr.Kind {
		case unstable.Table, unstable.ArrayTable:
			var firstKeyStart, lastKeyEnd int
			section, firstKeyStart, lastKeyEnd = collectTOMLKeysWithBounds(expr, section)
			secCopy := slices.Clone(section)
			hdrStart := lineStartOf(text, firstKeyStart)
			hdrEnd := skipTOMLLine(text, lastKeyEnd)
			res.tables = append(res.tables, tierMapTableSpan{
				section:         secCopy,
				headerLineStart: hdrStart,
				headerLineEnd:   hdrEnd,
				lastKVEnd:       hdrEnd,
			})
			curTableIdx = len(res.tables) - 1
			if expr.Kind == unstable.Table && slices.Equal(secCopy, targetTablePath) {
				res.targetTable = curTableIdx
			}

		case unstable.KeyValue:
			var firstKeyStart, lastKeyEnd int
			keyPath, firstKeyStart, lastKeyEnd = collectTOMLKeysWithBounds(expr, keyPath)
			kvStart := firstKeyStart
			if kvStart < 0 {
				kvStart = int(expr.Raw.Offset)
			}
			kvEnd := int(expr.Raw.Offset + expr.Raw.Length)
			if kvEnd < lastKeyEnd {
				kvEnd = lastKeyEnd
			}
			lineStart := lineStartOf(text, kvStart)
			lineEnd := skipTOMLLine(text, kvEnd)

			if curTableIdx >= 0 {
				res.tables[curTableIdx].kvCount++
				res.tables[curTableIdx].lastKVEnd = lineEnd
			}

			fullPath := make([]string, 0, len(section)+len(keyPath))
			fullPath = append(fullPath, section...)
			fullPath = append(fullPath, keyPath...)

			if expr.Value().Kind == unstable.InlineTable {
				if isPathPrefix(fullPath, targetFullPath) ||
					slices.Equal(fullPath, []string{"stewardkit", "specialists", "tier_map"}) {
					res.inlineErr = strings.Join(fullPath, ".")
				}
			}

			if slices.Equal(fullPath, targetFullPath) {
				valStart, valEnd := tomlKeyValueValSpan(text, expr, lastKeyEnd)
				res.kvMatch = &tierMapKVMatch{
					lineStart: lineStart,
					lineEnd:   lineEnd,
					valStart:  valStart,
					valEnd:    valEnd,
				}
			}
		}
	}

	if err := p.Error(); err != nil {
		return tierMapScanResult{}, wrapConfigError(err, "invalid TOML: %v", err)
	}
	return res, nil
}

func currentTierMapModels(uc *UserConfig, target validatedTierMapTarget) ([]string, bool) {
	if uc == nil {
		return nil, false
	}
	rawTM, ok := uc.Specialists["tier_map"].(map[string]HarnessTierMap)
	if !ok || len(rawTM) == 0 {
		return nil, false
	}
	hm, ok := rawTM[target.harness]
	if !ok {
		return nil, false
	}
	if target.tier != "" {
		models := hm.TierModels(target.tier)
		return models, len(models) > 0
	}
	models, ok := hm.Domains[target.domain]
	return slices.Clone(models), ok && len(models) > 0
}

func applyExpectedTierMapChange(orig map[string]HarnessTierMap, target validatedTierMapTarget) map[string]HarnessTierMap {
	out := CloneTierMap(orig)
	if target.remove {
		if len(out) == 0 {
			return nil
		}
		hm, ok := out[target.harness]
		if !ok {
			return out
		}
		if target.tier != "" {
			switch target.tier {
			case ModelTierLightweight:
				hm.Lightweight = nil
			case ModelTierStandard:
				hm.Standard = nil
			case ModelTierFlagship:
				hm.Flagship = nil
			case ModelTierFrontier:
				hm.Frontier = nil
			}
		} else if hm.Domains != nil {
			delete(hm.Domains, target.domain)
			if len(hm.Domains) == 0 {
				hm.Domains = nil
			}
		}
		if hm.IsEmpty() {
			delete(out, target.harness)
		} else {
			out[target.harness] = hm
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}

	if out == nil {
		out = make(map[string]HarnessTierMap)
	}
	hm := out[target.harness].Clone()
	if target.tier != "" {
		switch target.tier {
		case ModelTierLightweight:
			hm.Lightweight = slices.Clone(target.models)
		case ModelTierStandard:
			hm.Standard = slices.Clone(target.models)
		case ModelTierFlagship:
			hm.Flagship = slices.Clone(target.models)
		case ModelTierFrontier:
			hm.Frontier = slices.Clone(target.models)
		}
	} else {
		if hm.Domains == nil {
			hm.Domains = make(map[string][]string)
		}
		hm.Domains[target.domain] = slices.Clone(target.models)
	}
	out[target.harness] = hm
	return out
}

func removeHeaderLineAndAdjacentBlank(text string, start, end int, eol string) string {
	updated := text[:start] + text[end:]
	// Collapse a single redundant blank line left behind right before the removed header.
	eolLen := len(eol)
	if start >= eolLen && strings.HasPrefix(updated[start-eolLen:], eol) {
		// If at EOF or followed immediately by another blank line, trim one redundant blank line.
		if start == len(updated) {
			if start >= 2*eolLen && updated[start-2*eolLen:start] == eol+eol {
				updated = updated[:start-eolLen]
			}
		} else if strings.HasPrefix(updated[start:], eol) {
			updated = updated[:start] + updated[start+eolLen:]
		}
	}
	return updated
}

func pruneEmptyTierMapSubtable(text string, sectionPath []string, eol string) (string, error) {
	scan, err := scanTOMLForTierMap(text, sectionPath, nil)
	if err != nil {
		return "", err
	}
	if scan.targetTable < 0 {
		return text, nil
	}
	tbl := scan.tables[scan.targetTable]
	if tbl.kvCount > 0 {
		return text, nil
	}
	// Do not prune if any other table is a strict child of sectionPath.
	for i, other := range scan.tables {
		if i == scan.targetTable {
			continue
		}
		if len(other.section) > len(sectionPath) && isPathPrefix(sectionPath, other.section) {
			return text, nil
		}
	}
	return removeHeaderLineAndAdjacentBlank(text, tbl.headerLineStart, tbl.headerLineEnd, eol), nil
}

func verifyTierMapSemanticDiff(
	origParsed, newParsed map[string]any,
	origUC, newUC *UserConfig,
	label string,
	target validatedTierMapTarget,
) error {
	origOther := copyWithoutKeys(origParsed, "stewardkit")
	newOther := copyWithoutKeys(newParsed, "stewardkit")
	if !reflect.DeepEqual(origOther, newOther) {
		return newConfigError("rewritten %s altered top-level settings outside [stewardkit]; aborting", label)
	}

	origWK, _ := origParsed["stewardkit"].(map[string]any)
	newWK, ok := newParsed["stewardkit"].(map[string]any)
	if !ok && len(origWK) > 0 {
		return newConfigError("rewritten %s missing [stewardkit] table; aborting", label)
	}
	origWKRest := copyWithoutKeys(origWK, "specialists")
	newWKRest := copyWithoutKeys(newWK, "specialists")
	if !reflect.DeepEqual(origWKRest, newWKRest) {
		return newConfigError("rewritten %s altered unrelated [stewardkit] settings; aborting", label)
	}

	origSpec, _ := origWK["specialists"].(map[string]any)
	newSpec, _ := newWK["specialists"].(map[string]any)
	origSpecRest := copyWithoutKeys(origSpec, "tier_map")
	newSpecRest := copyWithoutKeys(newSpec, "tier_map")
	if !reflect.DeepEqual(origSpecRest, newSpecRest) {
		return newConfigError("rewritten %s altered unrelated [stewardkit.specialists] settings; aborting", label)
	}

	origTM, _ := origUC.Specialists["tier_map"].(map[string]HarnessTierMap)
	newTM, _ := newUC.Specialists["tier_map"].(map[string]HarnessTierMap)
	expectedTM := applyExpectedTierMapChange(origTM, target)
	if !EqualTierMaps(newTM, expectedTM) {
		return newConfigError("rewritten %s produced unexpected specialists.tier_map state; aborting", label)
	}
	return nil
}

// SetUserConfigTierMapTOML surgically sets or removes a single tier_map entry
// in user config.toml text, preserving comments and LF/CRLF line endings,
// failing closed on inline tables or invalid configs, pruning empty subtables on
// removal, and re-validating the rewritten TOML in memory.
func SetUserConfigTierMapTOML(text, label string, opts SetTierMapOptions) (*SetTierMapResult, error) {
	if label == "" {
		label = UserConfigFilename
	}
	target, err := validateSetTierMapOptions(opts)
	if err != nil {
		return nil, err
	}

	origParsed, err := decodeTOMLMap(text, label)
	if err != nil {
		return nil, err
	}
	origUC, err := parseUserConfigTOMLMap(origParsed, label)
	if err != nil {
		return nil, err
	}

	curModels, exists := currentTierMapModels(origUC, target)
	if target.remove {
		if !exists {
			return &SetTierMapResult{
				Action:  "unchanged",
				Content: text,
				Harness: target.harness,
				Target:  target.targetName,
				Models:  []string{},
				Detail:  fmt.Sprintf("%s already absent", target.targetName),
				DryRun:  opts.DryRun,
			}, nil
		}
	} else if exists && slices.Equal(curModels, target.models) {
		return &SetTierMapResult{
			Action:  "unchanged",
			Content: text,
			Harness: target.harness,
			Target:  target.targetName,
			Models:  slices.Clone(target.models),
			Detail:  fmt.Sprintf("%s already up to date", target.targetName),
			DryRun:  opts.DryRun,
		}, nil
	}

	scan, err := scanTOMLForTierMap(text, target.tablePath, target.fullPath)
	if err != nil {
		return nil, err
	}
	if scan.inlineErr != "" {
		return nil, newConfigError(
			"unable to modify inline TOML table %s in %s (convert it to a standard [%s] table manually)",
			scan.inlineErr,
			label,
			strings.Join(target.tablePath, "."),
		)
	}

	eol := detectLineEnding(text)
	var updated string
	var action string
	var detail string

	if target.remove {
		if scan.kvMatch == nil {
			return nil, newConfigError(
				"unable to safely locate %s in %s for removal (inline tables must be updated manually)",
				target.targetName,
				label,
			)
		}
		updated = text[:scan.kvMatch.lineStart] + text[scan.kvMatch.lineEnd:]
		// Prune empty subtables from deepest to shallowest.
		if target.domain != "" {
			updated, err = pruneEmptyTierMapSubtable(updated, []string{"stewardkit", "specialists", "tier_map", target.harness, "domains"}, eol)
			if err != nil {
				return nil, err
			}
		}
		updated, err = pruneEmptyTierMapSubtable(updated, []string{"stewardkit", "specialists", "tier_map", target.harness}, eol)
		if err != nil {
			return nil, err
		}
		updated, err = pruneEmptyTierMapSubtable(updated, []string{"stewardkit", "specialists", "tier_map"}, eol)
		if err != nil {
			return nil, err
		}
		action = "removed"
		detail = fmt.Sprintf("removed %s", prescreens.RedactSecretsInText(target.targetName))
	} else {
		formattedVal := formatTierMapTOMLValue(target.models)
		switch {
		case scan.kvMatch != nil:
			if scan.kvMatch.valStart < 0 || scan.kvMatch.valEnd < scan.kvMatch.valStart {
				return nil, newConfigError("unable to safely locate value span for %s in %s", target.targetName, label)
			}
			updated = text[:scan.kvMatch.valStart] + formattedVal + text[scan.kvMatch.valEnd:]
		case scan.targetTable >= 0:
			ins := scan.tables[scan.targetTable].lastKVEnd
			var block strings.Builder
			if ins > 0 && text[ins-1] != '\n' {
				block.WriteString(eol)
			}
			block.WriteString(target.keyName)
			block.WriteString(" = ")
			block.WriteString(formattedVal)
			block.WriteString(eol)
			updated = text[:ins] + block.String() + text[ins:]
		default:
			var block strings.Builder
			if len(text) > 0 {
				if strings.HasSuffix(text, "\r\n\r\n") || strings.HasSuffix(text, "\n\n") {
					// Already separated by a blank line.
				} else if strings.HasSuffix(text, "\n") {
					block.WriteString(eol)
				} else {
					block.WriteString(eol)
					block.WriteString(eol)
				}
			}
			block.WriteByte('[')
			block.WriteString(strings.Join(target.tablePath, "."))
			block.WriteByte(']')
			block.WriteString(eol)
			block.WriteString(target.keyName)
			block.WriteString(" = ")
			block.WriteString(formattedVal)
			block.WriteString(eol)
			updated = text + block.String()
		}
		action = "updated"
		detail = fmt.Sprintf("set %s = %s", prescreens.RedactSecretsInText(target.targetName), prescreens.RedactSecretsInText(formattedVal))
	}

	newParsed, err := decodeTOMLMap(updated, label)
	if err != nil {
		return nil, wrapConfigError(err, "rewritten %s failed TOML validation: %v", label, err)
	}
	newUC, err := parseUserConfigTOMLMap(newParsed, label)
	if err != nil {
		return nil, wrapConfigError(err, "rewritten %s failed user config validation: %v", label, err)
	}
	if err := verifyTierMapSemanticDiff(origParsed, newParsed, origUC, newUC, label, target); err != nil {
		return nil, err
	}

	return &SetTierMapResult{
		Action:  action,
		Content: updated,
		Harness: target.harness,
		Target:  target.targetName,
		Models:  slices.Clone(target.models),
		Detail:  detail,
		DryRun:  opts.DryRun,
	}, nil
}

// SetUserConfigTierMap surgically sets or removes a tier_map entry in the
// user-level config.toml resolved from opts, refusing missing files,
// symlinks/junctions, non-regular files, and dangling/cyclic ancestors.
// Reads and atomic writes are strictly pinned via os.Root.
func SetUserConfigTierMap(opts ResolveOptions, setOpts SetTierMapOptions) (*SetTierMapResult, error) {
	// Validate options before inspecting disk so invalid flags fail fast.
	if _, err := validateSetTierMapOptions(setOpts); err != nil {
		return nil, err
	}
	ucFile, err := UserConfigPath(opts)
	if err != nil {
		return nil, err
	}
	exists, resolvedFile, err := inspectUserConfigPath(ucFile)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, newConfigError("user config not found at %s (run 'stewardkit user-config init' first)", prescreens.RedactSecretsInText(ucFile))
	}

	resolvedParent := filepath.Dir(resolvedFile)
	base := filepath.Base(resolvedFile)

	rawText, err := fsutil.ReadRegularUTF8InRoot(resolvedParent, base, MaxConfigBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, newConfigError("user config not found at %s (run 'stewardkit user-config init' first)", prescreens.RedactSecretsInText(ucFile))
		}
		if errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			return nil, newConfigError("refusing to overwrite symlinked user config: %s", prescreens.RedactSecretsInText(ucFile))
		}
		if errors.Is(err, fsutil.ErrNotRegularFile) {
			return nil, newConfigError("user config path must be a regular file: %s", prescreens.RedactSecretsInText(ucFile))
		}
		return nil, wrapConfigError(err, "unable to read %s: %s", prescreens.RedactSecretsInText(ucFile), prescreens.RedactSecretsInText(err.Error()))
	}

	res, err := SetUserConfigTierMapTOML(rawText, ucFile, setOpts)
	if err != nil {
		return nil, err
	}
	res.Path = ucFile
	res.DryRun = setOpts.DryRun

	if res.Action == "unchanged" {
		return res, nil
	}
	if setOpts.DryRun {
		if res.Action == "removed" {
			res.Action = "would-remove"
		} else {
			res.Action = "would-update"
		}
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
