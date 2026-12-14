package installer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/markers"
	"github.com/mitchell-abbott/stewardkit/internal/templates"
)

// SyncOptions controls SyncRepo behavior.
type SyncOptions struct {
	Check             bool
	DryRun            bool
	Config            *config.Config
	BackfillHarnesses bool
	BackfillConfig    bool
}

// UninstallRepoOptions controls UninstallRepo behavior.
type UninstallRepoOptions struct {
	RemoveConfig bool
	DryRun       bool
}

var (
	emptyFMOnlyRE = regexp.MustCompile(`\A---\r?\n---[ \t]*(?:\r?\n|\z)`)
	fmOnlyRE      = regexp.MustCompile(`(?s)\A---\r?\n.*?\r?\n---[ \t]*(?:\r?\n|\z)`)
)

func isFrontmatterOnly(text string) bool {
	if loc := emptyFMOnlyRE.FindStringIndex(text); loc != nil {
		return strings.TrimSpace(text[loc[1]:]) == ""
	}
	if loc := fmOnlyRE.FindStringIndex(text); loc != nil {
		return strings.TrimSpace(text[loc[1]:]) == ""
	}
	return false
}

// --- Surgical TOML `[stewardkit].harnesses` -> `"all"` rewriter ---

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
			end := scanTOMLBasicString(text, pos)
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
		case '\'':
			end := scanTOMLLiteralString(text, pos)
			if end < pos+2 || text[end-1] != '\'' {
				return nil, pos, false
			}
			parts = append(parts, text[pos+1:end-1])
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
		return "", &config.ConfigError{Msg: fmt.Sprintf("invalid TOML: %v", err), Err: err}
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
			if sec, afterKey, ok := parseTOMLKeyPath(text, pos+offset); ok {
				section = sec
				pos = skipTOMLLine(text, afterKey)
				continue
			}
			pos = skipTOMLLine(text, pos)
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

		fullPath := make([]string, 0, len(section)+len(keyPath))
		fullPath = append(fullPath, section...)
		fullPath = append(fullPath, keyPath...)
		if len(fullPath) == 2 && fullPath[0] == "stewardkit" && fullPath[1] == "harnesses" {
			matchStart, matchEnd = valStart, valEnd
			break
		}
		pos = skipTOMLLine(text, valEnd)
	}

	if matchStart < 0 {
		return "", &config.ConfigError{
			Msg: `unable to safely locate [stewardkit].harnesses in .stewardkit.toml to rewrite to "all" ` +
				`(inline tables such as ` + "`stewardkit = { harnesses = [...] }`" + ` must be updated manually)`,
		}
	}

	updated := text[:matchStart] + `"` + config.HarnessesAll + `"` + text[matchEnd:]

	var newParsed map[string]any
	if err := toml.Unmarshal([]byte(updated), &newParsed); err != nil {
		return "", &config.ConfigError{
			Msg: fmt.Sprintf("rewritten .stewardkit.toml failed TOML validation: %v", err),
			Err: err,
		}
	}

	origWK, origOK := origParsed["stewardkit"].(map[string]any)
	newWK, newOK := newParsed["stewardkit"].(map[string]any)
	if !origOK || !newOK || newWK["harnesses"] != config.HarnessesAll {
		return "", &config.ConfigError{
			Msg: `rewritten .stewardkit.toml did not set stewardkit.harnesses = "all"`,
		}
	}

	origOther := make(map[string]any, len(origParsed))
	for k, v := range origParsed {
		if k != "stewardkit" {
			origOther[k] = v
		}
	}
	newOther := make(map[string]any, len(newParsed))
	for k, v := range newParsed {
		if k != "stewardkit" {
			newOther[k] = v
		}
	}
	origWKRest := make(map[string]any, len(origWK))
	for k, v := range origWK {
		if k != "harnesses" {
			origWKRest[k] = v
		}
	}
	newWKRest := make(map[string]any, len(newWK))
	for k, v := range newWK {
		if k != "harnesses" {
			newWKRest[k] = v
		}
	}
	if !reflect.DeepEqual(origOther, newOther) || !reflect.DeepEqual(origWKRest, newWKRest) {
		return "", &config.ConfigError{
			Msg: "rewritten .stewardkit.toml altered settings outside stewardkit.harnesses; aborting",
		}
	}

	return updated, nil
}

type backfillPlan struct {
	status       string
	detail       string
	updatedBytes []byte
	loadedCfg    *config.Config
}

func planHarnessesBackfillText(rawText string, loadedCfg *config.Config) (*backfillPlan, error) {
	var data map[string]any
	if err := toml.Unmarshal([]byte(rawText), &data); err != nil {
		return nil, &config.ConfigError{Msg: fmt.Sprintf("invalid TOML: %v", err), Err: err}
	}

	var rawHarnesses any
	if wk, ok := data["stewardkit"].(map[string]any); ok {
		rawHarnesses = wk["harnesses"]
	}

	if rawHarnesses == nil {
		return &backfillPlan{
			status:    "unchanged",
			detail:    `harnesses omitted (defaults to "all")`,
			loadedCfg: loadedCfg,
		}, nil
	}
	if s, ok := rawHarnesses.(string); ok && strings.EqualFold(strings.TrimSpace(s), config.HarnessesAll) {
		return &backfillPlan{
			status:    "unchanged",
			detail:    `harnesses already set to "all"`,
			loadedCfg: loadedCfg,
		}, nil
	}
	if list, ok := rawHarnesses.([]any); ok && len(list) > 0 {
		allAreAll := true
		for _, item := range list {
			s, ok := item.(string)
			if !ok || !strings.EqualFold(strings.TrimSpace(s), config.HarnessesAll) {
				allAreAll = false
				break
			}
		}
		if allAreAll {
			return &backfillPlan{
				status:    "unchanged",
				detail:    `harnesses already set to "all"`,
				loadedCfg: loadedCfg,
			}, nil
		}
	}

	if config.IsLegacyDefaultHarnesses(rawHarnesses) {
		updated, err := ReplaceTOMLHarnessesWithAll(rawText)
		if err != nil {
			return nil, err
		}
		return &backfillPlan{
			status:       "updated",
			detail:       `migrated explicit default harnesses list to "all"`,
			updatedBytes: []byte(updated),
			loadedCfg:    loadedCfg,
		}, nil
	}

	return &backfillPlan{
		status:    "skipped",
		detail:    `custom harnesses subset preserved; set harnesses = "all" in .stewardkit.toml to opt in`,
		loadedCfg: loadedCfg,
	}, nil
}

func readProjectConfigForBackfill(ctx context.Context, root string) (string, *config.Config, error) {
	cfgPath, err := fsutil.EnsureContained(root, config.ConfigFilename)
	if err != nil {
		return "", nil, &config.ConfigError{Msg: err.Error(), Err: err}
	}
	info, lerr := os.Lstat(cfgPath)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return "", nil, &config.ConfigError{Msg: fmt.Sprintf("config file not found: %s", cfgPath)}
		}
		return "", nil, &config.ConfigError{Msg: lerr.Error(), Err: lerr}
	}
	if !info.Mode().IsRegular() {
		return "", nil, &config.ConfigError{Msg: fmt.Sprintf("config path is not a regular file: %s", cfgPath)}
	}

	loadedCfg, err := config.Load(ctx, root, config.LoadOptions{
		DisableLocal: true,
		DisableUser:  true,
	})
	if err != nil {
		return "", nil, err
	}

	rawText, err := fsutil.ReadRegularUTF8InRoot(root, config.ConfigFilename, config.MaxConfigBytes)
	if err != nil {
		return "", nil, &config.ConfigError{Msg: err.Error(), Err: err}
	}
	return rawText, loadedCfg, nil
}

func planHarnessesBackfill(ctx context.Context, root string) (*backfillPlan, error) {
	rawText, loadedCfg, err := readProjectConfigForBackfill(ctx, root)
	if err != nil {
		return nil, err
	}
	return planHarnessesBackfillText(rawText, loadedCfg)
}

// BackfillHarnessesConfig migrates a legacy default `harnesses` list in
// `.stewardkit.toml` to `"all"`, returning `(status, detail)` where status is
// `"updated"`, `"unchanged"`, or `"skipped"`.
func BackfillHarnessesConfig(ctx context.Context, repoRoot string, dryRun bool) (string, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	root, err := resolveRepoRoot(repoRoot)
	if err != nil {
		return "", "", err
	}
	plan, err := planHarnessesBackfill(ctx, root)
	if err != nil {
		return "", "", err
	}
	if !dryRun && len(plan.updatedBytes) > 0 {
		if err := fsutil.WriteFileAtomicInRoot(root, config.ConfigFilename, plan.updatedBytes, 0); err != nil {
			return "", "", &config.ConfigError{Msg: err.Error(), Err: err}
		}
	}
	return plan.status, plan.detail, nil
}

// SyncRepo idempotently syncs managed workflow blocks across all configured
// repository harness targets.
func SyncRepo(ctx context.Context, repoRoot string, opts SyncOptions) (*SyncReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.BackfillHarnesses && opts.Check {
		return nil, fmt.Errorf("cannot combine --check with --backfill-harnesses")
	}
	if opts.BackfillConfig && opts.Check {
		return nil, fmt.Errorf("cannot combine --check with --backfill-config")
	}
	if opts.BackfillHarnesses && opts.Config != nil {
		return nil, fmt.Errorf("cannot combine explicit cfg with backfill_harnesses=True")
	}
	if opts.BackfillConfig && opts.Config != nil {
		return nil, fmt.Errorf("cannot combine explicit cfg with backfill_config=True")
	}

	root, err := resolveRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	var (
		bfStatus        *string
		bfDetail        string
		cfgBFStatus     *string
		cfgBFDetail     string
		cfgBFChanges    []string
		bfBytes         []byte
		cfg             *config.Config
	)

	if opts.BackfillHarnesses || opts.BackfillConfig {
		rawText, loadedCfg, err := readProjectConfigForBackfill(ctx, root)
		if err != nil {
			return nil, err
		}
		currentText := rawText
		modified := false
		cfg = loadedCfg

		if opts.BackfillHarnesses {
			plan, err := planHarnessesBackfillText(currentText, cfg)
			if err != nil {
				return nil, err
			}
			bfStatus = strPtr(plan.status)
			bfDetail = plan.detail
			if plan.status == "updated" {
				currentText = string(plan.updatedBytes)
				modified = true
				cfg.Harnesses = slices.Clone(config.ValidHarnesses)
			}
		}

		if opts.BackfillConfig {
			cfgRes, err := config.BackfillProjectConfigTOML(currentText, config.ConfigFilename)
			if err != nil {
				return nil, err
			}
			cfgBFStatus = strPtr(cfgRes.Action)
			cfgBFDetail = cfgRes.Detail
			cfgBFChanges = slices.Clone(cfgRes.Changes)
			if cfgRes.Action == "updated" {
				currentText = cfgRes.Content
				modified = true
				cfg = cfgRes.Config
			}
		}

		if modified {
			bfBytes = []byte(currentText)
		}
	} else if opts.Config != nil {
		cfg = opts.Config
	} else {
		cfgCandidate := filepath.Join(root, config.ConfigFilename)
		if _, lerr := os.Lstat(cfgCandidate); errors.Is(lerr, os.ErrNotExist) {
			return nil, &config.ConfigError{Msg: fmt.Sprintf("config file not found: %s", cfgCandidate)}
		}
		loaded, err := config.Load(ctx, root, config.LoadOptions{
			DisableLocal: true,
			DisableUser:  true,
		})
		if err != nil {
			return nil, err
		}
		cfg = loaded
	}

	report := &SyncReport{
		RepoRoot:                root,
		Results:                 []FileSyncResult{},
		Errors:                  []string{},
		Scaffolded:              []string{},
		HarnessesBackfill:       bfStatus,
		HarnessesBackfillDetail: bfDetail,
		ConfigBackfill:          cfgBFStatus,
		ConfigBackfillDetail:    cfgBFDetail,
		ConfigBackfillChanges:   cfgBFChanges,
	}

	targets := harnesses.RepoManagedTargets(cfg)

	rootExists, err := dirExists(root)
	if err != nil {
		return nil, err
	}

	type preRead struct {
		existed bool
		content string
	}
	preExisting := make(map[string]preRead, len(targets))
	if rootExists {
		if err := func() error {
			rootHandle, err := os.OpenRoot(root)
			if err != nil {
				return &config.ConfigError{
					Msg: fmt.Sprintf("unable to open repository root %s: %v", root, err),
					Err: err,
				}
			}
			defer rootHandle.Close()

			for _, target := range targets {
				absCheck, err := fsutil.EnsureContained(root, target.RelPath)
				if err != nil {
					return &config.ConfigError{Msg: err.Error(), Err: err}
				}
				if err := validateExistingAncestorDirs(rootHandle, target.RelPath); err != nil {
					return err
				}
				info, lerr := os.Lstat(absCheck)
				if lerr == nil {
					if !info.Mode().IsRegular() {
						return &config.ConfigError{
							Msg: fmt.Sprintf("managed target path is not a regular file: %s", target.RelPath),
						}
					}
					text, rerr := fsutil.ReadRegularUTF8InRoot(root, target.RelPath, MaxManagedFileBytes)
					if rerr != nil {
						return &config.ConfigError{Msg: rerr.Error(), Err: rerr}
					}
					preExisting[target.RelPath] = preRead{existed: true, content: text}
				} else if errors.Is(lerr, os.ErrNotExist) {
					preExisting[target.RelPath] = preRead{existed: false}
				} else {
					return &config.ConfigError{Msg: lerr.Error(), Err: lerr}
				}
			}
			return nil
		}(); err != nil {
			return nil, err
		}
	}

	if !opts.DryRun && len(bfBytes) > 0 {
		if err := fsutil.WriteFileAtomicInRoot(root, config.ConfigFilename, bfBytes, 0); err != nil {
			return nil, &config.ConfigError{Msg: err.Error(), Err: err}
		}
	}

	for _, target := range targets {
		pre := preExisting[target.RelPath]
		desired, err := templates.RenderTargetContent(target, pre.content, cfg)
		if err != nil {
			var markerErr *markers.MarkerError
			if errors.As(err, &markerErr) {
				report.Errors = append(report.Errors, markerErr.Error())
				byteLen := 0
				if pre.existed {
					byteLen = len(pre.content)
				}
				report.Results = append(report.Results, FileSyncResult{
					RelPath:   target.RelPath,
					Status:    "error",
					BytesSize: byteLen,
					MaxBytes:  target.MaxBytes,
				})
				continue
			}
			return nil, err
		}

		byteLen := len(desired)
		if target.MaxBytes > 0 && byteLen > target.MaxBytes {
			report.Errors = append(report.Errors, fmt.Sprintf(
				"%s: %s bytes exceeds max rule size of %s bytes",
				target.RelPath,
				formatIntWithCommas(byteLen),
				formatIntWithCommas(target.MaxBytes),
			))
			report.Results = append(report.Results, FileSyncResult{
				RelPath:   target.RelPath,
				Status:    "error",
				BytesSize: byteLen,
				MaxBytes:  target.MaxBytes,
			})
			continue
		}

		if pre.existed && pre.content == desired {
			report.Results = append(report.Results, FileSyncResult{
				RelPath:   target.RelPath,
				Status:    "unchanged",
				BytesSize: byteLen,
				MaxBytes:  target.MaxBytes,
			})
			continue
		}

		if opts.Check {
			report.Results = append(report.Results, FileSyncResult{
				RelPath:   target.RelPath,
				Status:    "drift",
				BytesSize: byteLen,
				MaxBytes:  target.MaxBytes,
			})
			continue
		}

		status := "created"
		if pre.existed {
			status = "updated"
		}
		if !opts.DryRun {
			if !rootExists {
				if err := os.MkdirAll(root, 0o755); err != nil {
					return nil, &config.ConfigError{Msg: err.Error(), Err: err}
				}
				rootExists = true
			}
			if err := fsutil.WriteFileAtomicInRoot(root, target.RelPath, []byte(desired), 0); err != nil {
				return nil, &config.ConfigError{Msg: err.Error(), Err: err}
			}
		}
		report.Results = append(report.Results, FileSyncResult{
			RelPath:   target.RelPath,
			Status:    status,
			BytesSize: byteLen,
			MaxBytes:  target.MaxBytes,
		})
	}

	return report, nil
}

// CheckSyncDrift checks whether managed instruction files in repoRoot are out of
// sync with cfg (in Project Mode) and returns `(driftedRelPaths, warningMessages)`
// matching `stewardkit config` v0.9.0 parity.
func CheckSyncDrift(ctx context.Context, repoRoot string, cfg *config.Config) ([]string, []string) {
	if cfg == nil || cfg.Mode != config.ModeProject {
		return nil, nil
	}
	report, err := SyncRepo(ctx, repoRoot, SyncOptions{
		Check:  true,
		Config: cfg,
	})
	if err != nil {
		return nil, []string{
			fmt.Sprintf("unable to check managed instruction sync (%v) — run `stewardkit sync --check`", err),
		}
	}

	var drifted []string
	for _, res := range report.Results {
		if res.Status == "drift" {
			drifted = append(drifted, res.RelPath)
		}
	}
	var syncWarnings []string
	if len(drifted) > 0 {
		syncWarnings = append(syncWarnings, fmt.Sprintf(
			"managed instruction file(s) out of sync (%s) — run `stewardkit sync`",
			strings.Join(drifted, ", "),
		))
	}
	for _, e := range report.Errors {
		syncWarnings = append(syncWarnings, fmt.Sprintf("managed instruction sync error: %s", e))
	}
	return drifted, syncWarnings
}

// UninstallRepo removes stewardkit managed blocks from repository harness files
// (and optionally `.stewardkit.toml`), preserving unmanaged user content and
// refusing symlinks/junctions.
func UninstallRepo(ctx context.Context, repoRoot string, opts UninstallRepoOptions) ([]SyncAction, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	root, err := resolveRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}
	exists, err := dirExists(root)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, &config.ConfigError{Msg: fmt.Sprintf("repository directory does not exist: %s", root)}
	}

	var cfg *config.Config
	cfgCandidate := filepath.Join(root, config.ConfigFilename)
	if _, lerr := os.Lstat(cfgCandidate); lerr == nil {
		loaded, err := config.Load(ctx, root, config.LoadOptions{
			DisableLocal: true,
			DisableUser:  true,
		})
		if err != nil {
			return nil, err
		}
		cfg = loaded
	} else {
		def, err := config.DefaultConfigForProfile("standard")
		if err != nil {
			return nil, err
		}
		cfg = def
	}

	targets := harnesses.RepoManagedTargets(cfg)

	for _, target := range targets {
		if _, err := fsutil.EnsureContained(root, target.RelPath); err != nil {
			return nil, &config.ConfigError{Msg: err.Error(), Err: err}
		}
	}
	if opts.RemoveConfig {
		if _, err := fsutil.EnsureContained(root, config.ConfigFilename); err != nil {
			return nil, &config.ConfigError{Msg: err.Error(), Err: err}
		}
	}

	type plannedOp struct {
		action  SyncAction
		op      string // "skip", "delete", "write"
		absPath string
		relPath string
		data    []byte
	}

	planned := make([]plannedOp, 0, len(targets)+1)

	for _, target := range targets {
		absPath, err := fsutil.EnsureContained(root, target.RelPath)
		if err != nil {
			return nil, &config.ConfigError{Msg: err.Error(), Err: err}
		}
		info, lerr := os.Lstat(absPath)
		if errors.Is(lerr, os.ErrNotExist) {
			planned = append(planned, plannedOp{
				action: SyncAction{RelPath: target.RelPath, Action: "skip", ByteSize: 0},
				op:     "skip",
			})
			continue
		}
		if lerr != nil {
			return nil, &config.ConfigError{Msg: lerr.Error(), Err: lerr}
		}
		if !info.Mode().IsRegular() {
			return nil, &config.ConfigError{Msg: fmt.Sprintf("managed target path is not a regular file: %s", absPath)}
		}

		existing, err := fsutil.ReadRegularUTF8InRoot(root, target.RelPath, MaxManagedFileBytes)
		if err != nil {
			return nil, &config.ConfigError{Msg: err.Error(), Err: err}
		}
		remaining, removed, err := markers.RemoveManagedBlock(existing, target.RelPath)
		if err != nil {
			return nil, err
		}
		if !removed {
			planned = append(planned, plannedOp{
				action: SyncAction{RelPath: target.RelPath, Action: "skip", ByteSize: len(existing)},
				op:     "skip",
			})
			continue
		}

		if target.Kind == harnesses.TargetKindCopilotInstructions && remaining != "" && isFrontmatterOnly(remaining) {
			remaining = ""
		}

		if remaining == "" {
			planned = append(planned, plannedOp{
				action:  SyncAction{RelPath: target.RelPath, Action: "removed", ByteSize: 0},
				op:      "delete",
				absPath: absPath,
				relPath: target.RelPath,
			})
		} else {
			data := []byte(remaining)
			planned = append(planned, plannedOp{
				action:  SyncAction{RelPath: target.RelPath, Action: "updated", ByteSize: len(data)},
				op:      "write",
				absPath: absPath,
				relPath: target.RelPath,
				data:    data,
			})
		}
	}

	if opts.RemoveConfig {
		cfgAbs, err := fsutil.EnsureContained(root, config.ConfigFilename)
		if err != nil {
			return nil, &config.ConfigError{Msg: err.Error(), Err: err}
		}
		info, lerr := os.Lstat(cfgAbs)
		if lerr == nil {
			if !info.Mode().IsRegular() {
				return nil, &config.ConfigError{Msg: fmt.Sprintf("config path is not a regular file: %s", cfgAbs)}
			}
			planned = append(planned, plannedOp{
				action:  SyncAction{RelPath: config.ConfigFilename, Action: "removed", ByteSize: 0},
				op:      "delete",
				absPath: cfgAbs,
				relPath: config.ConfigFilename,
			})
		} else if errors.Is(lerr, os.ErrNotExist) {
			planned = append(planned, plannedOp{
				action: SyncAction{RelPath: config.ConfigFilename, Action: "skip", ByteSize: 0},
				op:     "skip",
			})
		} else {
			return nil, &config.ConfigError{Msg: lerr.Error(), Err: lerr}
		}
	}

	if !opts.DryRun {
		rootHandle, err := os.OpenRoot(root)
		if err != nil {
			return nil, &config.ConfigError{Msg: err.Error(), Err: err}
		}
		defer rootHandle.Close()
		for _, item := range planned {
			switch item.op {
			case "delete":
				if err := rootHandle.Remove(item.relPath); err != nil {
					return nil, &config.ConfigError{Msg: err.Error(), Err: err}
				}
			case "write":
				if err := fsutil.WriteFileAtomicInRoot(root, item.relPath, item.data, 0); err != nil {
					return nil, &config.ConfigError{Msg: err.Error(), Err: err}
				}
			}
		}
	}

	actions := make([]SyncAction, len(planned))
	for i, item := range planned {
		actions[i] = item.action
	}
	return actions, nil
}
