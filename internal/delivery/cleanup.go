package delivery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

var (
	repoCleanupExact = map[string]bool{
		".pytest_cache": true,
		"coverage.out":  true,
		"cover.out":     true,
	}
	repoCleanupPrefixes = []string{
		"pytest-of-",
		"tmp_pytest",
		".stewardkit-tmp",
		".stewardkit-handoff-",
	}
	scratchCleanupPrefixes = []string{
		"pytest",
		"sk_",
		"xdg_",
		".stewardkit-handoff-",
	}
	scratchCleanupMDPrefixes = []string{
		"handoff_",
		"sweep_",
		"precommit_",
		"brief_",
		"triage_",
		"pr-body-",
	}
)

// CleanupOptions configures RunCleanup execution.
type CleanupOptions struct {
	// ScratchDir optionally points to an external scratch directory whose
	// allowlisted ephemeral artifacts should also be cleaned.
	ScratchDir *string

	// DryRun previews matched artifacts ("would_remove") without deleting anything.
	DryRun bool

	// HomeDir optionally overrides the user home directory for config and safety checks.
	HomeDir string

	// Env optionally overrides environment variables for config resolution.
	Env map[string]string

	// Platform optionally overrides platform detection for config resolution.
	Platform string
}

// CleanupItem describes one ephemeral artifact evaluated, removed, or safely skipped
// by RunCleanup.
type CleanupItem struct {
	Path   string `json:"path"`
	Scope  string `json:"scope"`  // "repo" | "scratch"
	Kind   string `json:"kind"`   // "dir" | "file" | "symlink" | "other"
	Action string `json:"action"` // "removed" | "would_remove" | "skipped"
	Detail string `json:"detail"`
}

// MarshalJSON applies defense-in-depth secret redaction and SetEscapeHTML(false).
func (i CleanupItem) MarshalJSON() ([]byte, error) {
	type alias CleanupItem
	out := alias{
		Path:   prescreens.RedactSecretsInText(i.Path),
		Scope:  prescreens.RedactSecretsInText(i.Scope),
		Kind:   prescreens.RedactSecretsInText(i.Kind),
		Action: prescreens.RedactSecretsInText(i.Action),
		Detail: prescreens.RedactSecretsInText(i.Detail),
	}
	return prescreens.MarshalJSONNoEscape(out)
}

// CleanupReport is the structured report returned by RunCleanup.
// Items is guaranteed non-nil so JSON serialization emits `[]`, never `null`.
type CleanupReport struct {
	OK           bool          `json:"ok"`
	RepoRoot     string        `json:"repo"`
	ScratchDir   *string       `json:"scratch_dir"`
	DryRun       bool          `json:"dry_run"`
	RemovedCount int           `json:"removed_count"`
	SkippedCount int           `json:"skipped_count"`
	Items        []CleanupItem `json:"items"`
}

// CleanupJSONPayload is the canonical JSON payload emitted by `stewardkit cleanup --json`.
type CleanupJSONPayload struct {
	OK           bool          `json:"ok"`
	Repo         string        `json:"repo"`
	ScratchDir   *string       `json:"scratch_dir"`
	DryRun       bool          `json:"dry_run"`
	RemovedCount int           `json:"removed_count"`
	SkippedCount int           `json:"skipped_count"`
	Items        []CleanupItem `json:"items"`
}

type cleanupJSONPayloadAlias CleanupJSONPayload

func (p CleanupJSONPayload) redactedCopy() CleanupJSONPayload {
	items := make([]CleanupItem, len(p.Items))
	for i, item := range p.Items {
		item.Path = prescreens.RedactSecretsInText(item.Path)
		item.Scope = prescreens.RedactSecretsInText(item.Scope)
		item.Kind = prescreens.RedactSecretsInText(item.Kind)
		item.Action = prescreens.RedactSecretsInText(item.Action)
		item.Detail = prescreens.RedactSecretsInText(item.Detail)
		items[i] = item
	}
	return CleanupJSONPayload{
		OK:           p.OK,
		Repo:         prescreens.RedactSecretsInText(p.Repo),
		ScratchDir:   prescreens.RedactStringPtr(p.ScratchDir),
		DryRun:       p.DryRun,
		RemovedCount: p.RemovedCount,
		SkippedCount: p.SkippedCount,
		Items:        items,
	}
}

// MarshalJSON guarantees non-nil Items serialization, defense-in-depth secret
// redaction, and SetEscapeHTML(false).
func (p CleanupJSONPayload) MarshalJSON() ([]byte, error) {
	return prescreens.MarshalJSONNoEscape(cleanupJSONPayloadAlias(p.redactedCopy()))
}

// ToJSONPayload converts CleanupReport into its canonical JSON payload with
// a guaranteed non-nil Items slice and defense-in-depth secret redaction.
func (r *CleanupReport) ToJSONPayload() CleanupJSONPayload {
	if r == nil {
		return CleanupJSONPayload{}.redactedCopy()
	}
	return CleanupJSONPayload{
		OK:           r.OK,
		Repo:         r.RepoRoot,
		ScratchDir:   r.ScratchDir,
		DryRun:       r.DryRun,
		RemovedCount: r.RemovedCount,
		SkippedCount: r.SkippedCount,
		Items:        r.Items,
	}.redactedCopy()
}

// MarshalJSON delegates to ToJSONPayload with SetEscapeHTML(false) via an alias
// type so direct json.Marshal callers get guaranteed non-nil slices and single-pass
// secret redaction without double-redacting.
func (r CleanupReport) MarshalJSON() ([]byte, error) {
	return prescreens.MarshalJSONNoEscape(cleanupJSONPayloadAlias(r.ToJSONPayload()))
}

// ToDict returns a JSON-compatible map matching Python `cleanup --json` 1:1.
func (r *CleanupReport) ToDict() map[string]any {
	p := r.ToJSONPayload()
	itemsOut := make([]map[string]any, 0, len(p.Items))
	for _, item := range p.Items {
		itemsOut = append(itemsOut, map[string]any{
			"path":   item.Path,
			"scope":  item.Scope,
			"kind":   item.Kind,
			"action": item.Action,
			"detail": item.Detail,
		})
	}
	var scratchVal any
	if p.ScratchDir != nil {
		scratchVal = *p.ScratchDir
	}
	return map[string]any{
		"ok":            p.OK,
		"repo":          p.Repo,
		"scratch_dir":   scratchVal,
		"dry_run":       p.DryRun,
		"removed_count": p.RemovedCount,
		"skipped_count": p.SkippedCount,
		"items":         itemsOut,
	}
}

func matchesRepoCleanupName(name string) bool {
	if repoCleanupExact[name] {
		return true
	}
	for _, prefix := range repoCleanupPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// matchesScratchCleanupName matches allowlisted scratch ephemeral artifacts
// case-sensitively in O(1) time without regex backtracking.
func matchesScratchCleanupName(name string) bool {
	if name == "coverage.out" || name == "cover.out" {
		return true
	}
	for _, prefix := range scratchCleanupPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	if !strings.HasSuffix(name, ".md") {
		return false
	}
	for _, prefix := range scratchCleanupMDPrefixes {
		if strings.HasPrefix(name, prefix) && len(name) >= len(prefix)+len(".md") {
			return true
		}
	}
	return strings.HasPrefix(name, "pr") && strings.HasSuffix(name, "_body.md") && len(name) >= len("pr_body.md")
}

func hasRawDotDotSegment(raw string) bool {
	start := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '/' || raw[i] == '\\' {
			if raw[start:i] == ".." {
				return true
			}
			start = i + 1
		}
	}
	return raw[start:] == ".."
}

func normPathForCompare(p string) string {
	clean := filepath.Clean(p)
	if runtime.GOOS == "windows" {
		return strings.ToLower(clean)
	}
	return clean
}

func unsafeExactScratchRoots() map[string]bool {
	var candidates []string
	if tmp := os.TempDir(); tmp != "" {
		candidates = append(candidates, tmp)
	}

	if runtime.GOOS == "windows" {
		for _, envVar := range []string{"WINDIR", "SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"} {
			if val := os.Getenv(envVar); val != "" {
				candidates = append(candidates, val)
			}
		}
	} else {
		candidates = append(candidates,
			"/tmp",
			"/private/tmp",
			"/var/tmp",
			"/private/var/tmp",
			"/etc",
			"/usr",
			"/var",
			"/private",
			"/bin",
			"/sbin",
			"/opt",
			"/System",
			"/Library",
			"/Applications",
		)
	}

	resolved := make(map[string]bool, len(candidates)*2)
	for _, cand := range candidates {
		resolved[normPathForCompare(cand)] = true
		if r, err := fsutil.ResolvePathStrictCycles(cand); err == nil {
			resolved[normPathForCompare(r)] = true
		}
	}
	return resolved
}

func resolveAmbientHomeBestEffort() string {
	rawHome, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(rawHome) == "" {
		return ""
	}
	resolved, err := fsutil.ResolvePathStrictCycles(rawHome)
	if err != nil {
		return ""
	}
	return resolved
}

func expandScratchPath(rawScratchArg, effectiveHome string, hasExplicitHome bool) (string, error) {
	if hasExplicitHome {
		if rawScratchArg == "~" {
			return effectiveHome, nil
		}
		if strings.HasPrefix(rawScratchArg, "~/") || strings.HasPrefix(rawScratchArg, `~\`) {
			return fsutil.JoinPreservingRaw(effectiveHome, rawScratchArg[2:]), nil
		}
		return rawScratchArg, nil
	}
	return config.ExpandUser(rawScratchArg)
}

func isUnsafeScratchRoot(resolvedScratch, home, ambientHome, root string) bool {
	if filepath.Dir(resolvedScratch) == resolvedScratch {
		return true
	}
	if fsutil.IsWithinRoot(resolvedScratch, home) || fsutil.IsWithinRoot(resolvedScratch, root) {
		return true
	}
	if ambientHome != "" && fsutil.IsWithinRoot(resolvedScratch, ambientHome) {
		return true
	}
	return unsafeExactScratchRoots()[normPathForCompare(resolvedScratch)]
}

func resolveValidatedScratchDir(rawScratchArg, home, ambientHome, root string, hasExplicitHome bool) (string, error) {
	if strings.TrimSpace(rawScratchArg) == "" {
		return "", &DeliveryError{Msg: "scratch directory path must be non-empty"}
	}
	rawScratch, expErr := expandScratchPath(rawScratchArg, home, hasExplicitHome)
	if expErr != nil {
		return "", &DeliveryError{
			Msg: fmt.Sprintf("unable to resolve scratch directory %s: %v", prescreens.RedactSecretsInText(rawScratchArg), expErr),
			Err: expErr,
		}
	}
	if hasRawDotDotSegment(rawScratch) {
		return "", &DeliveryError{
			Msg: fmt.Sprintf("refusing to clean scratch directory with parent traversal '..': %s", prescreens.RedactSecretsInText(rawScratch)),
		}
	}
	validatedScratch, valErr := fsutil.ValidateDirPathNoSymlinkLeaf(rawScratch)
	if valErr != nil {
		if errors.Is(valErr, fsutil.ErrSymlinkOrJunction) {
			return "", &DeliveryError{
				Msg: fmt.Sprintf("refusing to clean symlink or junction scratch directory: %s", prescreens.RedactSecretsInText(rawScratch)),
				Err: valErr,
			}
		}
		return "", &DeliveryError{
			Msg: fmt.Sprintf("unable to inspect scratch directory %s: %v", prescreens.RedactSecretsInText(rawScratch), valErr),
			Err: valErr,
		}
	}
	rs, rerr := resolveExistingDeliveryDir(validatedScratch, rawScratch, "scratch", "inspect")
	if rerr != nil {
		return "", rerr
	}
	if isUnsafeScratchRoot(rs, home, ambientHome, root) {
		return "", &DeliveryError{
			Msg: fmt.Sprintf("refusing to clean unsafe scratch root: %s", prescreens.RedactSecretsInText(rs)),
		}
	}
	return rs, nil
}

type pendingSubdir struct {
	name  string
	linfo os.FileInfo
}

type rmtreeFrame struct {
	parentRoot *os.Root
	dirName    string
	curRoot    *os.Root
	pending    []pendingSubdir
	listed     bool
}

// safeRemoveDirInRoot iteratively removes directory `name` inside `containerRoot`
// bottom-up using Go 1.24 os.Root handles, verifying directory identity via
// Lstat + OpenRoot + os.SameFile at every level and unlinking nested symlinks
// or Windows NTFS junctions without ever descending into their targets.
func safeRemoveDirInRoot(containerRoot *os.Root, name string, expectedLinfo os.FileInfo) error {
	rootSub, err := containerRoot.OpenRoot(name)
	if err != nil {
		return &DeliveryError{
			Msg: fmt.Sprintf("unable to open directory for removal %s: %v", name, err),
			Err: err,
		}
	}

	rootStat, statErr := rootSub.Stat(".")
	if statErr != nil {
		_ = rootSub.Close()
		return &DeliveryError{
			Msg: fmt.Sprintf("unable to stat directory for removal %s: %v", name, statErr),
			Err: statErr,
		}
	}
	if !rootStat.IsDir() || !os.SameFile(expectedLinfo, rootStat) {
		_ = rootSub.Close()
		return &DeliveryError{
			Msg: fmt.Sprintf("refusing to delete symlink or swapped directory: %s", name),
		}
	}

	stack := []*rmtreeFrame{{
		parentRoot: containerRoot,
		dirName:    name,
		curRoot:    rootSub,
	}}
	defer func() {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i] != nil && stack[i].curRoot != nil {
				_ = stack[i].curRoot.Close()
				stack[i].curRoot = nil
			}
		}
	}()

	for len(stack) > 0 {
		frame := stack[len(stack)-1]
		if !frame.listed {
			dirFile, openErr := frame.curRoot.Open(".")
			if openErr != nil {
				return &DeliveryError{
					Msg: fmt.Sprintf("unable to list directory %s: %v", frame.dirName, openErr),
					Err: openErr,
				}
			}
			entries, readErr := dirFile.ReadDir(-1)
			closeErr := dirFile.Close()
			if readErr != nil {
				return &DeliveryError{
					Msg: fmt.Sprintf("unable to read directory %s: %v", frame.dirName, readErr),
					Err: readErr,
				}
			}
			if closeErr != nil {
				return &DeliveryError{
					Msg: fmt.Sprintf("unable to close directory handle %s: %v", frame.dirName, closeErr),
					Err: closeErr,
				}
			}

			sort.Slice(entries, func(i, j int) bool {
				return entries[i].Name() < entries[j].Name()
			})

			var subdirs []pendingSubdir
			for _, ent := range entries {
				cname := ent.Name()
				childInfo, lerr := frame.curRoot.Lstat(cname)
				if lerr != nil {
					if errors.Is(lerr, os.ErrNotExist) {
						continue
					}
					return &DeliveryError{
						Msg: fmt.Sprintf("unable to inspect %s: %v", cname, lerr),
						Err: lerr,
					}
				}
				if fsutil.IsInfoSymlinkOrJunction(childInfo) {
					// Never descend into symlinks or Windows NTFS junctions; remove only the link.
					if rerr := frame.curRoot.Remove(cname); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
						return &DeliveryError{
							Msg: fmt.Sprintf("unable to unlink symlink/junction %s: %v", cname, rerr),
							Err: rerr,
						}
					}
					continue
				}
				if childInfo.IsDir() {
					subdirs = append(subdirs, pendingSubdir{name: cname, linfo: childInfo})
				} else {
					if rerr := frame.curRoot.Remove(cname); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
						return &DeliveryError{
							Msg: fmt.Sprintf("unable to remove %s: %v", cname, rerr),
							Err: rerr,
						}
					}
				}
			}

			// Reverse so stack pop visits subdirectories in deterministic alphabetical order.
			for i, j := 0, len(subdirs)-1; i < j; i, j = i+1, j-1 {
				subdirs[i], subdirs[j] = subdirs[j], subdirs[i]
			}
			frame.pending = subdirs
			frame.listed = true
		}

		if len(frame.pending) > 0 {
			next := frame.pending[len(frame.pending)-1]
			frame.pending = frame.pending[:len(frame.pending)-1]

			subRoot, openErr := frame.curRoot.OpenRoot(next.name)
			if openErr != nil {
				return &DeliveryError{
					Msg: fmt.Sprintf("unable to open subdirectory %s: %v", next.name, openErr),
					Err: openErr,
				}
			}

			subInfo, serr := subRoot.Stat(".")
			if serr != nil {
				_ = subRoot.Close()
				return &DeliveryError{
					Msg: fmt.Sprintf("unable to stat subdirectory %s: %v", next.name, serr),
					Err: serr,
				}
			}
			if !subInfo.IsDir() || !os.SameFile(next.linfo, subInfo) {
				_ = subRoot.Close()
				return &DeliveryError{
					Msg: fmt.Sprintf("refusing to delete symlink or swapped directory: %s", next.name),
				}
			}
			stack = append(stack, &rmtreeFrame{
				parentRoot: frame.curRoot,
				dirName:    next.name,
				curRoot:    subRoot,
			})
			continue
		}

		stack[len(stack)-1] = nil
		stack = stack[:len(stack)-1]
		// Close curRoot handle BEFORE removing the directory (required on Windows).
		if cerr := frame.curRoot.Close(); cerr != nil {
			return &DeliveryError{
				Msg: fmt.Sprintf("unable to close directory handle %s: %v", frame.dirName, cerr),
				Err: cerr,
			}
		}
		if rerr := frame.parentRoot.Remove(frame.dirName); rerr != nil {
			return &DeliveryError{
				Msg: fmt.Sprintf("unable to remove directory %s: %v", frame.dirName, rerr),
				Err: rerr,
			}
		}
	}

	return nil
}

func evaluateAndCleanEntry(entry, container string, containerRoot **os.Root, scope string, dryRun bool) (CleanupItem, error) {
	isLink, linkErr := fsutil.IsSymlinkOrJunction(entry)
	if linkErr != nil {
		return CleanupItem{
			Path:   entry,
			Scope:  scope,
			Kind:   "other",
			Action: "skipped",
			Detail: fmt.Sprintf("unable to inspect entry: %v", linkErr),
		}, nil
	}
	if isLink {
		return CleanupItem{
			Path:   entry,
			Scope:  scope,
			Kind:   "symlink",
			Action: "skipped",
			Detail: "symlink/junction refused",
		}, nil
	}

	contained, cerr := fsutil.EnsureContained(container, entry)
	if cerr != nil {
		return CleanupItem{
			Path:   entry,
			Scope:  scope,
			Kind:   "other",
			Action: "skipped",
			Detail: fmt.Sprintf("containment check failed: %v", cerr),
		}, nil
	}

	if *containerRoot == nil {
		opened, openErr := os.OpenRoot(container)
		if openErr != nil {
			return CleanupItem{}, &DeliveryError{
				Msg: fmt.Sprintf("unable to open cleanup directory %s: %v", container, openErr),
				Err: openErr,
			}
		}
		*containerRoot = opened
	}
	rootHandle := *containerRoot

	name := filepath.Base(contained)
	linfo, lerr := rootHandle.Lstat(name)
	if lerr != nil {
		return CleanupItem{
			Path:   contained,
			Scope:  scope,
			Kind:   "other",
			Action: "skipped",
			Detail: fmt.Sprintf("unable to stat entry: %v", lerr),
		}, nil
	}
	if fsutil.IsInfoSymlinkOrJunction(linfo) {
		return CleanupItem{
			Path:   contained,
			Scope:  scope,
			Kind:   "symlink",
			Action: "skipped",
			Detail: "symlink/junction refused",
		}, nil
	}

	var kind string
	switch {
	case linfo.IsDir():
		kind = "dir"
	case linfo.Mode().IsRegular():
		kind = "file"
	default:
		return CleanupItem{
			Path:   contained,
			Scope:  scope,
			Kind:   "other",
			Action: "skipped",
			Detail: "non-regular entry refused",
		}, nil
	}

	if dryRun {
		return CleanupItem{
			Path:   contained,
			Scope:  scope,
			Kind:   kind,
			Action: "would_remove",
			Detail: "matched allowlist (dry-run)",
		}, nil
	}

	if kind == "dir" {
		if rmErr := safeRemoveDirInRoot(rootHandle, name, linfo); rmErr != nil {
			return CleanupItem{}, rmErr
		}
	} else {
		if rmErr := rootHandle.Remove(name); rmErr != nil {
			return CleanupItem{}, &DeliveryError{
				Msg: fmt.Sprintf("unable to remove file %s: %v", contained, rmErr),
				Err: rmErr,
			}
		}
	}

	return CleanupItem{
		Path:   contained,
		Scope:  scope,
		Kind:   kind,
		Action: "removed",
		Detail: "removed ephemeral artifact",
	}, nil
}

func cleanCleanupScope(container, scope, label string, matchName func(string) bool, dryRun bool) ([]CleanupItem, error) {
	entries, err := os.ReadDir(container)
	if err != nil {
		return nil, &DeliveryError{
			Msg: fmt.Sprintf("unable to list %s directory %s: %v", label, container, err),
			Err: err,
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	var (
		items         []CleanupItem
		containerRoot *os.Root
	)
	defer func() {
		if containerRoot != nil {
			_ = containerRoot.Close()
		}
	}()

	for _, ent := range entries {
		if !matchName(ent.Name()) {
			continue
		}
		item, cerr := evaluateAndCleanEntry(filepath.Join(container, ent.Name()), container, &containerRoot, scope, dryRun)
		if cerr != nil {
			return nil, cerr
		}
		items = append(items, item)
	}
	return items, nil
}

// RunCleanup safely removes allowlisted ephemeral pytest/stewardkit artifacts
// from repoRoot (and an optional validated external ScratchDir) without ever
// following symlinks or Windows NTFS junctions.
func RunCleanup(ctx context.Context, repoRoot string, opts CleanupOptions) (*CleanupReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	root, err := resolveDeliveryRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	resolvedHome, err := resolveDeliveryHomeDir(opts.HomeDir)
	if err != nil {
		return nil, err
	}

	resolvedCfg, err := config.ResolveWithSources(ctx, root, config.LoadOptions{
		HomeDir:  resolvedHome,
		Env:      opts.Env,
		Platform: opts.Platform,
	})
	if err != nil {
		return nil, err
	}
	if resolvedCfg.Config.Mode == config.ModeExcluded {
		return nil, &DeliveryError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}

	ambientHome := resolveAmbientHomeBestEffort()
	home := resolvedHome
	hasExplicitHome := strings.TrimSpace(opts.HomeDir) != ""
	if home == "" {
		rawHome, herr := os.UserHomeDir()
		if herr != nil {
			return nil, &DeliveryError{
				Msg: fmt.Sprintf("unable to resolve home directory: %v", herr),
				Err: herr,
			}
		}
		home, herr = fsutil.ResolvePathStrictCycles(rawHome)
		if herr != nil {
			return nil, &DeliveryError{
				Msg: fmt.Sprintf("unable to resolve home directory: %v", herr),
				Err: herr,
			}
		}
	}

	var resolvedScratch *string
	if opts.ScratchDir != nil {
		rs, serr := resolveValidatedScratchDir(*opts.ScratchDir, home, ambientHome, root, hasExplicitHome)
		if serr != nil {
			return nil, serr
		}
		resolvedScratch = &rs
	}

	items := []CleanupItem{}

	repoItems, err := cleanCleanupScope(root, "repo", "repository", matchesRepoCleanupName, opts.DryRun)
	if err != nil {
		return nil, err
	}
	items = append(items, repoItems...)

	if resolvedScratch != nil {
		scratchItems, serr := cleanCleanupScope(*resolvedScratch, "scratch", "scratch", matchesScratchCleanupName, opts.DryRun)
		if serr != nil {
			return nil, serr
		}
		items = append(items, scratchItems...)
	}

	removedCount := 0
	skippedCount := 0
	for _, item := range items {
		switch item.Action {
		case "removed":
			removedCount++
		case "skipped":
			skippedCount++
		}
	}

	return &CleanupReport{
		OK:           true,
		RepoRoot:     root,
		ScratchDir:   resolvedScratch,
		DryRun:       opts.DryRun,
		RemovedCount: removedCount,
		SkippedCount: skippedCount,
		Items:        items,
	}, nil
}
