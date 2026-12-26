package sweepprep

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/mdutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/simplify"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

func runSimplifyAnalysis(
	repoRoot string,
	scopeKind string,
	scopePaths []string,
	cfg *config.Config,
	caseInsensitive bool,
) (*simplify.SimplifyReport, error) {
	rep, _, err := runSimplifyAnalysisWithDiffPrescreen(repoRoot, scopeKind, scopePaths, cfg, caseInsensitive, nil)
	return rep, err
}

func runSimplifyAnalysisWithDiffPrescreen(
	repoRoot string,
	scopeKind string,
	scopePaths []string,
	cfg *config.Config,
	caseInsensitive bool,
	diffOpts *prescreens.DiffDedupFusionOptions,
) (*simplify.SimplifyReport, []prescreens.PrescreenFinding, error) {
	rep, diffFindings, err := simplify.AnalyzeWithDiffPrescreen(repoRoot, simplify.Options{
		ScopeKind:       scopeKind,
		ScopePaths:      scopePaths,
		MinLines:        cfg.Simplify.MinLines,
		TestMinLines:    cfg.Simplify.TestMinLines,
		MinTokens:       cfg.Simplify.MinTokens,
		IgnoreGlobs:     cfg.Simplify.IgnoreGlobs,
		ExemptPatterns:  cfg.Bar.ExemptReviewFiles,
		CaseInsensitive: caseInsensitive,
	}, diffOpts)
	if err != nil {
		return nil, nil, &SweepPrepError{Msg: err.Error(), Err: err}
	}
	return rep, diffFindings, nil
}

func collectSimplifyTriggers(rep *simplify.SimplifyReport, prescreenFindings []prescreens.PrescreenFinding) ([]string, []string) {
	triggers := make([]string, 0)
	seenFiles := make(map[string]bool)
	addFile := func(p string) {
		if p != "" && !seenFiles[p] {
			seenFiles[p] = true
		}
	}

	if rep != nil {
		if n := len(rep.CloneClusters); n > 0 {
			triggers = append(triggers, fmt.Sprintf("clone_clusters (%d)", n))
			for _, cl := range rep.CloneClusters {
				for _, occ := range cl.Occurrences {
					addFile(occ.Path)
				}
			}
		}
		if n := len(rep.ComplexityHotspots); n > 0 {
			triggers = append(triggers, fmt.Sprintf("complexity_hotspots (%d)", n))
			for _, h := range rep.ComplexityHotspots {
				addFile(h.Path)
			}
		}
		if n := len(rep.UnusedHelperCandidates); n > 0 {
			triggers = append(triggers, fmt.Sprintf("unused_helpers (%d)", n))
			for _, u := range rep.UnusedHelperCandidates {
				addFile(u.Path)
			}
		}
		if n := len(rep.RedundancyPatterns); n > 0 {
			triggers = append(triggers, fmt.Sprintf("redundancy_patterns (%d)", n))
			for _, p := range rep.RedundancyPatterns {
				addFile(p.Path)
			}
		}
	}

	dedupCount := 0
	for _, pf := range prescreenFindings {
		if pf.Category == prescreens.CategoryDedup || strings.HasPrefix(pf.RuleID, "dedup_") {
			dedupCount++
			addFile(pf.Path)
		}
	}
	if dedupCount > 0 {
		triggers = append(triggers, fmt.Sprintf("dedup_prescreen (%d)", dedupCount))
	}

	files := make([]string, 0, len(seenFiles))
	for p := range seenFiles {
		files = append(files, p)
	}
	sort.Strings(files)
	return triggers, files
}

func routeSimplifySpecialists(
	paths []string,
	inventory *skills.SkillsInventory,
	root string,
	cfg *config.Config,
	liveCtx *skills.RepoContextPacket,
	baseRef *string,
	skillsHome string,
	cacheDirOverride string,
	now *time.Time,
	cache *skills.RoutingCache,
	filterHarnesses []string,
	coordSignals ...skills.CoordinatorEscalationSignals,
) (*skills.DiffSkillRouting, error) {
	if inventory == nil {
		return nil, nil
	}
	var signals skills.CoordinatorEscalationSignals
	if len(coordSignals) > 0 {
		signals = coordSignals[0]
	}
	includeTriage := cfg.OrchestrationMode != "single-agent" && cfg.Profile != "light"
	routing, err := skills.MatchSimplifySkills(prescreens.RedactStringSlice(paths), inventory, skills.MatchFromPathsOptions{
		IncludeTriage:      includeTriage,
		IncludeCoordinator: cfg.OrchestrationMode != "single-agent" && cfg.Profile != "light",
		CoordinatorSignals: signals,
		Harnesses:          filterHarnesses,
		Limit:              3,
		BaseRef:            baseRef,
		RepoRoot:           root,
		Config:             cfg,
		ContextPacket:      liveCtx,
		CacheDirOverride:   cacheDirOverride,
		Now:                now,
		HomeDir:            skillsHome,
		Cache:              cache,
	})
	if err != nil {
		return nil, err
	}
	return &routing, nil
}

// prepareSimplifyScopeSweep executes `stewardkit sweep-prep --simplify --scope <paths>`.
// It enforces ModeExcluded before touching repo/git, validates every --scope path
// fail-closed inside repoRoot, runs all 4 Tier 2 detectors, routes refactoring/triage
// specialists, and marks OwnerCheckinRequired = true.
func prepareSimplifyScopeSweep(ctx context.Context, repoRoot string, opts SweepOptions) (*SweepPrepReport, error) {
	if opts.TestCmd != nil && !opts.RunTests {
		return nil, &SweepPrepError{Msg: "--test-cmd requires --run-tests"}
	}
	testTimeout := defaultTestTimeoutSec
	if opts.TestTimeout != nil {
		testTimeout = *opts.TestTimeout
	}
	if testTimeout <= 0 {
		return nil, &SweepPrepError{Msg: "test_timeout must be a positive integer"}
	}
	includeSkills := opts.IncludeSkills == nil || *opts.IncludeSkills

	resolvedHome, skillsHome, err := resolveSweepHomeDirs(opts.HomeDir, opts.SkillsHome)
	if err != nil {
		return nil, err
	}

	rootPre, err := resolveSweepRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	cfg, err := loadSweepConfig(ctx, rootPre, resolvedHome)
	if err != nil {
		return nil, err
	}

	filterHarnesses, err := skills.ResolveHarnessFilter(opts.Harnesses, len(opts.Harnesses) > 0, nil)
	if err != nil {
		return nil, &SweepPrepError{Msg: err.Error(), Err: err}
	}

	var validatedBaseRef *string
	if opts.BaseRef != nil {
		vb, berr := validateBaseRef(*opts.BaseRef, "base ref")
		if berr != nil {
			return nil, berr
		}
		validatedBaseRef = &vb
	}
	effectiveBase := cfg.Git.DefaultBranch
	if validatedBaseRef != nil {
		effectiveBase = *validatedBaseRef
	}

	root, gitToplevel, repoSubpath, scope, caseInsensitive, err := resolveRepoAndGitRoot(ctx, rootPre)
	if err != nil {
		return nil, err
	}

	// Fail closed immediately on invalid/nonexistent/escaping --scope paths before running
	// potentially expensive pre-sweep checks or opt-in tests. simplify.Analyze re-validates
	// the same scope paths below right before reading files as intentional TOCTOU
	// defense-in-depth (in case working-tree paths or symlinks change during test execution).
	if _, serr := simplify.ValidateScopePaths(root, opts.ScopePaths); serr != nil {
		return nil, &SweepPrepError{Msg: serr.Error(), Err: serr}
	}

	headRes, headErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	headSHA := strings.TrimSpace(headRes.Stdout)
	if headErr != nil || headSHA == "" {
		return nil, &SweepPrepError{Msg: "HEAD has no commits yet", Err: headErr}
	}
	if !oidHexRE.MatchString(headSHA) {
		return nil, &SweepPrepError{Msg: fmt.Sprintf("unexpected HEAD commit OID: %s", checkbar.PythonReprString(headSHA))}
	}

	baseSHA := ""
	if effectiveBase != "" {
		if bRes, bErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", effectiveBase+"^{commit}"); bErr == nil {
			cand := strings.TrimSpace(bRes.Stdout)
			if oidHexRE.MatchString(cand) {
				baseSHA = cand
			}
		}
	}

	branchRes, branchErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--abbrev-ref", "HEAD")
	branch := "HEAD"
	if branchErr == nil {
		if b := strings.TrimSpace(branchRes.Stdout); b != "" {
			branch = b
		}
	}

	statusOut, statusErr := gitutil.RunPorcelainStatusZ(ctx, gitToplevel, scope, "")
	if statusErr != nil {
		return nil, &SweepPrepError{Msg: statusErr.Error(), Err: statusErr}
	}
	dirtyFiles := gitutil.PorcelainDirtyFiles(gitutil.ParsePorcelainZ(statusOut), repoSubpath, caseInsensitive)
	dirty := len(dirtyFiles) > 0

	var checkList []checks.CheckResult
	if opts.SkipChecks {
		checkList = []checks.CheckResult{}
	} else {
		checkList, err = runPreSweepChecks(
			ctx,
			root,
			cfg,
			branch,
			effectiveBase,
			dirty,
			dirtyFiles,
			opts.AllowProtected,
			opts.AckNonConvergence,
			resolvedHome,
			opts.DiskUsageFn,
			true, // Scoped read-only analysis is valid on any branch (like baseline)
			validatedBaseRef,
		)
		if err != nil {
			return nil, err
		}
	}

	var testResult *TestRunResult
	if opts.RunTests {
		var testCheck checks.CheckResult
		testResult, testCheck, err = runOptInTests(ctx, root, cfg, opts.TestCmd, testTimeout)
		if err != nil {
			return nil, err
		}
		checkList = append(checkList, testCheck)
	}

	ok := !checks.HasFailures(checkList)

	// Intentional second scope validation inside simplify.Analyze provides TOCTOU
	// defense-in-depth after pre-sweep checks / opt-in tests complete.
	simplifyReport, err := runSimplifyAnalysis(root, simplify.ScopePaths, opts.ScopePaths, cfg, caseInsensitive)
	if err != nil {
		return nil, err
	}
	simplifyTriggers, _ := collectSimplifyTriggers(simplifyReport, nil)
	if len(simplifyTriggers) == 0 {
		simplifyTriggers = []string{"explicit --simplify --scope flag"}
	}

	var (
		specialistRouting *skills.DiffSkillRouting
		liveCtx           *skills.RepoContextPacket
	)
	if includeSkills {
		liveCtx, err = skills.InspectRepoContext(ctx, root, cfg, skills.TailorContextOptions{})
		if err != nil {
			return nil, err
		}
		inventory, serr := skills.DiscoverSkills(ctx, skills.DiscoverOptions{
			RepoRoot:       root,
			Harnesses:      filterHarnesses,
			HomeDir:        skillsHome,
			IncludeManaged: false,
		})
		if serr != nil {
			return nil, serr
		}
		routeFiles := simplifyReport.ScannedFiles
		if len(routeFiles) == 0 {
			routeFiles = simplifyReport.ScopePaths
		}
		var baseForBrief *string
		if validatedBaseRef != nil {
			baseForBrief = skills.String(*validatedBaseRef)
		}
		specialistRouting, err = routeSimplifySpecialists(
			routeFiles,
			inventory,
			root,
			cfg,
			liveCtx,
			baseForBrief,
			skillsHome,
			opts.CacheDirOverride,
			opts.Now,
			nil,
			filterHarnesses,
		)
		if err != nil {
			return nil, err
		}
	}

	bundleMarkdown := renderSimplifyScopeBundle(simplifyScopeRenderInput{
		Mode:              cfg.Mode,
		Profile:           cfg.Profile,
		OrchestrationMode: cfg.OrchestrationMode,
		Branch:            branch,
		BaseRef:           effectiveBase,
		BaseSHA:           baseSHA,
		HeadSHA:           headSHA,
		Dirty:             dirty,
		DirtyFiles:        dirtyFiles,
		Checks:            checkList,
		SkipChecks:        opts.SkipChecks,
		LiveRepoContext:   liveCtx,
		SpecialistRouting: specialistRouting,
		TestResult:        testResult,
		SimplifyReport:    simplifyReport,
		ConfigWarnings:    cfg.ConfigWarnings,
	})

	var bundlePath *string
	if opts.OutPath != nil {
		written, werr := writeBundleSafely(*opts.OutPath, root, bundleMarkdown)
		if werr != nil {
			return nil, werr
		}
		bundlePath = &written
	}

	return &SweepPrepReport{
		OK:                      ok,
		Mode:                    cfg.Mode,
		RepoRoot:                root,
		GitToplevel:             gitToplevel,
		Branch:                  branch,
		BaseRef:                 effectiveBase,
		BaseSHA:                 baseSHA,
		HeadSHA:                 headSHA,
		RequiredReviewPasses:    []string{},
		Dirty:                   dirty,
		DirtyFiles:              dirtyFiles,
		Checks:                  checkList,
		ReviewableFiles:         []ChangedFile{},
		ExemptFiles:             []ChangedFile{},
		ZeroChangeExit:          false,
		BundleMarkdown:          bundleMarkdown,
		BundlePath:              bundlePath,
		SecurityAuditEnabled:    cfg.Bar.EffectiveSecurityAuditEnabled() || opts.ForceSecurityAudit,
		SecurityTriggers:        []skills.SecurityTrigger{},
		PerformanceAuditEnabled: cfg.Bar.EffectivePerformanceAuditEnabled() || opts.ForcePerformanceAudit,
		PerformanceTriggers:     []skills.PerformanceTrigger{},
		PerformanceDomains:      []string{},
		VerifierAuditEnabled:    cfg.Bar.EffectiveVerifierAuditEnabled() || opts.ForceVerifierAudit,
		VerifierTriggers:        []skills.VerifierTrigger{},
		ReleaseAuditEnabled:     cfg.Bar.EffectiveReleaseAuditEnabled() || opts.ForceReleaseAudit,
		ReleaseTriggers:         []skills.ReleaseTrigger{},
		InteractionRefs:         []InteractionRef{},
		SpecialistRouting:       specialistRouting,
		LiveRepoContext:         liveCtx,
		TestResult:              testResult,
		PrescreenFindings:       []prescreens.PrescreenFinding{},
		OrchestrationMode:       cfg.OrchestrationMode,
		SimplifyEnabled:         true,
		SimplifyRequired:        true,
		SimplifyTriggers:        simplifyTriggers,
		SimplifyMode:            true,
		SimplifyScope:           simplify.ScopePaths,
		SimplifyScopePaths:      nonNilStrings(simplifyReport.ScopePaths),
		OwnerCheckinRequired:    true,
		SimplifyReport:          simplifyReport,
	}, nil
}

type simplifyScopeRenderInput struct {
	Mode              string
	Profile           string
	OrchestrationMode string
	Branch            string
	BaseRef           string
	BaseSHA           string
	HeadSHA           string
	Dirty             bool
	DirtyFiles        []string
	Checks            []checks.CheckResult
	SkipChecks        bool
	LiveRepoContext   *skills.RepoContextPacket
	SpecialistRouting *skills.DiffSkillRouting
	TestResult        *TestRunResult
	SimplifyReport    *simplify.SimplifyReport
	ConfigWarnings    []string
}

func renderSimplifyScopeBundle(in simplifyScopeRenderInput) string {
	orchMode := defaultOrchMode(in.OrchestrationMode)
	var rep *simplify.SimplifyReport
	if in.SimplifyReport != nil {
		rc := in.SimplifyReport.RedactedCopy()
		rep = &rc
	}
	scopeLabel := "_none_"
	if rep != nil && len(rep.ScopePaths) > 0 {
		scopeLabel = renderInlineCodeList(rep.ScopePaths)
	}

	lines := []string{
		"# Scoped Simplification & Refactoring Bundle",
		"",
		"> Do not attempt to read .git/; review only the scoped file inventory and deterministic simplification candidates below.",
		"",
		fmt.Sprintf("- **Mode:** %s", renderInlineCode(in.Mode)),
		fmt.Sprintf("- **Orchestration Mode:** %s", renderInlineCode(orchMode)),
		"- **Simplify Mode:** yes",
		fmt.Sprintf("- **Simplify Scope:** %s", renderInlineCode(simplify.ScopePaths)),
		fmt.Sprintf("- **Scope Paths:** %s", scopeLabel),
		"- **Owner Plan Check-In Required:** yes",
		fmt.Sprintf("- **Branch:** %s", renderInlineCode(in.Branch)),
		fmt.Sprintf("- **HEAD:** %s", renderInlineCode(in.HeadSHA)),
		fmt.Sprintf("- **Working Tree:** %s", formatWorkingTreeLabel(in.Dirty, in.DirtyFiles)),
		"",
	}

	lines = append(lines, renderOwnerCheckinNotice(simplify.ScopePaths)...)
	lines = append(lines, "", "## Pre-Sweep Verification", "")
	lines = append(lines, renderChecksSection(in.Checks, in.SkipChecks)...)

	lines = append(lines, "", "## Scoped File Inventory", "")
	if rep != nil && len(rep.ScannedFiles) > 0 {
		lines = append(lines,
			fmt.Sprintf("- **Validated Scope Paths:** %s", scopeLabel),
			fmt.Sprintf("- **Scanned Eligible Source Files:** %d (repo-wide scanned for caller analysis: %d)", rep.ScannedFileCount, rep.TotalRepoFilesScanned),
			"",
		)
		for _, rel := range rep.ScannedFiles {
			lines = append(lines, fmt.Sprintf("- %s", renderInlineCode(rel)))
		}
	} else {
		lines = append(lines, "_No eligible source files found in the requested scope._")
	}

	lines = append(lines, "", "## Simplification & Deduplication Candidates", "")
	lines = append(lines, renderSimplifyCandidatesSection(rep)...)

	if in.LiveRepoContext != nil {
		lines = append(lines, "", "## Live Repo-Context Packet", "")
		lines = append(lines, renderLiveRepoContextLines(in.LiveRepoContext)...)
	}

	var advisory []string
	if in.Profile == "light" {
		advisory = []string{renderLightProfileSimplifyAdvisory(orchMode), ""}
	}
	lines = appendSpecialistBindingsBlock(lines, "##", "Recommended Specialist Bindings", in.SpecialistRouting, advisory, in.Profile, true, in.ConfigWarnings)

	if in.TestResult != nil {
		lines = append(lines, "", "## Verification & Test Run", "")
		lines = append(lines, renderTestRunSection(in.TestResult)...)
	}

	lines = append(lines, "", "## Lossless Simplification Guardrails", "")
	lines = append(lines, renderLosslessGuardrailsSection(true)...)
	lines = append(lines, "")
	return strings.Join(lines, "\n")
}

func renderOwnerCheckinNotice(scopeKind string) []string {
	return []string{
		fmt.Sprintf(
			"> **Owner Plan Check-In Required** (%s): Present the ranked simplification plan (selected candidates, target files, and pre/post test proof strategy) to the repository owner and obtain explicit approval **before** applying broad refactoring edits.",
			renderInlineCode("simplify_scope = "+prescreens.RedactSecretsInText(scopeKind)),
		),
	}
}

func renderSimplifyCandidatesSection(raw *simplify.SimplifyReport) []string {
	if raw == nil {
		return []string{"_Simplification analysis not run._"}
	}
	rep := raw.RedactedCopy()
	var lines []string
	lines = append(lines,
		fmt.Sprintf(
			"- **Summary:** %d clone cluster(s) | %d complexity hotspot(s) | %d zero-caller private helper candidate(s) | %d trivial redundancy pattern(s)",
			len(rep.CloneClusters),
			len(rep.ComplexityHotspots),
			len(rep.UnusedHelperCandidates),
			len(rep.RedundancyPatterns),
		),
	)
	if rep.Truncated {
		lines = append(lines, "- **Budget Notice:** _Scan hit file/byte/directory bounds (`truncated = true`); verify any unindexed directories manually._")
	}

	// 1. Ranked Clone Clusters
	lines = append(lines, "", "### Ranked Clone Clusters", "")
	if len(rep.CloneClusters) == 0 {
		lines = append(lines, "_No Type-1/Type-2 clone clusters detected in scope._")
	} else {
		lines = append(lines,
			"| Partition | Type | Lines | Tokens | Occurrences | Locations | Snippet |",
			"| --- | --- | --- | --- | --- | --- | --- |",
		)
		for _, cl := range rep.CloneClusters {
			locs := make([]string, 0, len(cl.Occurrences))
			for _, occ := range cl.Occurrences {
				locs = append(locs, fmt.Sprintf("%s:%d-%d", occ.Path, occ.StartLine, occ.EndLine))
			}
			locCell := renderInlineCodeList(locs)
			lines = append(lines, fmt.Sprintf(
				"| %s | %s | %d | %d | %d | %s | %s |",
				mdutil.EscapeTableCell(renderInlineCode(cl.Partition)),
				mdutil.EscapeTableCell(renderInlineCode(cl.CloneType)),
				cl.LineCount,
				cl.TokenCount,
				len(cl.Occurrences),
				mdutil.EscapeTableCell(locCell),
				mdutil.EscapeTableCell(renderInlineCode(prescreens.RedactSecretsInText(cl.Snippet))),
			))
		}
	}

	// 2. Structural Complexity Hotspots
	lines = append(lines, "", "### Structural Complexity Hotspots", "")
	if len(rep.ComplexityHotspots) == 0 {
		lines = append(lines, "_No functions exceeded complexity thresholds (nesting >= 5, lines >= 80, or branches >= 12)._")
	} else {
		lines = append(lines,
			"| Location | Symbol | Lines | Max Nesting | Branches | Reason | Snippet |",
			"| --- | --- | --- | --- | --- | --- | --- |",
		)
		for _, h := range rep.ComplexityHotspots {
			loc := prescreens.RedactSecretsInText(fmt.Sprintf("%s:%d-%d", h.Path, h.StartLine, h.EndLine))
			lines = append(lines, fmt.Sprintf(
				"| %s | %s | %d | %d | %d | %s | %s |",
				mdutil.EscapeTableCell(renderInlineCode(loc)),
				mdutil.EscapeTableCell(renderInlineCode(prescreens.RedactSecretsInText(h.Symbol))),
				h.LineCount,
				h.MaxNestingDepth,
				h.BranchCount,
				mdutil.EscapeTableCell(prescreens.RedactSecretsInText(h.Reason)),
				mdutil.EscapeTableCell(renderInlineCode(prescreens.RedactSecretsInText(h.Snippet))),
			))
		}
	}

	// 3. Zero-Caller Unexported/Private Helper Candidates
	lines = append(lines, "", "### Zero-Caller Private Helper Candidates", "")
	if len(rep.UnusedHelperCandidates) == 0 {
		lines = append(lines, "_No zero-caller unexported/private helper candidates detected._")
	} else {
		lines = append(lines,
			"| Location | Symbol | Verify Before Deleting | Note | Snippet |",
			"| --- | --- | --- | --- | --- |",
		)
		for _, u := range rep.UnusedHelperCandidates {
			loc := prescreens.RedactSecretsInText(fmt.Sprintf("%s:%d", u.Path, u.Line))
			verifyCell := "yes"
			if !u.VerifyBeforeDeleting {
				verifyCell = "no"
			}
			lines = append(lines, fmt.Sprintf(
				"| %s | %s | %s | %s | %s |",
				mdutil.EscapeTableCell(renderInlineCode(loc)),
				mdutil.EscapeTableCell(renderInlineCode(prescreens.RedactSecretsInText(u.Symbol))),
				verifyCell,
				mdutil.EscapeTableCell(prescreens.RedactSecretsInText(u.Note)),
				mdutil.EscapeTableCell(renderInlineCode(prescreens.RedactSecretsInText(u.Snippet))),
			))
		}
	}

	// 4. Trivial Redundancy Patterns
	lines = append(lines, "", "### Trivial Redundancy Patterns", "")
	if len(rep.RedundancyPatterns) == 0 {
		lines = append(lines, "_No trivial redundancy patterns detected._")
	} else {
		lines = append(lines,
			"| Rule | Location | Summary | Snippet |",
			"| --- | --- | --- | --- |",
		)
		for _, p := range rep.RedundancyPatterns {
			loc := prescreens.RedactSecretsInText(fmt.Sprintf("%s:%d-%d", p.Path, p.StartLine, p.EndLine))
			lines = append(lines, fmt.Sprintf(
				"| %s | %s | %s | %s |",
				mdutil.EscapeTableCell(renderInlineCode(p.RuleID)),
				mdutil.EscapeTableCell(renderInlineCode(loc)),
				mdutil.EscapeTableCell(prescreens.RedactSecretsInText(p.Summary)),
				mdutil.EscapeTableCell(renderInlineCode(prescreens.RedactSecretsInText(p.Snippet))),
			))
		}
	}

	return lines
}

func renderLosslessGuardrailsSection(ownerCheckin bool) []string {
	lines := []string{}
	if ownerCheckin {
		lines = append(lines, "- [ ] **Owner Plan Check-In:** Confirm scope, candidate selection, and rollout plan with the repository owner before editing code.")
	}
	lines = append(lines,
		"- [ ] **Lossless Equivalence:** Zero changes to observable behavior, public API signatures, CLI flags/exit codes, JSON/TOML schemas, error semantics, or cross-OS path handling.",
		"- [ ] **Rule-of-Three Discipline:** Extract shared helpers only where genuine recurring duplication (3+ sites or clear drift risk) justifies abstraction; skip premature indirection.",
		"- [ ] **Zero-Caller Verification:** Before deleting any flagged private helper candidate, verify no reflection, template, build-tag, linker/FFI/export directives, or dynamic caller references it.",
		"- [ ] **Security & Guard Preservation:** Keep every containment check (path/root containment), symlink/junction guard, byte/walk bound, secret redactor, and `bar.protected_files` lock intact.",
		"- [ ] **Pre/Post Test Proof & Frozen Sweep:** Capture green pre-refactor and post-refactor test proofs, then complete a full frozen `steward-sweep` (0 kept findings) before delivery.",
	)
	return lines
}
