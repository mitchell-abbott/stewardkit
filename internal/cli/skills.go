package cli

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/simplify"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

func (a *App) newSkillsCommand() *cobra.Command {
	return newParentCommand(
		"skills",
		"Discover, match, list blueprints, tailor, validate, promote, and manage specialist skills.",
		a.newSkillsListCommand(),
		a.newSkillsBlueprintsCommand(),
		a.newSkillsMatchCommand(),
		a.newSkillsTailorBriefCommand(),
		a.newSkillsValidateCommand(),
		a.newSkillsPromoteCommand(),
		a.newSkillsCacheCommand(),
		a.newSkillsSyncMetadataCommand(),
	)
}

func formatTierEffortTag(tier, effort string) string {
	t := strings.TrimSpace(tier)
	e := strings.TrimSpace(effort)
	switch {
	case t != "" && e != "":
		return fmt.Sprintf(" [%s/%s]", sanitizeTerminalText(t), sanitizeTerminalText(e))
	case t != "":
		return fmt.Sprintf(" [%s]", sanitizeTerminalText(t))
	case e != "":
		return fmt.Sprintf(" [effort=%s]", sanitizeTerminalText(e))
	default:
		return ""
	}
}

func formatInlineTierMapModelsCLI(tierMapModels map[string][]string) string {
	if len(tierMapModels) == 0 {
		return ""
	}
	parts := make([]string, 0, len(tierMapModels))
	for _, h := range harnesses.CanonicalIDs() {
		models, ok := tierMapModels[h]
		if !ok || len(models) == 0 {
			continue
		}
		mParts := make([]string, len(models))
		for i, m := range models {
			mParts[i] = sanitizeTerminalText(prescreens.RedactSecretsInText(m))
		}
		parts = append(parts, fmt.Sprintf("%s=%s", h, strings.Join(mParts, "->")))
	}
	return strings.Join(parts, "; ")
}

func formatDomainTierFloorModelsTag(domain, tier, effort string, tierMapModels map[string][]string) string {
	t := strings.TrimSpace(tier)
	e := strings.TrimSpace(effort)
	if t == "" || e == "" {
		defTier, defEffort := skills.DefaultModelRecommendation(domain)
		if t == "" {
			t = defTier
		}
		if e == "" {
			e = defEffort
		}
	}
	minTier, minEffort := skills.DomainMinFloor(domain)
	var inner strings.Builder
	fmt.Fprintf(&inner, "%s/%s; min %s/%s",
		sanitizeTerminalText(t),
		sanitizeTerminalText(e),
		sanitizeTerminalText(minTier),
		sanitizeTerminalText(minEffort),
	)
	if models := formatInlineTierMapModelsCLI(tierMapModels); models != "" {
		fmt.Fprintf(&inner, "; models: %s", models)
	}
	return " [" + inner.String() + "]"
}

func coordinatorActionGuidanceCLI(profile, phase, coordModelRouting string) string {
	normRouting := strings.ToLower(strings.TrimSpace(coordModelRouting))
	if normRouting == "off" {
		return ""
	}
	normProfile := strings.ToLower(strings.TrimSpace(profile))
	if normProfile == "" {
		normProfile = "standard"
	}
	if normRouting == "auto" {
		if normProfile == "light" {
			return "Coordinator Action: state a concise 1-line self-recommendation (advisory only; never pause in light profile)"
		}
		return "Coordinator Action: switch model/effort losslessly where natively supported (otherwise degrade to advisory/pause-and-verify per profile; never pause in light)"
	}
	switch normProfile {
	case "strict":
		return "Coordinator Action: pause and verify with user on Turn 0 mismatch and phase escalation before proceeding"
	case "light":
		return "Coordinator Action: state a concise 1-line self-recommendation (advisory only; never pause in light profile)"
	default:
		if strings.EqualFold(strings.TrimSpace(phase), "escalated") {
			return "Coordinator Action: phase escalated — pause and verify with user before proceeding if active model/effort does not match"
		}
		return "Coordinator Action: state a concise 1-line self-recommendation on routine Turn 0 (pause and verify on phase escalation)"
	}
}

func hasUserConfigVisibilityWarning(warnings []string) bool {
	for _, w := range warnings {
		low := strings.ToLower(w)
		if strings.Contains(low, "user_config_masked") || strings.Contains(low, "user_config_inaccessible") {
			return true
		}
	}
	return false
}

const singleAgentSpecialistsAdvisory = "advisory in single-agent mode; specialist skills not required"

type specialistPauseDomainRef struct {
	domain       string
	matched      bool
	tailorReason string
}

func formatTailorRequiredDetail(
	tailorReason, storage, tierTag, authTag, briefCommand string,
	validationErrors []string,
) string {
	detail := fmt.Sprintf("%s (storage=%s)%s%s \u2014 run: %s",
		sanitizeTerminalText(tailorReason),
		sanitizeTerminalText(storage),
		tierTag,
		authTag,
		sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(briefCommand)),
	)
	if len(validationErrors) > 0 {
		detail += "; errors: " + sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(strings.Join(validationErrors, "; ")))
	}
	return detail
}

func formatUnmatchedDomainDetail(tailorReason, tierTag, authTag, query string) string {
	if tailorReason != "" {
		return fmt.Sprintf("%s%s%s (query: %s)", sanitizeTerminalText(tailorReason), tierTag, authTag, sanitizeTerminalText(query))
	}
	return fmt.Sprintf("unmatched%s%s (query: %s)", tierTag, authTag, sanitizeTerminalText(query))
}

func appendSpecialistPauseRow(
	rows [][3]string,
	pauseRequired bool,
	orchestrationMode, tailorMissing, catalog string,
	unmatchedDomains []string,
	domains []specialistPauseDomainRef,
) [][3]string {
	if !pauseRequired {
		return rows
	}
	unmatchedCSV := strings.Join(unmatchedDomains, ", ")
	var (
		invalidRepoDomains []string
		otherUnmatched     []string
	)
	for _, d := range domains {
		if d.tailorReason == "invalid_repo_skill" {
			invalidRepoDomains = append(invalidRepoDomains, d.domain)
		} else if !d.matched {
			otherUnmatched = append(otherUnmatched, d.domain)
		}
	}
	var pauseDetail string
	switch {
	case len(invalidRepoDomains) > 0:
		pauseDetail = fmt.Sprintf("fail-closed invalid repo specialist(s) require owner review: %s", strings.Join(invalidRepoDomains, ", "))
		if tailorMissing == "prompt" && len(otherUnmatched) > 0 {
			pauseDetail += fmt.Sprintf("; tailor_missing = prompt also requires approval for: %s", strings.Join(otherUnmatched, ", "))
		}
	case tailorMissing == "prompt":
		pauseDetail = fmt.Sprintf("tailor_missing = prompt requires owner approval before tailoring/binding domain(s): %s", unmatchedCSV)
	default:
		if orchestrationMode == "auto" {
			pauseDetail = fmt.Sprintf(
				"require_specialist_skills = true when delegating (not required under Phased Single-Agent Fallback) with unmatched domain(s): %s",
				unmatchedCSV,
			)
		} else {
			pauseDetail = fmt.Sprintf(
				"require_specialist_skills = true with unmatched domain(s): %s",
				unmatchedCSV,
			)
		}
	}
	if safeCatalog := sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(catalog)); safeCatalog != "" {
		pauseDetail += "; recommended catalog: " + safeCatalog
	}
	return append(rows, [3]string{"WARN", "pause", pauseDetail})
}

func appendCoordinatorGuidanceRows(
	rows [][3]string,
	rec *skills.CoordinatorRecommendation,
	profile string,
	coordModelRouting string,
	hasTierMap bool,
	warnings []string,
) [][3]string {
	if rec == nil || strings.EqualFold(strings.TrimSpace(coordModelRouting), "off") {
		return rows
	}
	redRec := rec.RedactedCopy()
	coordDetail := fmt.Sprintf("%s/%s (%s)", sanitizeTerminalText(redRec.Tier), sanitizeTerminalText(redRec.Effort), sanitizeTerminalText(redRec.Reason))
	if models := formatInlineTierMapModelsCLI(redRec.TierMapModels); models != "" {
		coordDetail += "; models: " + models
	}
	rows = append(rows, [3]string{"COORD", redRec.Phase, coordDetail})
	if action := coordinatorActionGuidanceCLI(profile, redRec.Phase, coordModelRouting); action != "" {
		rows = append(rows, [3]string{"ACTION", "coordinator", action})
	}
	if !hasTierMap && len(redRec.TierMapModels) == 0 && !hasUserConfigVisibilityWarning(warnings) {
		rows = append(rows, [3]string{
			"INFO",
			"tier_map",
			"optional: configure personal model mappings anytime via `stewardkit user-config set-tier --harness <id> --tier <tier> --model <model>`",
		})
	}
	if redRec.Binding == nil || (!redRec.Binding.Matched && redRec.Binding.Source != "tailor_required") {
		rows = append(rows, [3]string{
			"INFO",
			"coordinator",
			"optional: tailor a repo/cache coordinator skill anytime via `stewardkit skills tailor-brief --domain coordinator`",
		})
	}
	return rows
}

func collectSimplifyCandidateFiles(rep *simplify.SimplifyReport) []string {
	if rep == nil {
		return nil
	}
	seen := make(map[string]bool)
	add := func(p string) {
		if p != "" {
			seen[p] = true
		}
	}
	for _, cl := range rep.CloneClusters {
		for _, occ := range cl.Occurrences {
			add(occ.Path)
		}
	}
	for _, h := range rep.ComplexityHotspots {
		add(h.Path)
	}
	for _, u := range rep.UnusedHelperCandidates {
		add(u.Path)
	}
	for _, p := range rep.RedundancyPatterns {
		add(p.Path)
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func augmentDiffRoutingWithSimplify(
	ctx context.Context,
	repo string,
	cfg *config.Config,
	changedPaths []string,
	routing *skills.DiffSkillRouting,
	inventory *skills.SkillsInventory,
	selectedHarnesses []string,
	limit int,
	cacheDir string,
	homeDir string,
) {
	if cfg == nil || !cfg.Simplify.AutoSweep || len(changedPaths) == 0 || routing == nil || inventory == nil {
		return
	}
	for _, d := range routing.Domains {
		if d.Domain == "refactoring" {
			return
		}
	}
	caseInsensitive := false
	if icRes, icErr := gitutil.RunGit(ctx, repo, "config", "--bool", "core.ignorecase"); icErr == nil && icRes.ExitCode == 0 {
		caseInsensitive = strings.EqualFold(strings.TrimSpace(icRes.Stdout), "true")
	}
	rep, err := simplify.Analyze(repo, simplify.Options{
		ScopeKind:       simplify.ScopeDiff,
		ScopePaths:      changedPaths,
		MinLines:        cfg.Simplify.MinLines,
		TestMinLines:    cfg.Simplify.TestMinLines,
		MinTokens:       cfg.Simplify.MinTokens,
		IgnoreGlobs:     cfg.Simplify.IgnoreGlobs,
		ExemptPatterns:  cfg.Bar.ExemptReviewFiles,
		CaseInsensitive: caseInsensitive,
	})
	if err != nil || rep == nil {
		return
	}
	trigFiles := collectSimplifyCandidateFiles(rep)
	if len(trigFiles) == 0 {
		return
	}
	refRouting, merr := skills.MatchSkillsForDomains(
		[]skills.InferredDomain{{
			Domain: "refactoring",
			Query:  skills.DomainQuery("refactoring"),
			Files:  trigFiles,
		}},
		inventory,
		skills.MatchFromPathsOptions{
			Harnesses:        selectedHarnesses,
			Limit:            limit,
			BaseRef:          routing.BaseRef,
			RepoRoot:         repo,
			Config:           cfg,
			CacheDirOverride: cacheDir,
			HomeDir:          homeDir,
		},
	)
	if merr != nil || len(refRouting.Domains) == 0 {
		return
	}
	existingDomains := make(map[string]bool, len(routing.Domains))
	for _, d := range routing.Domains {
		existingDomains[d.Domain] = true
	}
	for _, d := range refRouting.Domains {
		if !existingDomains[d.Domain] {
			existingDomains[d.Domain] = true
			routing.Domains = append(routing.Domains, d)
		}
	}
	for _, u := range refRouting.UnmatchedDomains {
		if !slices.Contains(routing.UnmatchedDomains, u) {
			routing.UnmatchedDomains = append(routing.UnmatchedDomains, u)
		}
	}
	existingTailor := make(map[string]bool, len(routing.TailorRequiredDomains))
	for _, td := range routing.TailorRequiredDomains {
		existingTailor[td.Domain] = true
	}
	for _, td := range refRouting.TailorRequiredDomains {
		if !existingTailor[td.Domain] {
			existingTailor[td.Domain] = true
			routing.TailorRequiredDomains = append(routing.TailorRequiredDomains, td)
		}
	}
	if refRouting.PauseRequired {
		routing.PauseRequired = true
	}
}

func (a *App) newSkillsListCommand() *cobra.Command {
	var (
		harnessFlags   []string
		includeManaged bool
		common         homeJSONFlags
	)

	cmd := a.newRepoHomeCommand(
		"list [repo]",
		"List installed specialist skills discovered across configured harnesses.",
		"skills list",
		&common,
		func(cmd *cobra.Command, homeDir, repo string) error {
			harnesses, err := resolveOptionalHarnesses(cmd.Flags(), harnessFlags)
			if err != nil {
				return a.emitError("skills list", err, common.asJSON)
			}

			inventory, err := skills.DiscoverSkills(cmd.Context(), skills.DiscoverOptions{
				RepoRoot:       repo,
				Harnesses:      harnesses,
				HomeDir:        homeDir,
				IncludeManaged: includeManaged,
			})
			if err != nil {
				return a.emitError("skills list", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSON("skills list", inventory.ToListJSONPayload())
			}

			rows := make([][3]string, 0, len(inventory.Skills)+len(inventory.Warnings)+2)
			if len(inventory.Skills) > 0 {
				for _, skill := range inventory.Skills {
					name := sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(skill.Name))
					desc := skills.SingleLineTruncate(prescreens.SanitizeSubprocessErrorText(skill.Description), 80)
					pathText := sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(skill.Path))
					detail := pathText
					if desc != "" {
						detail = fmt.Sprintf("%s (%s)", desc, pathText)
					}
					detail += formatTierEffortTag(skill.RecommendedModelTier, skill.RecommendedEffort)
					rows = append(rows, [3]string{name, strings.Join(skill.Harnesses, ","), detail})
				}
				rows = append(rows, [3]string{
					"INFO",
					"summary",
					fmt.Sprintf("%d skill(s) across %d harness(es)", len(inventory.Skills), len(inventory.HarnessesScanned)),
				})
			} else {
				baseMsg := fmt.Sprintf("no specialist skills found across %d harness(es)", len(inventory.HarnessesScanned))
				rows = append(rows, [3]string{"INFO", "skills", formatNoSkillsMessage(baseMsg, inventory, false)})
			}

			rows = appendSkillWarningRows(rows, inventory.Warnings)
			printTable(a.Stdout, rows)
			return nil
		},
	)

	cmd.Flags().StringArrayVar(&harnessFlags, "harness", nil, fmt.Sprintf("Filter to specific harness ID(s) (%s; repeatable or comma-separated).", strings.Join(config.ValidHarnesses, ", ")))
	cmd.Flags().BoolVar(&includeManaged, "include-managed", false, "Include stewardkit's managed workflow skills (steward-*).")
	common.bind(cmd.Flags(), "Output discovered skills as JSON.")
	return cmd
}

func (a *App) newSkillsMatchCommand() *cobra.Command {
	var (
		fromDiff                 bool
		baseFlag                 string
		prevSHAFlag              string
		roundFlag                int
		sameSpotConflictFlag     bool
		keptSecurityFindingsFlag bool
		repoFlag                 string
		limitFlag                int
		harnessFlags             []string
		domainFlags              []string
		presetFlag               string
		cacheDirFlag             string
		common                   homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "match [query...]",
		Short: "Deterministically match a task/domain query, git diff, or /swarm preset/domain crew against specialist skills.",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			query := strings.Join(args, " ")
			hasQueryArgs := len(args) > 0
			hasQuery := strings.TrimSpace(query) != ""
			hasPreset := cmd.Flags().Changed("preset")
			hasDomains := cmd.Flags().Changed("domain")
			crewMode := hasPreset || hasDomains

			hasDiffOnlyFlags := cmd.Flags().Changed("base") ||
				cmd.Flags().Changed("prev-sha") ||
				cmd.Flags().Changed("round") ||
				cmd.Flags().Changed("same-spot-conflict") ||
				cmd.Flags().Changed("kept-security-findings")

			if crewMode {
				if hasQueryArgs {
					return a.emitError("skills match", &skills.SkillsError{Msg: "cannot combine positional query with --preset or --domain"}, common.asJSON)
				}
				if fromDiff {
					return a.emitError("skills match", &skills.SkillsError{Msg: "cannot combine --from-diff with --preset or --domain"}, common.asJSON)
				}
				if hasDiffOnlyFlags {
					return a.emitError("skills match", &skills.SkillsError{Msg: "cannot combine --from-diff escalation/base flags with --preset or --domain"}, common.asJSON)
				}
				if hasPreset && strings.TrimSpace(presetFlag) == "" {
					return a.emitError("skills match", &skills.SkillsError{Msg: "--preset must be non-empty"}, common.asJSON)
				}
			} else {
				if fromDiff && hasQueryArgs {
					return a.emitError("skills match", &skills.SkillsError{Msg: "cannot combine positional query with --from-diff"}, common.asJSON)
				}
				if !fromDiff && !hasQuery {
					if hasQueryArgs {
						return a.emitError("skills match", &skills.SkillsError{Msg: "query must be non-empty"}, common.asJSON)
					}
					return a.emitError("skills match", &skills.SkillsError{Msg: "provide a non-empty query, pass --from-diff, or specify --preset / --domain"}, common.asJSON)
				}
				if cmd.Flags().Changed("base") && !fromDiff {
					return a.emitError("skills match", &skills.SkillsError{Msg: "--base requires --from-diff"}, common.asJSON)
				}
				if hasDiffOnlyFlags && !fromDiff {
					return a.emitError("skills match", &skills.SkillsError{Msg: "--prev-sha, --round, --same-spot-conflict, and --kept-security-findings require --from-diff"}, common.asJSON)
				}
			}
			if cmd.Flags().Changed("round") && roundFlag < 0 {
				return a.emitError("skills match", &skills.SkillsError{Msg: "--round must be >= 0"}, common.asJSON)
			}

			effectiveLimit := skills.DefaultMatchLimit
			if fromDiff || crewMode {
				effectiveLimit = skills.DefaultDiffMatchLimit
			}
			if cmd.Flags().Changed("limit") {
				effectiveLimit = limitFlag
			}
			if effectiveLimit < 1 {
				return a.emitError("skills match", &skills.SkillsError{Msg: "limit must be >= 1"}, common.asJSON)
			}

			homeDir, repo, err := resolveHomeAndRepoFromArg(repoFlag, common.home)
			if err != nil {
				return a.emitError("skills match", err, common.asJSON)
			}

			selectedHarnesses, err := resolveOptionalHarnessesWithEnv(cmd.Flags(), harnessFlags)
			if err != nil {
				return a.emitError("skills match", err, common.asJSON)
			}

			if crewMode {
				var requestedDomains []string
				if hasDomains {
					requestedDomains, err = parseStrictDomainFlags(domainFlags)
					if err != nil {
						return a.emitError("skills match", err, common.asJSON)
					}
				}
				var preCfg *config.Config
				profile := "standard"
				if resolvedCfg, cerr := config.ResolveWithSources(cmd.Context(), repo, config.LoadOptions{HomeDir: homeDir}); cerr == nil && resolvedCfg != nil && resolvedCfg.Config != nil {
					preCfg = resolvedCfg.Config
					profile = preCfg.Profile
				}
				res, err := skills.MatchSkillsForPresetOrDomains(cmd.Context(), repo, skills.PresetOrDomainsMatchOptions{
					Preset:           presetFlag,
					Domains:          requestedDomains,
					Harnesses:        selectedHarnesses,
					HomeDir:          homeDir,
					Limit:            skills.Int(effectiveLimit),
					CacheDirOverride: strings.TrimSpace(cacheDirFlag),
					Config:           preCfg,
				})
				if err != nil {
					return a.emitError("skills match", err, common.asJSON)
				}
				var pauseExitErr error
				if res.PauseRequired && strings.ToLower(strings.TrimSpace(res.OrchestrationMode)) != "single-agent" {
					pauseExitErr = &exitError{code: ExitCodePauseRequired, reported: true}
				}
				if common.asJSON {
					if err := a.emitCommandJSON("skills match", res); err != nil {
						return err
					}
					return pauseExitErr
				}
				a.renderPresetMatchTable(res, profile)
				return pauseExitErr
			}

			if fromDiff {
				profile := "standard"
				coordModelRouting := ""
				var cfg *config.Config
				if resolvedCfg, cerr := config.ResolveWithSources(cmd.Context(), repo, config.LoadOptions{HomeDir: homeDir}); cerr == nil && resolvedCfg != nil && resolvedCfg.Config != nil {
					cfg = resolvedCfg.Config
					profile = cfg.Profile
					coordModelRouting = cfg.Specialists.CoordinatorModelRouting
				}

				opts := skills.MatchFromDiffOptions{
					Harnesses:            selectedHarnesses,
					HomeDir:              homeDir,
					Limit:                skills.Int(effectiveLimit),
					CacheDirOverride:     strings.TrimSpace(cacheDirFlag),
					PrevSHA:              strings.TrimSpace(prevSHAFlag),
					Round:                roundFlag,
					SameSpotConflict:     sameSpotConflictFlag,
					KeptSecurityFindings: keptSecurityFindingsFlag,
					Config:               cfg,
				}
				applyChangedFlag(cmd.Flags(), "base", baseFlag, &opts.BaseRef)
				if cfg != nil && cfg.Mode != config.ModeExcluded && strings.ToLower(strings.TrimSpace(cfg.Profile)) != "light" && findings.HasActiveLedger(cfg) {
					listOpts := findings.ListOptions{
						StatusFilter: "all",
						HomeDir:      homeDir,
					}
					if brRes, berr := gitutil.RunGit(cmd.Context(), repo, "rev-parse", "--abbrev-ref", "HEAD"); berr == nil && brRes.ExitCode == 0 {
						if br := strings.TrimSpace(brRes.Stdout); br != "" && br != "HEAD" {
							listOpts.Branch = &br
						}
					}
					if listRes, lerr := findings.ListFindings(cmd.Context(), repo, listOpts); lerr == nil && listRes != nil {
						opts.OpenFindings = listRes.OpenCount
						if !cmd.Flags().Changed("kept-security-findings") && findings.HasOpenSecurityFinding(listRes.Items) {
							opts.KeptSecurityFindings = true
						}
					}
				}
				changedPaths, routing, inventory, err := skills.MatchSkillsFromDiff(cmd.Context(), repo, opts)
				if err != nil {
					return a.emitError("skills match", err, common.asJSON)
				}
				if routing.CoordinatorModelRouting != "" {
					coordModelRouting = routing.CoordinatorModelRouting
				}
				if cfg != nil {
					augmentDiffRoutingWithSimplify(
						cmd.Context(),
						repo,
						cfg,
						changedPaths,
						&routing,
						inventory,
						selectedHarnesses,
						effectiveLimit,
						strings.TrimSpace(cacheDirFlag),
						homeDir,
					)
				}

				var pauseExitErr error
				if routing.PauseRequired && strings.ToLower(strings.TrimSpace(routing.OrchestrationMode)) != "single-agent" {
					pauseExitErr = &exitError{code: ExitCodePauseRequired, reported: true}
				}
				if common.asJSON {
					if err := a.emitCommandJSON("skills match", skills.ToDiffMatchJSONPayload(effectiveLimit, changedPaths, routing, inventory)); err != nil {
						return err
					}
					return pauseExitErr
				}

				tailorByDomain := make(map[string]skills.TailorRequiredDomain, len(routing.TailorRequiredDomains))
				for _, tr := range routing.TailorRequiredDomains {
					tailorByDomain[tr.Domain] = tr
				}

				rows := make([][3]string, 0, len(routing.Domains)+len(inventory.Warnings)+8)
				rows = appendCoordinatorGuidanceRows(rows, routing.CoordinatorRecommendation, profile, coordModelRouting, len(routing.TierMap) > 0, inventory.Warnings)
				if len(routing.Domains) == 0 {
					rows = append(rows, [3]string{"INFO", "from-diff", "no reviewable changed files found"})
				} else {
					isSingleAgent := routing.OrchestrationMode == "single-agent"
					if isSingleAgent {
						rows = append(rows, [3]string{
							"INFO",
							"specialists",
							singleAgentSpecialistsAdvisory,
						})
					}
					for _, dom := range routing.Domains {
						tierTag := formatDomainTierFloorModelsTag(dom.Domain, dom.RecommendedModelTier, dom.RecommendedEffort, dom.TierMapModels)
						switch {
						case dom.Matched && dom.TailoredSkill != nil:
							ts := dom.TailoredSkill
							rows = append(rows, [3]string{
								"MATCH",
								dom.Domain,
								fmt.Sprintf("%s [%s]%s \u2014 %s",
									sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(ts.Name)),
									sanitizeTerminalText(ts.Storage),
									tierTag,
									sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(ts.Path)),
								),
							})
						case dom.Matched && len(dom.Matches) > 0:
							top := dom.Matches[0]
							rows = append(rows, [3]string{
								"MATCH",
								dom.Domain,
								fmt.Sprintf("%s (%.2f)%s \u2014 %s",
									sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(top.Skill.Name)),
									top.Score,
									tierTag,
									sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(top.Skill.Path)),
								),
							})
						case dom.Source == "blueprint":
							rows = append(rows, [3]string{
								"MATCH",
								dom.Domain,
								fmt.Sprintf("embedded blueprint%s", tierTag),
							})
						case dom.Source == "tailor_required":
							status := "TAILOR"
							if isSingleAgent {
								status = "INFO"
							}
							tr := tailorByDomain[dom.Domain]
							detail := formatTailorRequiredDetail(dom.TailorReason, tr.Storage, tierTag, "", tr.BriefCommand, tr.ValidationErrors)
							rows = append(rows, [3]string{status, dom.Domain, detail})
						default:
							status := "WARN"
							if isSingleAgent {
								status = "INFO"
							}
							detail := formatUnmatchedDomainDetail(dom.TailorReason, tierTag, "", dom.Query)
							rows = append(rows, [3]string{status, dom.Domain, detail})
						}
					}
					if routing.PauseRequired && !isSingleAgent {
						pauseRefs := make([]specialistPauseDomainRef, len(routing.Domains))
						for i, d := range routing.Domains {
							pauseRefs[i] = specialistPauseDomainRef{
								domain:       d.Domain,
								matched:      d.Matched,
								tailorReason: d.TailorReason,
							}
						}
						rows = appendSpecialistPauseRow(
							rows,
							routing.PauseRequired,
							routing.OrchestrationMode,
							routing.TailorMissing,
							routing.RecommendedSpecialistCatalog,
							routing.UnmatchedDomains,
							pauseRefs,
						)
					}
				}
				rows = appendSkillWarningRows(rows, inventory.Warnings)
				printTable(a.Stdout, rows)
				return pauseExitErr
			}

			inventory, err := skills.DiscoverSkills(cmd.Context(), skills.DiscoverOptions{
				RepoRoot:       repo,
				Harnesses:      selectedHarnesses,
				HomeDir:        homeDir,
				IncludeManaged: false,
			})
			if err != nil {
				return a.emitError("skills match", err, common.asJSON)
			}
			matches, err := skills.MatchSkills(query, inventory, effectiveLimit)
			if err != nil {
				return a.emitError("skills match", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSON("skills match", inventory.ToMatchJSONPayload(query, effectiveLimit, matches))
			}

			rows := make([][3]string, 0, len(matches)+len(inventory.Warnings)+1)
			if len(matches) > 0 {
				for i, m := range matches {
					desc := skills.SingleLineTruncate(prescreens.SanitizeSubprocessErrorText(m.Skill.Description), 80)
					pathText := sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(m.Skill.Path))
					detail := pathText
					if desc != "" {
						detail = fmt.Sprintf("%s \u2014 %s", pathText, desc)
					}
					detail += formatTierEffortTag(m.Skill.RecommendedModelTier, m.Skill.RecommendedEffort)
					rows = append(rows, [3]string{fmt.Sprintf("#%d (%.2f)", i+1, m.Score), sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(m.Skill.Name)), detail})
				}
			} else {
				safeQuery := sanitizeTerminalText(query)
				baseMsg := fmt.Sprintf("no matching specialist skills found for query %s", checkbar.PythonReprString(safeQuery))
				rows = append(rows, [3]string{"INFO", "unmatched", formatNoSkillsMessage(baseMsg, inventory, true)})
			}

			rows = appendSkillWarningRows(rows, inventory.Warnings)
			printTable(a.Stdout, rows)
			return nil
		},
	}

	cmd.Flags().BoolVar(&fromDiff, "from-diff", false, "Infer domains from non-exempt changed files in the current git diff and working tree.")
	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref for --from-diff (default: configured git.default_branch).")
	cmd.Flags().StringVar(&prevSHAFlag, "prev-sha", "", "Previous sweep commit SHA for --from-diff (enables debugger auto-routing and Round 2+/3+ escalation).")
	cmd.Flags().IntVar(&roundFlag, "round", 0, "Current sweep round number for --from-diff (Round >= 2 routes debugger; Round >= 3 escalates coordinator).")
	cmd.Flags().BoolVar(&sameSpotConflictFlag, "same-spot-conflict", false, "Signal a same-spot conflict resolution for --from-diff coordinator escalation.")
	cmd.Flags().BoolVar(&keptSecurityFindingsFlag, "kept-security-findings", false, "Signal kept security findings for --from-diff coordinator escalation.")
	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().IntVar(&limitFlag, "limit", 0, "Maximum number of ranked matches to return per query/domain (default: 5, or 3 with --from-diff/--preset/--domain).")
	cmd.Flags().StringArrayVar(&harnessFlags, "harness", nil, fmt.Sprintf("Filter to specific harness ID(s) (%s; repeatable or comma-separated; falls back to STEWARDKIT_HARNESS).", strings.Join(config.ValidHarnesses, ", ")))
	cmd.Flags().StringArrayVar(&domainFlags, "domain", nil, "Explicit specialist domain slug(s) to resolve into a crew (repeatable or comma-separated; composable with --preset).")
	cmd.Flags().StringVar(&presetFlag, "preset", "", fmt.Sprintf("Named /swarm SDLC playbook preset (%s; composable with --domain).", strings.Join(skills.CanonicalSwarmPresetNames(), ", ")))
	cmd.Flags().StringVar(&cacheDirFlag, "cache-dir", "", "Override external tailored specialist cache directory.")
	common.bind(cmd.Flags(), "Output ranked matches as JSON.")
	return cmd
}

func (a *App) renderPresetMatchTable(res skills.PresetMatchResult, profile string) {
	red := res.RedactedCopy()
	rows := make([][3]string, 0, len(red.Domains)+len(red.Phases)+len(red.Warnings)+8)
	if red.Preset != "" {
		rows = append(rows, [3]string{
			"PRESET",
			red.Preset,
			sanitizeTerminalText(red.PresetDescription),
		})
	}
	rows = appendCoordinatorGuidanceRows(rows, red.CoordinatorRecommendation, profile, red.CoordinatorModelRouting, len(red.TierMap) > 0, red.Warnings)
	for _, ph := range red.Phases {
		rows = append(rows, [3]string{
			"PHASE",
			sanitizeTerminalText(ph.Name),
			strings.Join(ph.Domains, ", "),
		})
	}
	if len(red.TierMap) > 0 {
		var hList []string
		for _, h := range harnesses.CanonicalIDs() {
			if hm, ok := red.TierMap[h]; ok && !hm.IsEmpty() {
				hList = append(hList, h)
			}
		}
		if len(hList) > 0 {
			rows = append(rows, [3]string{"INFO", "tier_map", strings.Join(hList, ", ")})
		}
	}
	tailorByDomain := make(map[string]skills.TailorRequiredDomain, len(red.TailorRequiredDomains))
	for _, tr := range red.TailorRequiredDomains {
		tailorByDomain[tr.Domain] = tr
	}
	isSingleAgent := red.OrchestrationMode == "single-agent"
	for _, dom := range red.Domains {
		tierTag := formatDomainTierFloorModelsTag(dom.Domain, dom.RecommendedModelTier, dom.RecommendedEffort, dom.TierMapModels)
		authTag := ""
		if dom.WriteAuthority != "" {
			authTag = fmt.Sprintf(" (%s)", sanitizeTerminalText(dom.WriteAuthority))
		}
		switch {
		case dom.Matched && dom.TailoredSkill != nil:
			ts := dom.TailoredSkill
			rows = append(rows, [3]string{
				"MATCH",
				dom.Domain,
				fmt.Sprintf("%s [%s]%s%s \u2014 %s",
					sanitizeTerminalText(ts.Name),
					sanitizeTerminalText(ts.Storage),
					tierTag,
					authTag,
					sanitizeTerminalText(ts.Path),
				),
			})
		case dom.Matched && len(dom.Matches) > 0:
			top := dom.Matches[0]
			rows = append(rows, [3]string{
				"MATCH",
				dom.Domain,
				fmt.Sprintf("%s (%.2f)%s%s \u2014 %s",
					sanitizeTerminalText(top.Name),
					top.Score,
					tierTag,
					authTag,
					sanitizeTerminalText(top.Path),
				),
			})
		case dom.Source == "blueprint":
			rows = append(rows, [3]string{
				"MATCH",
				dom.Domain,
				fmt.Sprintf("embedded blueprint%s%s", tierTag, authTag),
			})
		case dom.Source == "tailor_required":
			st := "TAILOR"
			if isSingleAgent {
				st = "INFO"
			}
			tr := tailorByDomain[dom.Domain]
			rows = append(rows, [3]string{
				st,
				dom.Domain,
				formatTailorRequiredDetail(dom.TailorReason, tr.Storage, tierTag, authTag, tr.BriefCommand, tr.ValidationErrors),
			})
		default:
			st := "WARN"
			if isSingleAgent {
				st = "INFO"
			}
			rows = append(rows, [3]string{
				st,
				dom.Domain,
				formatUnmatchedDomainDetail(dom.TailorReason, tierTag, authTag, dom.Query),
			})
		}
	}
	if red.PauseRequired && !isSingleAgent {
		pauseRefs := make([]specialistPauseDomainRef, len(red.Domains))
		for i, d := range red.Domains {
			pauseRefs[i] = specialistPauseDomainRef{
				domain:       d.Domain,
				matched:      d.Matched,
				tailorReason: d.TailorReason,
			}
		}
		rows = appendSpecialistPauseRow(
			rows,
			red.PauseRequired,
			red.OrchestrationMode,
			red.TailorMissing,
			red.RecommendedSpecialistCatalog,
			red.UnmatchedDomains,
			pauseRefs,
		)
	}
	if red.SingleAgentNotes != "" {
		rows = append(rows, [3]string{"INFO", "single_agent", sanitizeTerminalText(red.SingleAgentNotes)})
	} else if isSingleAgent {
		rows = append(rows, [3]string{"INFO", "specialists", singleAgentSpecialistsAdvisory})
	}
	rows = appendSkillWarningRows(rows, red.Warnings)
	printTable(a.Stdout, rows)
}

func (a *App) newSkillsSyncMetadataCommand() *cobra.Command {
	var common dryRunHomeJSONFlags

	cmd := a.newRepoHomeCommand(
		"sync-metadata [repo]",
		"Deterministically refresh repo-stored specialist fingerprint metadata while preserving generated_at and Markdown bodies.",
		"skills sync-metadata",
		&common.homeJSONFlags,
		func(cmd *cobra.Command, homeDir, repo string) error {
			res, err := skills.SyncRepoSpecialistsMetadata(cmd.Context(), skills.SyncMetadataOptions{
				RepoRoot: repo,
				HomeDir:  homeDir,
				DryRun:   common.dryRun,
			})
			if err != nil {
				return a.emitError("skills sync-metadata", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSON("skills sync-metadata", res.RedactedCopy())
			}

			rows := make([][3]string, 0, len(res.UpdatedFiles)+len(res.UnchangedFiles)+len(res.FloorBumps)+len(res.Warnings)+2)
			updateStatus := "UPDATED"
			if res.DryRun {
				updateStatus = "WOULD_UPDATE"
			}
			for _, rel := range res.UpdatedFiles {
				rows = append(rows, [3]string{updateStatus, "specialist", sanitizeTerminalPath(prescreens.RedactSecretsInText(rel))})
			}
			for _, rel := range res.UnchangedFiles {
				rows = append(rows, [3]string{"UNCHANGED", "specialist", sanitizeTerminalPath(prescreens.RedactSecretsInText(rel))})
			}
			for _, bump := range res.FloorBumps {
				rows = append(rows, [3]string{"FLOOR_BUMP", "specialist", sanitizeTerminalText(prescreens.RedactSecretsInText(bump))})
			}
			rows = append(rows, [3]string{
				"INFO",
				"fingerprint",
				fmt.Sprintf(
					"version=%s stack=%s rules=%s",
					sanitizeTerminalText(prescreens.RedactSecretsInText(res.Fingerprint.StewardKitVersion)),
					shortHashDisplay(res.Fingerprint.StackManifestHash),
					shortHashDisplay(res.Fingerprint.RulesHash),
				),
			})
			summary := fmt.Sprintf("updated=%d unchanged=%d", len(res.UpdatedFiles), len(res.UnchangedFiles))
			if len(res.FloorBumps) > 0 {
				summary += fmt.Sprintf(" floor_bumps=%d", len(res.FloorBumps))
			}
			if res.DryRun {
				summary += " (dry-run)"
			}
			rows = append(rows, [3]string{"INFO", "summary", summary})
			for _, w := range res.Warnings {
				rows = append(rows, [3]string{"WARN", "warning", sanitizeTerminalText(prescreens.RedactSecretsInText(w))})
			}
			printTable(a.Stdout, rows)
			return nil
		},
	)

	common.bind(cmd.Flags(), "Plan frontmatter metadata updates without modifying files.", "Output sync-metadata result as JSON.")
	return cmd
}

func formatNoSkillsMessage(baseMsg string, inventory *skills.SkillsInventory, includePauseHint bool) string {
	msg := baseMsg
	if inventory.OrchestrationMode == "single-agent" {
		msg += " (advisory in single-agent mode; specialist skills not required)"
	} else if inventory.RequireSpecialistSkills {
		pauseHint := ""
		if includePauseHint {
			pauseHint = " \u2014 pause for owner approval"
		}
		if inventory.OrchestrationMode == "auto" {
			msg += fmt.Sprintf(" (require_specialist_skills = true%s when delegating; not required under Phased Single-Agent Fallback)", pauseHint)
		} else {
			msg += fmt.Sprintf(" (require_specialist_skills = true%s)", pauseHint)
		}
	}
	if catalog := sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(inventory.RecommendedSpecialistCatalog)); catalog != "" {
		msg += "; recommended catalog: " + catalog
	}
	return msg
}

func appendSkillWarningRows(rows [][3]string, warnings []string) [][3]string {
	for _, warning := range warnings {
		rows = append(rows, [3]string{"WARN", "warning", sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(warning))})
	}
	return rows
}

func resolveOptionalHarnesses(flags *pflag.FlagSet, rawValues []string) ([]string, error) {
	if !flags.Changed("harness") {
		return nil, nil
	}
	return skills.ParseStrictHarnessFilter(rawValues)
}

func resolveOptionalHarnessesWithEnv(flags *pflag.FlagSet, rawValues []string) ([]string, error) {
	return skills.ResolveHarnessFilter(rawValues, flags.Changed("harness"), nil)
}

func parseStrictDomainFlags(rawValues []string) ([]string, error) {
	out := make([]string, 0, len(rawValues))
	for _, item := range rawValues {
		for _, part := range strings.Split(item, ",") {
			cleaned := strings.TrimSpace(part)
			if cleaned == "" {
				return nil, &skills.SkillsError{Msg: "domain slug must be non-empty"}
			}
			out = append(out, cleaned)
		}
	}
	if len(out) == 0 {
		return nil, &skills.SkillsError{Msg: "at least one domain must be specified"}
	}
	return skills.NormalizeRequestedDomains(out)
}
