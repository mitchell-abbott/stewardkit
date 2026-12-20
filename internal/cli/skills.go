package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

func (a *App) newSkillsCommand() *cobra.Command {
	return newParentCommand(
		"skills",
		"Discover, match, tailor, validate, promote, and manage specialist skills.",
		a.newSkillsListCommand(),
		a.newSkillsMatchCommand(),
		a.newSkillsTailorBriefCommand(),
		a.newSkillsValidateCommand(),
		a.newSkillsPromoteCommand(),
		a.newSkillsCacheCommand(),
		a.newSkillsSyncMetadataCommand(),
	)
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
		fromDiff     bool
		baseFlag     string
		repoFlag     string
		limitFlag    int
		harnessFlags []string
		cacheDirFlag string
		common       homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "match [query...]",
		Short: "Deterministically match a task/domain query or git diff against installed specialist skills.",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			query := strings.Join(args, " ")
			hasQueryArgs := len(args) > 0
			hasQuery := strings.TrimSpace(query) != ""

			if fromDiff && hasQueryArgs {
				return a.emitError("skills match", &skills.SkillsError{Msg: "cannot combine positional query with --from-diff"}, common.asJSON)
			}
			if !fromDiff && !hasQuery {
				if hasQueryArgs {
					return a.emitError("skills match", &skills.SkillsError{Msg: "query must be non-empty"}, common.asJSON)
				}
				return a.emitError("skills match", &skills.SkillsError{Msg: "provide a non-empty query or pass --from-diff"}, common.asJSON)
			}
			if cmd.Flags().Changed("base") && !fromDiff {
				return a.emitError("skills match", &skills.SkillsError{Msg: "--base requires --from-diff"}, common.asJSON)
			}

			effectiveLimit := skills.DefaultMatchLimit
			if fromDiff {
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

			harnesses, err := resolveOptionalHarnesses(cmd.Flags(), harnessFlags)
			if err != nil {
				return a.emitError("skills match", err, common.asJSON)
			}

			if fromDiff {
				opts := skills.MatchFromDiffOptions{
					Harnesses:        harnesses,
					HomeDir:          homeDir,
					Limit:            skills.Int(effectiveLimit),
					CacheDirOverride: strings.TrimSpace(cacheDirFlag),
				}
				applyChangedFlag(cmd.Flags(), "base", baseFlag, &opts.BaseRef)
				changedPaths, routing, inventory, err := skills.MatchSkillsFromDiff(cmd.Context(), repo, opts)
				if err != nil {
					return a.emitError("skills match", err, common.asJSON)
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

				rows := make([][3]string, 0, len(routing.Domains)+len(inventory.Warnings)+4)
				if len(routing.Domains) == 0 {
					rows = append(rows, [3]string{"INFO", "from-diff", "no reviewable changed files found"})
				} else {
					isSingleAgent := routing.OrchestrationMode == "single-agent"
					if isSingleAgent {
						rows = append(rows, [3]string{
							"INFO",
							"specialists",
							"advisory in single-agent mode; specialist skills not required",
						})
					}
					for _, dom := range routing.Domains {
						switch {
						case dom.Matched && dom.TailoredSkill != nil:
							ts := dom.TailoredSkill
							rows = append(rows, [3]string{
								"MATCH",
								dom.Domain,
								fmt.Sprintf("%s [%s] \u2014 %s",
									sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(ts.Name)),
									sanitizeTerminalText(ts.Storage),
									sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(ts.Path)),
								),
							})
						case dom.Matched && len(dom.Matches) > 0:
							top := dom.Matches[0]
							rows = append(rows, [3]string{
								"MATCH",
								dom.Domain,
								fmt.Sprintf("%s (%.2f) \u2014 %s",
									sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(top.Skill.Name)),
									top.Score,
									sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(top.Skill.Path)),
								),
							})
						case dom.Source == "tailor_required":
							status := "TAILOR"
							if isSingleAgent {
								status = "INFO"
							}
							tr := tailorByDomain[dom.Domain]
							detail := fmt.Sprintf("%s (storage=%s) \u2014 run: %s",
								sanitizeTerminalText(dom.TailorReason),
								sanitizeTerminalText(tr.Storage),
								sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(tr.BriefCommand)),
							)
							if len(tr.ValidationErrors) > 0 {
								detail += "; errors: " + sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(strings.Join(tr.ValidationErrors, "; ")))
							}
							rows = append(rows, [3]string{status, dom.Domain, detail})
						default:
							status := "WARN"
							if isSingleAgent {
								status = "INFO"
							}
							detail := fmt.Sprintf("unmatched (query: %s)", sanitizeTerminalText(dom.Query))
							if dom.TailorReason != "" {
								detail = fmt.Sprintf("%s (query: %s)", sanitizeTerminalText(dom.TailorReason), sanitizeTerminalText(dom.Query))
							}
							rows = append(rows, [3]string{status, dom.Domain, detail})
						}
					}
					if routing.PauseRequired && !isSingleAgent {
						unmatchedCSV := strings.Join(routing.UnmatchedDomains, ", ")
						var (
							invalidRepoDomains []string
							otherUnmatched     []string
						)
						for _, d := range routing.Domains {
							if d.TailorReason == "invalid_repo_skill" {
								invalidRepoDomains = append(invalidRepoDomains, d.Domain)
							} else if !d.Matched {
								otherUnmatched = append(otherUnmatched, d.Domain)
							}
						}
						var pauseDetail string
						switch {
						case len(invalidRepoDomains) > 0:
							pauseDetail = fmt.Sprintf("fail-closed invalid repo specialist(s) require owner review: %s", strings.Join(invalidRepoDomains, ", "))
							if routing.TailorMissing == "prompt" && len(otherUnmatched) > 0 {
								pauseDetail += fmt.Sprintf("; tailor_missing = prompt also requires approval for: %s", strings.Join(otherUnmatched, ", "))
							}
						case routing.TailorMissing == "prompt":
							pauseDetail = fmt.Sprintf("tailor_missing = prompt requires owner approval before tailoring/binding domain(s): %s", unmatchedCSV)
						default:
							if routing.OrchestrationMode == "auto" {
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
						if catalog := sanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(routing.RecommendedSpecialistCatalog)); catalog != "" {
							pauseDetail += "; recommended catalog: " + catalog
						}
						rows = append(rows, [3]string{"WARN", "pause", pauseDetail})
					}
				}
				rows = appendSkillWarningRows(rows, inventory.Warnings)
				printTable(a.Stdout, rows)
				return pauseExitErr
			}

			inventory, err := skills.DiscoverSkills(cmd.Context(), skills.DiscoverOptions{
				RepoRoot:       repo,
				Harnesses:      harnesses,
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
	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().IntVar(&limitFlag, "limit", 0, "Maximum number of ranked matches to return per query/domain (default: 5, or 3 with --from-diff).")
	cmd.Flags().StringArrayVar(&harnessFlags, "harness", nil, fmt.Sprintf("Filter to specific harness ID(s) (%s; repeatable or comma-separated).", strings.Join(config.ValidHarnesses, ", ")))
	cmd.Flags().StringVar(&cacheDirFlag, "cache-dir", "", "Override external tailored specialist cache directory.")
	common.bind(cmd.Flags(), "Output ranked matches as JSON.")
	return cmd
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

			rows := make([][3]string, 0, len(res.UpdatedFiles)+len(res.UnchangedFiles)+len(res.Warnings)+2)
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
	return parseStrictHarnessFlags(rawValues)
}

func parseStrictHarnessFlags(rawValues []string) ([]string, error) {
	out := make([]string, 0, len(rawValues))
	for _, item := range rawValues {
		for _, part := range strings.Split(item, ",") {
			cleaned := strings.TrimSpace(part)
			if cleaned == "" {
				return nil, &skills.SkillsError{Msg: "harness ID must be non-empty"}
			}
			out = append(out, cleaned)
		}
	}
	if len(out) == 0 {
		return nil, &skills.SkillsError{Msg: "at least one harness must be specified"}
	}
	return out, nil
}
