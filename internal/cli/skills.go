package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

func (a *App) newSkillsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "skills",
		Short: "Discover, match, tailor, validate, promote, and manage specialist skills.",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return fmt.Errorf("missing subcommand for skills (available: list, match, tailor-brief, validate, promote, cache)")
		},
	}

	cmd.AddCommand(
		a.newSkillsListCommand(),
		a.newSkillsMatchCommand(),
		a.newSkillsTailorBriefCommand(),
		a.newSkillsValidateCommand(),
		a.newSkillsPromoteCommand(),
		a.newSkillsCacheCommand(),
	)
	return cmd
}

func (a *App) newSkillsListCommand() *cobra.Command {
	var (
		harnessFlags   []string
		homeFlag       string
		includeManaged bool
		asJSON         bool
	)

	cmd := &cobra.Command{
		Use:   "list [repo]",
		Short: "List installed specialist skills discovered across configured harnesses.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			repo, err := config.FindRepoRoot(repoArg)
			if err != nil {
				return a.emitError("skills list", err, asJSON)
			}
			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("skills list", err, asJSON)
			}

			var harnesses []string
			if cmd.Flags().Changed("harness") {
				harnesses, err = parseStrictHarnessFlags(harnessFlags)
				if err != nil {
					return a.emitError("skills list", err, asJSON)
				}
			}

			inventory, err := skills.DiscoverSkills(cmd.Context(), skills.DiscoverOptions{
				RepoRoot:       repo,
				Harnesses:      harnesses,
				HomeDir:        homeDir,
				IncludeManaged: includeManaged,
			})
			if err != nil {
				return a.emitError("skills list", err, asJSON)
			}

			if asJSON {
				if err := emitJSON(a.Stdout, inventory.ToListJSONPayload()); err != nil {
					return a.emitError("skills list", err, false)
				}
				return nil
			}

			rows := make([][3]string, 0, len(inventory.Skills)+len(inventory.Warnings)+2)
			if len(inventory.Skills) > 0 {
				for _, skill := range inventory.Skills {
					name := sanitizeTerminalText(skill.Name)
					desc := skills.SingleLineTruncate(skill.Description, 80)
					pathText := sanitizeTerminalText(skill.Path)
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
				msg := fmt.Sprintf("no specialist skills found across %d harness(es)", len(inventory.HarnessesScanned))
				if inventory.OrchestrationMode == "single-agent" {
					msg += " (advisory in single-agent mode; specialist skills not required)"
				} else if inventory.RequireSpecialistSkills {
					if inventory.OrchestrationMode == "auto" {
						msg += " (require_specialist_skills = true when delegating; not required under Phased Single-Agent Fallback)"
					} else {
						msg += " (require_specialist_skills = true)"
					}
				}
				if catalog := sanitizeTerminalText(inventory.RecommendedSpecialistCatalog); catalog != "" {
					msg += "; recommended catalog: " + catalog
				}
				rows = append(rows, [3]string{"INFO", "skills", msg})
			}

			for _, warning := range inventory.Warnings {
				rows = append(rows, [3]string{"WARN", "warning", warning})
			}
			printTable(a.Stdout, rows)
			return nil
		},
	}

	cmd.Flags().StringArrayVar(&harnessFlags, "harness", nil, "Filter to specific harness ID(s) (repeatable or comma-separated).")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&includeManaged, "include-managed", false, "Include stewardkit's managed workflow skills (steward-*).")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output discovered skills as JSON.")
	return cmd
}

func (a *App) newSkillsMatchCommand() *cobra.Command {
	var (
		fromDiff     bool
		baseFlag     string
		repoFlag     string
		limitFlag    int
		harnessFlags []string
		homeFlag     string
		asJSON       bool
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
				return a.emitError("skills match", &skills.SkillsError{Msg: "cannot combine positional query with --from-diff"}, asJSON)
			}
			if !fromDiff && !hasQuery {
				if hasQueryArgs {
					return a.emitError("skills match", &skills.SkillsError{Msg: "query must be non-empty"}, asJSON)
				}
				return a.emitError("skills match", &skills.SkillsError{Msg: "provide a non-empty query or pass --from-diff"}, asJSON)
			}
			if cmd.Flags().Changed("base") && !fromDiff {
				return a.emitError("skills match", &skills.SkillsError{Msg: "--base requires --from-diff"}, asJSON)
			}

			effectiveLimit := skills.DefaultMatchLimit
			if fromDiff {
				effectiveLimit = skills.DefaultDiffMatchLimit
			}
			if cmd.Flags().Changed("limit") {
				effectiveLimit = limitFlag
			}
			if effectiveLimit < 1 {
				return a.emitError("skills match", &skills.SkillsError{Msg: "limit must be >= 1"}, asJSON)
			}

			repo, err := config.FindRepoRoot(repoFlag)
			if err != nil {
				return a.emitError("skills match", err, asJSON)
			}
			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("skills match", err, asJSON)
			}

			var harnesses []string
			if cmd.Flags().Changed("harness") {
				harnesses, err = parseStrictHarnessFlags(harnessFlags)
				if err != nil {
					return a.emitError("skills match", err, asJSON)
				}
			}

			if fromDiff {
				opts := skills.MatchFromDiffOptions{
					Harnesses: harnesses,
					HomeDir:   homeDir,
					Limit:     skills.Int(effectiveLimit),
				}
				if cmd.Flags().Changed("base") {
					opts.BaseRef = skills.String(baseFlag)
				}
				changedPaths, routing, inventory, err := skills.MatchSkillsFromDiff(cmd.Context(), repo, opts)
				if err != nil {
					return a.emitError("skills match", err, asJSON)
				}

				if asJSON {
					payload := skills.ToDiffMatchJSONPayload(effectiveLimit, changedPaths, routing, inventory)
					if err := emitJSON(a.Stdout, payload); err != nil {
						return a.emitError("skills match", err, false)
					}
					return nil
				}

				rows := make([][3]string, 0, len(routing.Domains)+len(inventory.Warnings)+3)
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
						if dom.Matched && len(dom.Matches) > 0 {
							top := dom.Matches[0]
							rows = append(rows, [3]string{
								"MATCH",
								dom.Domain,
								fmt.Sprintf("%s (%.2f) \u2014 %s", top.Skill.Name, top.Score, top.Skill.Path),
							})
						} else {
							status := "WARN"
							if isSingleAgent {
								status = "INFO"
							}
							rows = append(rows, [3]string{
								status,
								dom.Domain,
								fmt.Sprintf("unmatched (query: %s)", dom.Query),
							})
						}
					}
					if routing.PauseRequired && !isSingleAgent {
						unmatchedCSV := strings.Join(routing.UnmatchedDomains, ", ")
						var pauseDetail string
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
						if routing.RecommendedSpecialistCatalog != "" {
							pauseDetail += "; recommended catalog: " + routing.RecommendedSpecialistCatalog
						}
						rows = append(rows, [3]string{"WARN", "pause", pauseDetail})
					}
				}
				for _, warning := range inventory.Warnings {
					rows = append(rows, [3]string{"WARN", "warning", warning})
				}
				printTable(a.Stdout, rows)
				return nil
			}

			inventory, err := skills.DiscoverSkills(cmd.Context(), skills.DiscoverOptions{
				RepoRoot:       repo,
				Harnesses:      harnesses,
				HomeDir:        homeDir,
				IncludeManaged: false,
			})
			if err != nil {
				return a.emitError("skills match", err, asJSON)
			}
			matches, err := skills.MatchSkills(query, inventory, effectiveLimit)
			if err != nil {
				return a.emitError("skills match", err, asJSON)
			}

			if asJSON {
				payload := inventory.ToMatchJSONPayload(query, effectiveLimit, matches)
				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("skills match", err, false)
				}
				return nil
			}

			rows := make([][3]string, 0, len(matches)+len(inventory.Warnings)+1)
			if len(matches) > 0 {
				for i, m := range matches {
					desc := skills.SingleLineTruncate(m.Skill.Description, 80)
					pathText := sanitizeTerminalText(m.Skill.Path)
					detail := pathText
					if desc != "" {
						detail = fmt.Sprintf("%s \u2014 %s", pathText, desc)
					}
					rows = append(rows, [3]string{fmt.Sprintf("#%d (%.2f)", i+1, m.Score), m.Skill.Name, detail})
				}
			} else {
				safeQuery := sanitizeTerminalText(query)
				msg := fmt.Sprintf("no matching specialist skills found for query %s", checkbar.PythonReprString(safeQuery))
				if inventory.OrchestrationMode == "single-agent" {
					msg += " (advisory in single-agent mode; specialist skills not required)"
				} else if inventory.RequireSpecialistSkills {
					if inventory.OrchestrationMode == "auto" {
						msg += " (require_specialist_skills = true \u2014 pause for owner approval when delegating; not required under Phased Single-Agent Fallback)"
					} else {
						msg += " (require_specialist_skills = true \u2014 pause for owner approval)"
					}
				}
				if catalog := sanitizeTerminalText(inventory.RecommendedSpecialistCatalog); catalog != "" {
					msg += "; recommended catalog: " + catalog
				}
				rows = append(rows, [3]string{"INFO", "unmatched", msg})
			}

			for _, warning := range inventory.Warnings {
				rows = append(rows, [3]string{"WARN", "warning", warning})
			}
			printTable(a.Stdout, rows)
			return nil
		},
	}

	cmd.Flags().BoolVar(&fromDiff, "from-diff", false, "Infer domains from non-exempt changed files in the current git diff and working tree.")
	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref for --from-diff (default: configured git.default_branch).")
	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().IntVar(&limitFlag, "limit", 0, "Maximum number of ranked matches to return per query/domain (default: 5, or 3 with --from-diff).")
	cmd.Flags().StringArrayVar(&harnessFlags, "harness", nil, "Filter to specific harness ID(s) (repeatable or comma-separated).")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output ranked matches as JSON.")
	return cmd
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
