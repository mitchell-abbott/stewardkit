package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

type checkBarJSONPayload struct {
	OK                                bool                                        `json:"ok"`
	Mode                              string                                      `json:"mode"`
	Repo                              string                                      `json:"repo"`
	BaseRef                           *string                                     `json:"base_ref"`
	AllowProtected                    bool                                        `json:"allow_protected"`
	Checks                            []checks.CheckResult                        `json:"checks"`
	ProtectedViolations               []string                                    `json:"protected_violations"`
	BlockedNewViolations              []string                                    `json:"blocked_new_violations"`
	RatchetNoGrowthViolations         []checkbar.RatchetNoGrowthViolation         `json:"ratchet_no_growth_violations"`
	DocReaders                        []testparsers.DocReaderFinding              `json:"doc_readers"`
	FigureViolations                  []checkbar.FigureViolation                  `json:"figure_violations"`
	SpecialistGeneratedAtViolations   []checkbar.SpecialistGeneratedAtViolation   `json:"specialist_generated_at_violations"`
	RepoSpecialistFreshnessViolations []checkbar.RepoSpecialistFreshnessViolation `json:"repo_specialist_freshness_violations"`
	PrescreenFindings                 []prescreens.PrescreenFinding               `json:"prescreen_findings"`
	ParseErrors                       []string                                    `json:"parse_errors"`
}

func (a *App) newCheckBarCommand() *cobra.Command {
	var (
		baseFlag       string
		allowProtected bool
		staged         bool
		noPrescreens   bool
		common         homeJSONFlags
	)

	cmd := a.newRepoHomeCommand(
		"check-bar [repo]",
		"Verify Bar gates: protected_files, blocked_new_globs, ratchet_no_growth_globs, universal doc_readers, no_test_figures_in_docs, specialist_generated_at, repo_specialists_fresh, intent_propagation, git_hygiene, global_zero_footprint, unconfirmed_intent, real_cases_only, findings_hygiene, and nits_hygiene.",
		"check-bar",
		&common,
		func(cmd *cobra.Command, homeDir, repo string) error {
			opts := checkbar.Options{
				AllowProtected:    allowProtected,
				StagedOnly:        staged,
				IncludePrescreens: checkbar.Bool(!noPrescreens),
				HomeDir:           homeDir,
			}
			applyChangedFlag(cmd.Flags(), "base", baseFlag, &opts.BaseRef)

			report, err := checkbar.RunCheckBar(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("check-bar", err, common.asJSON)
			}

			redacted := report.RedactedCopy()

			if common.asJSON {
				return a.emitCommandJSONStatus("check-bar", checkBarJSONPayload{
					OK:                                redacted.OK,
					Mode:                              redacted.Mode,
					Repo:                              redacted.RepoRoot,
					BaseRef:                           redacted.BaseRef,
					AllowProtected:                    redacted.AllowProtected,
					Checks:                            redacted.Checks,
					ProtectedViolations:               redacted.ProtectedViolations,
					BlockedNewViolations:              redacted.BlockedNewViolations,
					RatchetNoGrowthViolations:         redacted.RatchetNoGrowthViolations,
					DocReaders:                        redacted.DocReaders,
					FigureViolations:                  redacted.FigureViolations,
					SpecialistGeneratedAtViolations:   redacted.SpecialistGeneratedAtViolations,
					RepoSpecialistFreshnessViolations: redacted.RepoSpecialistFreshnessViolations,
					PrescreenFindings:                 redacted.PrescreenFindings,
					ParseErrors:                       redacted.ParseErrors,
				}, redacted.OK)
			}

			rows := make([][3]string, 0,
				len(redacted.Checks)+
					len(redacted.ProtectedViolations)+
					len(redacted.BlockedNewViolations)+
					len(redacted.RatchetNoGrowthViolations)+
					len(redacted.DocReaders)+
					len(redacted.FigureViolations)+
					len(redacted.SpecialistGeneratedAtViolations)+
					len(redacted.RepoSpecialistFreshnessViolations)+
					len(redacted.PrescreenFindings)+
					len(redacted.ParseErrors),
			)
			for _, c := range redacted.Checks {
				rows = append(rows, [3]string{c.Status, c.Name, c.Detail})
			}
			protRowStatus := checks.StatusFail
			if redacted.AllowProtected {
				protRowStatus = checks.StatusWarn
			}
			for _, p := range redacted.ProtectedViolations {
				rows = append(rows, [3]string{protRowStatus, "protected_file", p})
			}
			for _, p := range redacted.BlockedNewViolations {
				rows = append(rows, [3]string{protRowStatus, "blocked_new_glob", p})
			}
			for _, rv := range redacted.RatchetNoGrowthViolations {
				var detail string
				if rv.Binary {
					detail = fmt.Sprintf("%s (binary)", rv.Path)
				} else {
					detail = fmt.Sprintf("%s (+%d/-%d, net +%d)", rv.Path, rv.Added, rv.Deleted, rv.NetDelta)
				}
				rows = append(rows, [3]string{protRowStatus, "ratchet_no_growth_glob", detail})
			}
			for _, dr := range redacted.DocReaders {
				rows = append(rows, [3]string{
					checks.StatusFail,
					"doc_reader",
					fmt.Sprintf("%s::%s (line %d, %s) reads %s", dr.File, dr.TestName, dr.Line, dr.Language, dr.DocRef),
				})
			}
			for _, fv := range redacted.FigureViolations {
				rows = append(rows, [3]string{
					checks.StatusFail,
					"figure_violation",
					fmt.Sprintf("%s:%d [%s] %s \u2014 %s", fv.File, fv.Line, fv.Reason, checkbar.PythonReprString(fv.Match), fv.Excerpt),
				})
			}
			for _, sv := range redacted.SpecialistGeneratedAtViolations {
				detail := fmt.Sprintf("%s \u2014 %s", sv.File, sv.Reason)
				if sv.BaseGeneratedAt != "" || sv.CurrentGeneratedAt != "" {
					detail = fmt.Sprintf("%s (base: %q, current: %q)", detail, prescreens.RedactSecretsInText(sv.BaseGeneratedAt), prescreens.RedactSecretsInText(sv.CurrentGeneratedAt))
				}
				rows = append(rows, [3]string{
					checks.StatusFail,
					"specialist_generated_at",
					detail,
				})
			}
			for _, rv := range redacted.RepoSpecialistFreshnessViolations {
				detail := fmt.Sprintf("%s [%s] \u2014 %s", rv.File, rv.Freshness, rv.Reason)
				if rv.Domain != "" {
					detail = fmt.Sprintf("%s (domain: %s, %s) \u2014 %s", rv.File, rv.Domain, rv.Freshness, rv.Reason)
				}
				rows = append(rows, [3]string{
					checks.StatusFail,
					"repo_specialists_fresh",
					detail,
				})
			}
			for _, pf := range redacted.PrescreenFindings {
				rows = append(rows, [3]string{
					pf.Severity,
					"prescreen:" + pf.Category,
					fmt.Sprintf("%s [%s] %s (%s)", pf.Location(), pf.RuleID, pf.Summary, pf.Snippet),
				})
			}
			for _, errMsg := range redacted.ParseErrors {
				rows = append(rows, [3]string{checks.StatusFail, "parse_error", errMsg})
			}

			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	)

	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to diff against for protected_files, blocked_new_globs, ratchet_no_growth_globs, specialist_generated_at, intent_propagation, and static pre-screens (default: configured git.default_branch).")
	cmd.Flags().BoolVar(&allowProtected, "allow-protected", false, "Downgrade modified bar.protected_files, bar.blocked_new_globs, and bar.ratchet_no_growth_globs violations from FAIL to WARN after explicit owner approval.")
	cmd.Flags().BoolVar(&staged, "staged", false, "Scope diff-based Bar gates and static pre-screens strictly to staged index changes (ignoring unstaged working-tree edits).")
	cmd.Flags().BoolVar(&noPrescreens, "no-prescreens", false, "Skip static pre-screens (secret_scan, python_compat, perf_prescreen, dedup_prescreen).")
	common.bind(cmd.Flags(), "Output check-bar results as JSON.")
	return cmd
}
