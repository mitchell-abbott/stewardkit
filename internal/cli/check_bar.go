package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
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
		noPrescreens   bool
		homeFlag       string
		asJSON         bool
	)

	cmd := &cobra.Command{
		Use:   "check-bar [repo]",
		Short: "Verify Bar gates: protected_files, universal doc_readers, no_test_figures_in_docs, specialist_generated_at, repo_specialists_fresh, and intent_propagation.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("check-bar", err, asJSON)
			}

			repo, err := config.FindRepoRoot(repoArg)
			if err != nil {
				return a.emitError("check-bar", err, asJSON)
			}

			opts := checkbar.Options{
				AllowProtected:    allowProtected,
				IncludePrescreens: checkbar.Bool(!noPrescreens),
				HomeDir:           homeDir,
			}
			if cmd.Flags().Changed("base") {
				opts.BaseRef = checkbar.String(baseFlag)
			}

			report, err := checkbar.RunCheckBar(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("check-bar", err, asJSON)
			}

			redacted := report.RedactedCopy()

			if asJSON {
				payload := checkBarJSONPayload{
					OK:                                redacted.OK,
					Mode:                              redacted.Mode,
					Repo:                              redacted.RepoRoot,
					BaseRef:                           redacted.BaseRef,
					AllowProtected:                    redacted.AllowProtected,
					Checks:                            redacted.Checks,
					ProtectedViolations:               redacted.ProtectedViolations,
					DocReaders:                        redacted.DocReaders,
					FigureViolations:                  redacted.FigureViolations,
					SpecialistGeneratedAtViolations:   redacted.SpecialistGeneratedAtViolations,
					RepoSpecialistFreshnessViolations: redacted.RepoSpecialistFreshnessViolations,
					PrescreenFindings:                 redacted.PrescreenFindings,
					ParseErrors:                       redacted.ParseErrors,
				}
				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("check-bar", err, false)
				}
				if !redacted.OK {
					return &exitError{code: 1, reported: true}
				}
				return nil
			}

			rows := make([][3]string, 0,
				len(redacted.Checks)+
					len(redacted.ProtectedViolations)+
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
					detail = fmt.Sprintf("%s (base: %q, current: %q)", detail, sv.BaseGeneratedAt, sv.CurrentGeneratedAt)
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
			if !redacted.OK {
				return &exitError{code: 1, reported: true}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to diff against for protected_files, specialist_generated_at, intent_propagation, and static pre-screens (default: configured git.default_branch).")
	cmd.Flags().BoolVar(&allowProtected, "allow-protected", false, "Downgrade modified bar.protected_files from FAIL to WARN after explicit owner approval.")
	cmd.Flags().BoolVar(&noPrescreens, "no-prescreens", false, "Skip static pre-screens (secret_scan, python_compat, perf_prescreen, dedup_prescreen).")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output check-bar results as JSON.")
	return cmd
}
