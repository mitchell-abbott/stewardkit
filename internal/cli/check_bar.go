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
	OK                  bool                           `json:"ok"`
	Mode                string                         `json:"mode"`
	Repo                string                         `json:"repo"`
	BaseRef             *string                        `json:"base_ref"`
	AllowProtected      bool                           `json:"allow_protected"`
	Checks              []checks.CheckResult           `json:"checks"`
	ProtectedViolations []string                       `json:"protected_violations"`
	DocReaders          []testparsers.DocReaderFinding `json:"doc_readers"`
	FigureViolations    []checkbar.FigureViolation     `json:"figure_violations"`
	PrescreenFindings   []prescreens.PrescreenFinding  `json:"prescreen_findings"`
	ParseErrors         []string                       `json:"parse_errors"`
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
		Short: "Verify Bar gates: protected_files, universal doc_readers, and no_test_figures_in_docs.",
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

			redactedChecks := make([]checks.CheckResult, len(report.Checks))
			for i, c := range report.Checks {
				c.Detail = prescreens.RedactSecretsInText(c.Detail)
				redactedChecks[i] = c
			}

			redactedFindings := make([]prescreens.PrescreenFinding, len(report.PrescreenFindings))
			for i, pf := range report.PrescreenFindings {
				pf.Summary = prescreens.RedactSecretsInText(pf.Summary)
				pf.Snippet = prescreens.RedactSecretsInText(pf.Snippet)
				redactedFindings[i] = pf
			}

			if asJSON {
				payload := checkBarJSONPayload{
					OK:                  report.OK,
					Mode:                report.Mode,
					Repo:                report.RepoRoot,
					BaseRef:             report.BaseRef,
					AllowProtected:      report.AllowProtected,
					Checks:              redactedChecks,
					ProtectedViolations: report.ProtectedViolations,
					DocReaders:          report.DocReaders,
					FigureViolations:    report.FigureViolations,
					PrescreenFindings:   redactedFindings,
					ParseErrors:         report.ParseErrors,
				}
				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("check-bar", err, false)
				}
				if !report.OK {
					return &exitError{code: 1, reported: true}
				}
				return nil
			}

			rows := make([][3]string, 0,
				len(report.Checks)+
					len(report.ProtectedViolations)+
					len(report.DocReaders)+
					len(report.FigureViolations)+
					len(redactedFindings)+
					len(report.ParseErrors),
			)
			for _, c := range redactedChecks {
				rows = append(rows, [3]string{c.Status, c.Name, c.Detail})
			}
			protRowStatus := checks.StatusFail
			if report.AllowProtected {
				protRowStatus = checks.StatusWarn
			}
			for _, p := range report.ProtectedViolations {
				rows = append(rows, [3]string{protRowStatus, "protected_file", p})
			}
			for _, dr := range report.DocReaders {
				rows = append(rows, [3]string{
					checks.StatusFail,
					"doc_reader",
					fmt.Sprintf("%s::%s (line %d, %s) reads %s", dr.File, dr.TestName, dr.Line, dr.Language, dr.DocRef),
				})
			}
			for _, fv := range report.FigureViolations {
				rows = append(rows, [3]string{
					checks.StatusFail,
					"figure_violation",
					fmt.Sprintf("%s:%d [%s] %s \u2014 %s", fv.File, fv.Line, fv.Reason, checkbar.PythonReprString(fv.Match), fv.Excerpt),
				})
			}
			for _, pf := range redactedFindings {
				rows = append(rows, [3]string{
					pf.Severity,
					"prescreen:" + pf.Category,
					fmt.Sprintf("%s [%s] %s (%s)", prescreens.RedactSecretsInText(pf.Location()), pf.RuleID, pf.Summary, pf.Snippet),
				})
			}
			for _, errMsg := range report.ParseErrors {
				rows = append(rows, [3]string{checks.StatusFail, "parse_error", errMsg})
			}

			printTable(a.Stdout, rows)
			if !report.OK {
				return &exitError{code: 1, reported: true}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to diff against for protected_files (default: configured git.default_branch).")
	cmd.Flags().BoolVar(&allowProtected, "allow-protected", false, "Downgrade modified bar.protected_files from FAIL to WARN after explicit owner approval.")
	cmd.Flags().BoolVar(&noPrescreens, "no-prescreens", false, "Skip static pre-screens (secret_scan, python_compat, perf_prescreen, dedup_prescreen).")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output check-bar results as JSON.")
	return cmd
}
