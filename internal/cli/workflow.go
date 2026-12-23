package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/delivery"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

func (a *App) newBranchCommand() *cobra.Command {
	return newParentCommand(
		"branch",
		"Manage StewardKit feature branches.",
		a.newBranchStartCommand(),
	)
}

func (a *App) newBranchStartCommand() *cobra.Command {
	var (
		baseFlag string
		common   dryRunHomeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "start <name> [repo]",
		Short: "Run branch preflight gates and create a clean feature branch from the base ref.",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 2 {
				repoArg = args[1]
			}
			homeDir, repo, err := resolveHomeAndRepoFromArg(repoArg, common.home)
			if err != nil {
				return a.emitError("branch start", err, common.asJSON)
			}

			opts := delivery.BranchStartOptions{
				Name:    args[0],
				DryRun:  common.dryRun,
				HomeDir: homeDir,
			}
			applyChangedFlag(cmd.Flags(), "base", baseFlag, &opts.BaseRef)

			report, err := delivery.StartBranch(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("branch start", err, common.asJSON)
			}

			redacted := report.RedactedCopy()
			if common.asJSON {
				return a.emitCommandJSONStatus("branch start", redacted, redacted.OK)
			}

			rows := redactedCheckRows(redacted.Checks, 2)
			summary := fmt.Sprintf("action=%s, branch=%s, base=%s", redacted.Action, redacted.Branch, redacted.BaseRef)
			if redacted.HeadSHA != "" {
				summary += fmt.Sprintf(", head=%s", redacted.HeadSHA)
			} else if redacted.BaseSHA != "" {
				summary += fmt.Sprintf(", base_sha=%s", redacted.BaseSHA)
			}
			if redacted.DryRun {
				summary = "[dry-run] " + summary
			}
			rows = append(rows,
				[3]string{"INFO", "branch", summary},
				[3]string{"INFO", "mode", fmt.Sprintf("%s (%s)", redacted.Mode, sanitizeTerminalPath(redacted.Repo))},
			)
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	}

	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to branch from (default: configured git.default_branch).")
	common.bind(cmd.Flags(), "Preview branch preflight checks without creating or switching branches.", "Output branch start results as JSON.")
	return cmd
}

func (a *App) newCheckpointCommand() *cobra.Command {
	var (
		messageFlag    string
		pathsFlag      []string
		wipFlag        bool
		allowProtected bool
		common         dryRunHomeJSONFlags
	)

	cmd := a.newRepoHomeCommand(
		"checkpoint [repo]",
		"Run pre-commit safety gates, commit staged or selected files, and push per git.push_policy.",
		"checkpoint",
		&common.homeJSONFlags,
		func(cmd *cobra.Command, homeDir, repo string) error {
			opts := delivery.CheckpointOptions{
				Message:        messageFlag,
				Paths:          pathsFlag,
				WIP:            wipFlag,
				AllowProtected: allowProtected,
				DryRun:         common.dryRun,
				HomeDir:        homeDir,
			}

			report, err := delivery.RunCheckpoint(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("checkpoint", err, common.asJSON)
			}

			redacted := report.RedactedCopy()
			if common.asJSON {
				return a.emitCommandJSONStatus("checkpoint", redacted, redacted.OK)
			}

			rows := redactedCheckRows(redacted.Checks, len(redacted.PrescreenFindings)+2)
			for _, pf := range redacted.PrescreenFindings {
				rows = append(rows, [3]string{
					pf.Severity,
					"prescreen:" + pf.Category,
					fmt.Sprintf("%s [%s] %s (%s)", pf.Location(), pf.RuleID, pf.Summary, pf.Snippet),
				})
			}
			summary := fmt.Sprintf(
				"action=%s, branch=%s, staged=%d, push_policy=%s, pushed=%t",
				redacted.Action,
				redacted.Branch,
				len(redacted.StagedFiles),
				redacted.PushPolicy,
				redacted.Pushed,
			)
			if redacted.CommitSHA != "" {
				summary += fmt.Sprintf(", commit=%s", redacted.CommitSHA)
			}
			if redacted.PushTarget != "" {
				summary += fmt.Sprintf(", push_target=%s", redacted.PushTarget)
			}
			if redacted.DryRun {
				summary = "[dry-run] " + summary
			}
			rows = append(rows, [3]string{"INFO", "checkpoint", summary})
			if redacted.PushDetail != "" {
				rows = append(rows, [3]string{"INFO", "push", prescreens.RedactSecretsInText(redacted.PushDetail)})
			}
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	)

	cmd.Flags().StringVarP(&messageFlag, "message", "m", "", "Commit message (required).")
	cmd.Flags().StringArrayVar(&pathsFlag, "paths", nil, "Path to stage before committing (repeatable as --paths <path>; omit to commit already-staged changes only).")
	cmd.Flags().BoolVar(&wipFlag, "wip", false, "Push to refs/heads/wip/<branch> when git.push_policy=every-commit.")
	cmd.Flags().BoolVar(&allowProtected, "allow-protected", false, "Downgrade modified bar.protected_files, bar.blocked_new_globs, and bar.ratchet_no_growth_globs violations from FAIL to WARN (and set STEWARDKIT_ALLOW_PROTECTED=1 for Git hooks) after explicit owner approval.")
	common.bind(cmd.Flags(), "Preview checkpoint safety gates without staging, committing, or pushing.", "Output checkpoint results as JSON.")
	return cmd
}

func (a *App) newDeliverCommand() *cobra.Command {
	var (
		baseFlag       string
		titleFlag      string
		bodyFileFlag   string
		draftFlag      bool
		labelsFlag     []string
		mergeFlag      bool
		allowProtected bool
		skipCleanup    bool
		common         dryRunHomeJSONFlags
	)

	cmd := a.newRepoHomeCommand(
		"deliver [repo]",
		"Deliver the current feature branch via pull-request or direct-merge after check-delivery clears.",
		"deliver",
		&common.homeJSONFlags,
		func(cmd *cobra.Command, homeDir, repo string) error {
			opts := delivery.DeliverOptions{
				Title:          titleFlag,
				BodyFile:       bodyFileFlag,
				Draft:          draftFlag,
				Labels:         labelsFlag,
				Merge:          mergeFlag,
				AllowProtected: allowProtected,
				SkipCleanup:    skipCleanup,
				DryRun:         common.dryRun,
				HomeDir:        homeDir,
			}
			applyChangedFlag(cmd.Flags(), "base", baseFlag, &opts.BaseRef)

			report, err := delivery.RunDeliver(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("deliver", err, common.asJSON)
			}

			redacted := report.RedactedCopy()
			if common.asJSON {
				return a.emitCommandJSONStatus("deliver", redacted, redacted.OK)
			}

			rows := redactedCheckRows(
				redacted.Checks,
				len(redacted.Warnings)+len(redacted.PlannedSteps)+len(redacted.ExecutedSteps)+1,
			)
			for _, w := range redacted.Warnings {
				rows = append(rows, [3]string{checks.StatusWarn, "warning", prescreens.RedactSecretsInText(w)})
			}
			for _, step := range redacted.PlannedSteps {
				rows = append(rows, [3]string{"INFO", "plan", prescreens.RedactSecretsInText(step)})
			}
			for _, step := range redacted.ExecutedSteps {
				rows = append(rows, [3]string{checks.StatusPass, "step", prescreens.RedactSecretsInText(step)})
			}
			summary := fmt.Sprintf(
				"action=%s, branch=%s, base=%s, mode=%s, strategy=%s, push=%s, pushed=%t, cleaned_up=%t",
				redacted.Action,
				redacted.Branch,
				redacted.BaseRef,
				redacted.DeliveryMode,
				redacted.MergeStrategy,
				redacted.PushPolicy,
				redacted.Pushed,
				redacted.CleanedUp,
			)
			if redacted.PRNumber != nil {
				summary += fmt.Sprintf(", pr=#%d", *redacted.PRNumber)
			}
			if redacted.PRURL != "" {
				summary += fmt.Sprintf(", url=%s", redacted.PRURL)
			}
			if redacted.DryRun {
				summary = "[dry-run] " + summary
			}
			rows = append(rows, [3]string{"INFO", "deliver", summary})
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	)

	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to deliver against (default: configured git.default_branch).")
	cmd.Flags().StringVar(&titleFlag, "title", "", "Pull request title (applied on PR create and update via gh pr edit) or squash commit message in direct-merge mode.")
	cmd.Flags().StringVar(&bodyFileFlag, "body-file", "", "Path to a regular UTF-8 file containing the pull request body (applied on PR create and update via gh pr edit).")
	cmd.Flags().BoolVar(&draftFlag, "draft", false, "Create pull request as a draft.")
	cmd.Flags().StringArrayVar(&labelsFlag, "label", nil, "Label to apply when creating or updating a pull request via gh pr edit (repeatable).")
	cmd.Flags().BoolVar(&mergeFlag, "merge", false, "Merge the existing pull request after CI checks pass (pull-request mode).")
	cmd.Flags().BoolVar(&allowProtected, "allow-protected", false, "Downgrade modified bar.protected_files, bar.blocked_new_globs, and bar.ratchet_no_growth_globs violations from FAIL to WARN (forwarded to check-delivery and Git hooks) after explicit owner approval.")
	cmd.Flags().BoolVar(&skipCleanup, "skip-cleanup", false, "Skip post-delivery ephemeral artifact cleanup.")
	common.bind(cmd.Flags(), "Preview delivery gates and planned steps without mutating git or GitHub.", "Output delivery results as JSON.")
	return cmd
}
