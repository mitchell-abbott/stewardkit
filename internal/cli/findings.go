package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

type findingsJSONPayload struct {
	OK               bool   `json:"ok"`
	Action           string `json:"action"`
	Mode             string `json:"mode"`
	StateMode        string `json:"state_mode"`
	StorageMode      string `json:"storage_mode"`
	File             string `json:"file"`
	ArchiveFile      string `json:"archive_file"`
	Branch           string `json:"branch"`
	FindingID        string `json:"finding_id"`
	Status           string `json:"status"`
	Timestamp        string `json:"timestamp"`
	CreatedFile      bool   `json:"created_file"`
	UpdatedExisting  bool   `json:"updated_existing"`
	ArchivedCount    int    `json:"archived_count"`
	Deleted          bool   `json:"deleted"`
	Written          bool   `json:"written"`
	DryRun           bool   `json:"dry_run"`
	RenderedMarkdown string `json:"rendered_markdown"`
	Detail           string `json:"detail"`
}

type findingsListJSONPayload struct {
	OK                        bool                   `json:"ok"`
	Mode                      string                 `json:"mode"`
	StateMode                 string                 `json:"state_mode"`
	StorageMode               string                 `json:"storage_mode"`
	File                      string                 `json:"file"`
	Branch                    string                 `json:"branch"`
	Exists                    bool                   `json:"exists"`
	StatusFilter              string                 `json:"status_filter"`
	TotalCount                int                    `json:"total_count"`
	OpenCount                 int                    `json:"open_count"`
	ClosedCount               int                    `json:"closed_count"`
	DroppedCount              int                    `json:"dropped_count"`
	OpenFollowupCount         int                    `json:"open_followup_count"`
	MaxFollowupsBeforeCheckin int                    `json:"max_followups_before_checkin"`
	FollowupCheckinRequired   bool                   `json:"followup_checkin_required"`
	MissingDropReasons        []string               `json:"missing_drop_reasons"`
	Items                     []findings.FindingItem `json:"items"`
}

func (a *App) emitFindingsResult(command string, res *findings.FindingsActionResult, asJSON bool) error {
	if asJSON {
		payload := findingsJSONPayload{
			OK:               true,
			Action:           prescreens.RedactSecretsInText(res.Action),
			Mode:             prescreens.RedactSecretsInText(res.Mode),
			StateMode:        prescreens.RedactSecretsInText(res.StateMode),
			StorageMode:      prescreens.RedactSecretsInText(res.StorageMode),
			File:             prescreens.RedactSecretsInText(res.File),
			ArchiveFile:      prescreens.RedactSecretsInText(res.ArchiveFile),
			Branch:           prescreens.RedactSecretsInText(res.Branch),
			FindingID:        prescreens.RedactSecretsInText(res.FindingID),
			Status:           prescreens.RedactSecretsInText(res.Status),
			Timestamp:        prescreens.RedactSecretsInText(res.Timestamp),
			CreatedFile:      res.CreatedFile,
			UpdatedExisting:  res.UpdatedExisting,
			ArchivedCount:    res.ArchivedCount,
			Deleted:          res.Deleted,
			Written:          res.Written,
			DryRun:           res.DryRun,
			RenderedMarkdown: prescreens.RedactSecretsInText(res.RenderedMarkdown),
			Detail:           prescreens.RedactSecretsInText(res.Detail),
		}
		return a.emitCommandJSON(command, payload)
	}

	if res.StorageMode == "chat" {
		detail := res.Detail
		if detail == "" {
			detail = "global chat mode (not written)"
		}
		printTable(a.Stdout, [][3]string{{"INFO", command, detail}})
		if res.RenderedMarkdown != "" {
			fmt.Fprintln(a.Stdout, prescreens.RedactSecretsInText(sanitizeMultilineTerminalText(prescreens.RedactSecretsInText(res.RenderedMarkdown))))
		}
		return nil
	}

	prefix := "PASS"
	if res.DryRun {
		prefix = "DRY-RUN"
	}
	label := res.File
	if label == "" {
		label = command
	}
	printTable(a.Stdout, [][3]string{{prefix, label, res.Detail}})
	return nil
}

func (a *App) newFindingsCommand() *cobra.Command {
	return newParentCommand(
		"findings",
		"Deterministically list, record, drop, complete, or archive findings ledger entries.",
		a.newFindingsRecordCommand(),
		a.newFindingsDropCommand(),
		a.newFindingsCompleteCommand(),
		a.newFindingsArchiveCommand(),
		a.newFindingsListCommand(),
	)
}

type findingsActionParams struct {
	repoArg string
	homeDir string
	branch  *string
	dryRun  bool
}

func (a *App) newFindingsActionCommand(
	useName, short, branchUsage string,
	bindExtra func(cmd *cobra.Command),
	run func(ctx context.Context, p findingsActionParams) (*findings.FindingsActionResult, error),
) *cobra.Command {
	var (
		branch string
		common dryRunHomeJSONFlags
	)
	cmdName := "findings " + useName
	resultLabel := "findings_" + useName
	cmd := a.newRepoArgHomeCommand(useName+" [repo]", short, cmdName, &common.homeJSONFlags, func(cmd *cobra.Command, repoArg, homeDir string) error {
		p := findingsActionParams{
			repoArg: repoArg,
			homeDir: homeDir,
			dryRun:  common.dryRun,
		}
		applyChangedFlag(cmd.Flags(), "branch", branch, &p.branch)

		res, err := run(cmd.Context(), p)
		if err != nil {
			return a.emitError(cmdName, err, common.asJSON)
		}
		return a.emitFindingsResult(resultLabel, res, common.asJSON)
	})
	if bindExtra != nil {
		bindExtra(cmd)
	}
	cmd.Flags().StringVar(&branch, "branch", "", branchUsage)
	common.bind(cmd.Flags(), "", "Output result as JSON.")
	return cmd
}

func (a *App) newFindingsRecordCommand() *cobra.Command {
	var (
		findingID    string
		status       string
		summary      string
		triage       string
		bar          string
		branchStatus string
		step         string
	)

	return a.newFindingsActionCommand(
		"record",
		"Record or update a finding row in the configured findings ledger.",
		"Branch name override (default: auto-detected current git branch).",
		func(cmd *cobra.Command) {
			cmd.Flags().StringVar(&findingID, "id", "", "Unique finding ID.")
			cmd.Flags().StringVar(&status, "status", "", "Finding status (never deletes rows).")
			cmd.Flags().StringVar(&summary, "summary", "", "Concise finding summary.")
			cmd.Flags().StringVar(&triage, "triage", "", "Optional triage column value (e.g., Keep).")
			cmd.Flags().StringVar(&bar, "bar", "", "Optional Bar category column value.")
			cmd.Flags().StringVar(&branchStatus, "branch-status", "", "Optional status text to update in the Current Branch table.")
			cmd.Flags().StringVar(&step, "step", "", "Optional timestamped step heading to insert in the active branch section.")
			_ = cmd.MarkFlagRequired("id")
			_ = cmd.MarkFlagRequired("status")
			_ = cmd.MarkFlagRequired("summary")
		},
		func(ctx context.Context, p findingsActionParams) (*findings.FindingsActionResult, error) {
			return findings.RecordFinding(ctx, p.repoArg, findings.RecordOptions{
				FindingID:    findingID,
				Status:       status,
				Summary:      summary,
				Triage:       triage,
				Bar:          bar,
				Branch:       p.branch,
				BranchStatus: branchStatus,
				Step:         step,
				DryRun:       p.dryRun,
				HomeDir:      p.homeDir,
			})
		},
	)
}

func (a *App) newFindingsDropCommand() *cobra.Command {
	var (
		findingID string
		reason    string
		summary   string
	)

	return a.newFindingsActionCommand(
		"drop",
		"Mark a finding Dropped with a mandatory reason and timestamp (never deletes rows).",
		"Branch name override (default: auto-detected current git branch).",
		func(cmd *cobra.Command) {
			cmd.Flags().StringVar(&findingID, "id", "", "Finding ID to mark Dropped.")
			cmd.Flags().StringVar(&reason, "reason", "", "Mandatory reason for dropping the finding.")
			cmd.Flags().StringVar(&summary, "summary", "", "Optional summary override.")
			_ = cmd.MarkFlagRequired("id")
			_ = cmd.MarkFlagRequired("reason")
		},
		func(ctx context.Context, p findingsActionParams) (*findings.FindingsActionResult, error) {
			return findings.DropFinding(ctx, p.repoArg, findings.DropOptions{
				FindingID: findingID,
				Reason:    reason,
				Summary:   summary,
				Branch:    p.branch,
				DryRun:    p.dryRun,
				HomeDir:   p.homeDir,
			})
		},
	)
}

func (a *App) newFindingsCompleteCommand() *cobra.Command {
	var (
		summary     string
		mergeCommit string
		clearActive bool
	)

	return a.newFindingsActionCommand(
		"complete",
		"Stamp branch completion with timestamp, optional merge commit SHA, and summary.",
		"Branch name override (default: auto-detected current git branch).",
		func(cmd *cobra.Command) {
			cmd.Flags().StringVar(&summary, "summary", "", "Completion summary for the branch.")
			cmd.Flags().StringVar(&mergeCommit, "merge-commit", "", "Optional hexadecimal merge commit SHA (7-64 hex chars).")
			cmd.Flags().BoolVar(&clearActive, "clear-active", false, "Clear non-dropped active branch finding rows while preserving Dropped rows and reasons.")
			_ = cmd.MarkFlagRequired("summary")
		},
		func(ctx context.Context, p findingsActionParams) (*findings.FindingsActionResult, error) {
			return findings.CompleteBranch(ctx, p.repoArg, findings.CompleteOptions{
				Summary:     summary,
				Branch:      p.branch,
				MergeCommit: mergeCommit,
				ClearActive: clearActive,
				DryRun:      p.dryRun,
				HomeDir:     p.homeDir,
			})
		},
	)
}

func (a *App) newFindingsArchiveCommand() *cobra.Command {
	var (
		deleteFile bool
		keepRecent int
	)

	return a.newFindingsActionCommand(
		"archive",
		"Archive completed branch history (single-file) or archive/delete a per-branch findings file.",
		"Branch name for per-branch findings directory mode (default: current git branch).",
		func(cmd *cobra.Command) {
			cmd.Flags().BoolVar(&deleteFile, "delete", false, "Delete a per-branch findings file instead of moving to archive/ (rejected in single-file mode).")
			cmd.Flags().IntVar(&keepRecent, "keep-recent", 0, "Number of newest Completed Branches rows to retain in single-file mode (default: 0).")
		},
		func(ctx context.Context, p findingsActionParams) (*findings.FindingsActionResult, error) {
			return findings.ArchiveFindings(ctx, p.repoArg, findings.ArchiveOptions{
				Branch:     p.branch,
				Delete:     deleteFile,
				KeepRecent: keepRecent,
				DryRun:     p.dryRun,
				HomeDir:    p.homeDir,
			})
		},
	)
}

func (a *App) newFindingsListCommand() *cobra.Command {
	var (
		status string
		branch string
		common homeJSONFlags
	)

	cmd := a.newRepoArgHomeCommand(
		"list [repo]",
		"List, filter, and summarize active findings ledger entries with follow-up and drop-reason gates.",
		"findings list",
		&common,
		func(cmd *cobra.Command, repoArg, homeDir string) error {
			opts := findings.ListOptions{
				StatusFilter: status,
				HomeDir:      homeDir,
			}
			applyChangedFlag(cmd.Flags(), "branch", branch, &opts.Branch)

			res, err := findings.ListFindings(cmd.Context(), repoArg, opts)
			if err != nil {
				return a.emitError("findings list", err, common.asJSON)
			}

			if common.asJSON {
				items := res.Items
				if items == nil {
					items = []findings.FindingItem{}
				}
				return a.emitCommandJSON("findings list", findingsListJSONPayload{
					OK:                        true,
					Mode:                      prescreens.RedactSecretsInText(res.Mode),
					StateMode:                 prescreens.RedactSecretsInText(res.StateMode),
					StorageMode:               prescreens.RedactSecretsInText(res.StorageMode),
					File:                      prescreens.RedactSecretsInText(res.File),
					Branch:                    prescreens.RedactSecretsInText(res.Branch),
					Exists:                    res.Exists,
					StatusFilter:              prescreens.RedactSecretsInText(res.StatusFilter),
					TotalCount:                res.TotalCount,
					OpenCount:                 res.OpenCount,
					ClosedCount:               res.ClosedCount,
					DroppedCount:              res.DroppedCount,
					OpenFollowupCount:         res.OpenFollowupCount,
					MaxFollowupsBeforeCheckin: res.MaxFollowupsBeforeCheckin,
					FollowupCheckinRequired:   res.FollowupCheckinRequired,
					MissingDropReasons:        prescreens.RedactStringSlice(res.MissingDropReasons),
					Items:                     items,
				})
			}

			rows := make([][3]string, 0, len(res.Items)+3)
			switch res.StorageMode {
			case "excluded":
				rows = append(rows, [3]string{"INFO", "findings_list", "excluded mode (projectless.exclude_paths matched)"})
			case "chat":
				rows = append(rows, [3]string{"INFO", "findings_list", "global chat mode (no ledger file on disk)"})
			case "disabled":
				rows = append(rows, [3]string{"INFO", "findings_list", "findings ledger disabled (docs.findings is empty)"})
			default:
				summaryParts := []string{
					fmt.Sprintf("total=%d", res.TotalCount),
					fmt.Sprintf("open=%d", res.OpenCount),
					fmt.Sprintf("closed=%d", res.ClosedCount),
					fmt.Sprintf("dropped=%d", res.DroppedCount),
					fmt.Sprintf("followup=%d", res.OpenFollowupCount),
					fmt.Sprintf("filter=%s", sanitizeTerminalText(res.StatusFilter)),
				}
				if res.File != "" {
					summaryParts = append(summaryParts, "file="+sanitizeTerminalText(res.File))
				}
				if res.Branch != "" {
					summaryParts = append(summaryParts, "branch="+sanitizeTerminalText(res.Branch))
				}
				if !res.Exists {
					summaryParts = append(summaryParts, "exists=false")
				}
				rows = append(rows, [3]string{"INFO", "findings_list", strings.Join(summaryParts, " ")})
			}

			if res.FollowupCheckinRequired {
				rows = append(rows, [3]string{
					"WARN",
					"followup_checkin",
					fmt.Sprintf(
						"open_followup_count=%d exceeds max_followups_before_checkin=%d (owner check-in required)",
						res.OpenFollowupCount,
						res.MaxFollowupsBeforeCheckin,
					),
				})
			}
			if len(res.MissingDropReasons) > 0 {
				cleanIDs := make([]string, len(res.MissingDropReasons))
				for i, id := range res.MissingDropReasons {
					cleanIDs[i] = sanitizeTerminalText(id)
				}
				rows = append(rows, [3]string{
					"WARN",
					"missing_drop_reasons",
					fmt.Sprintf("dropped findings missing reason: %s", strings.Join(cleanIDs, ", ")),
				})
			}

			for _, item := range res.Items {
				detailParts := make([]string, 0, 4)
				if st := sanitizeTerminalText(item.Status); st != "" {
					detailParts = append(detailParts, "status="+st)
				}
				if tr := sanitizeTerminalText(item.Triage); tr != "" {
					detailParts = append(detailParts, "triage="+tr)
				}
				if br := sanitizeTerminalText(item.Bar); br != "" {
					detailParts = append(detailParts, "bar="+br)
				}
				if sm := sanitizeTerminalText(item.Summary); sm != "" {
					detailParts = append(detailParts, sm)
				}
				rows = append(rows, [3]string{
					strings.ToUpper(sanitizeTerminalText(item.Category)),
					sanitizeTerminalText(item.ID),
					strings.Join(detailParts, " | "),
				})
			}

			printTable(a.Stdout, rows)
			return nil
		},
	)

	cmd.Flags().StringVar(&status, "status", "all", "Filter findings by status category (all, open, closed, dropped, followup).")
	cmd.Flags().StringVar(&branch, "branch", "", "Branch name override for per-branch findings directory mode (default: auto-detected current git branch).")
	common.bind(cmd.Flags(), "Output findings list as JSON.")
	return cmd
}
