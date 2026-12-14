package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/findings"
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
			Action:           res.Action,
			Mode:             res.Mode,
			StateMode:        res.StateMode,
			StorageMode:      res.StorageMode,
			File:             res.File,
			ArchiveFile:      res.ArchiveFile,
			Branch:           res.Branch,
			FindingID:        res.FindingID,
			Status:           res.Status,
			Timestamp:        res.Timestamp,
			CreatedFile:      res.CreatedFile,
			UpdatedExisting:  res.UpdatedExisting,
			ArchivedCount:    res.ArchivedCount,
			Deleted:          res.Deleted,
			Written:          res.Written,
			DryRun:           res.DryRun,
			RenderedMarkdown: res.RenderedMarkdown,
			Detail:           res.Detail,
		}
		if err := emitJSON(a.Stdout, payload); err != nil {
			return a.emitError(command, err, false)
		}
		return nil
	}

	if res.StorageMode == "chat" {
		detail := res.Detail
		if detail == "" {
			detail = "global chat mode (not written)"
		}
		printTable(a.Stdout, [][3]string{{"INFO", command, detail}})
		if res.RenderedMarkdown != "" {
			fmt.Fprintln(a.Stdout, sanitizeMultilineTerminalText(res.RenderedMarkdown))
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
	cmd := &cobra.Command{
		Use:   "findings",
		Short: "Deterministically list, record, drop, complete, or archive findings ledger entries.",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return fmt.Errorf("missing subcommand for findings (available: record, drop, complete, archive, list)")
		},
	}

	cmd.AddCommand(
		a.newFindingsRecordCommand(),
		a.newFindingsDropCommand(),
		a.newFindingsCompleteCommand(),
		a.newFindingsArchiveCommand(),
		a.newFindingsListCommand(),
	)
	return cmd
}

func (a *App) newFindingsRecordCommand() *cobra.Command {
	var (
		findingID    string
		status       string
		summary      string
		triage       string
		bar          string
		branch       string
		branchStatus string
		step         string
		dryRun       bool
		homeFlag     string
		asJSON       bool
	)

	cmd := &cobra.Command{
		Use:   "record [repo]",
		Short: "Record or update a finding row in the configured findings ledger.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("findings record", err, asJSON)
			}

			opts := findings.RecordOptions{
				FindingID:    findingID,
				Status:       status,
				Summary:      summary,
				Triage:       triage,
				Bar:          bar,
				BranchStatus: branchStatus,
				Step:         step,
				DryRun:       dryRun,
				HomeDir:      homeDir,
			}
			if cmd.Flags().Changed("branch") {
				b := branch
				opts.Branch = &b
			}

			res, err := findings.RecordFinding(cmd.Context(), repoArg, opts)
			if err != nil {
				return a.emitError("findings record", err, asJSON)
			}
			return a.emitFindingsResult("findings_record", res, asJSON)
		},
	}

	cmd.Flags().StringVar(&findingID, "id", "", "Unique finding ID.")
	cmd.Flags().StringVar(&status, "status", "", "Finding status (never deletes rows).")
	cmd.Flags().StringVar(&summary, "summary", "", "Concise finding summary.")
	cmd.Flags().StringVar(&triage, "triage", "", "Optional triage column value (e.g., Keep).")
	cmd.Flags().StringVar(&bar, "bar", "", "Optional Bar category column value.")
	cmd.Flags().StringVar(&branch, "branch", "", "Branch name override (default: auto-detected current git branch).")
	cmd.Flags().StringVar(&branchStatus, "branch-status", "", "Optional status text to update in the Current Branch table.")
	cmd.Flags().StringVar(&step, "step", "", "Optional timestamped step heading to insert in the active branch section.")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview without writing.")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output result as JSON.")

	_ = cmd.MarkFlagRequired("id")
	_ = cmd.MarkFlagRequired("status")
	_ = cmd.MarkFlagRequired("summary")
	return cmd
}

func (a *App) newFindingsDropCommand() *cobra.Command {
	var (
		findingID string
		reason    string
		summary   string
		branch    string
		dryRun    bool
		homeFlag  string
		asJSON    bool
	)

	cmd := &cobra.Command{
		Use:   "drop [repo]",
		Short: "Mark a finding Dropped with a mandatory reason and timestamp (never deletes rows).",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("findings drop", err, asJSON)
			}

			opts := findings.DropOptions{
				FindingID: findingID,
				Reason:    reason,
				Summary:   summary,
				DryRun:    dryRun,
				HomeDir:   homeDir,
			}
			if cmd.Flags().Changed("branch") {
				b := branch
				opts.Branch = &b
			}

			res, err := findings.DropFinding(cmd.Context(), repoArg, opts)
			if err != nil {
				return a.emitError("findings drop", err, asJSON)
			}
			return a.emitFindingsResult("findings_drop", res, asJSON)
		},
	}

	cmd.Flags().StringVar(&findingID, "id", "", "Finding ID to mark Dropped.")
	cmd.Flags().StringVar(&reason, "reason", "", "Mandatory reason for dropping the finding.")
	cmd.Flags().StringVar(&summary, "summary", "", "Optional summary override.")
	cmd.Flags().StringVar(&branch, "branch", "", "Branch name override (default: auto-detected current git branch).")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview without writing.")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output result as JSON.")

	_ = cmd.MarkFlagRequired("id")
	_ = cmd.MarkFlagRequired("reason")
	return cmd
}

func (a *App) newFindingsCompleteCommand() *cobra.Command {
	var (
		summary     string
		branch      string
		mergeCommit string
		dryRun      bool
		homeFlag    string
		asJSON      bool
	)

	cmd := &cobra.Command{
		Use:   "complete [repo]",
		Short: "Stamp branch completion with timestamp, optional merge commit SHA, and summary.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("findings complete", err, asJSON)
			}

			opts := findings.CompleteOptions{
				Summary:     summary,
				MergeCommit: mergeCommit,
				DryRun:      dryRun,
				HomeDir:     homeDir,
			}
			if cmd.Flags().Changed("branch") {
				b := branch
				opts.Branch = &b
			}

			res, err := findings.CompleteBranch(cmd.Context(), repoArg, opts)
			if err != nil {
				return a.emitError("findings complete", err, asJSON)
			}
			return a.emitFindingsResult("findings_complete", res, asJSON)
		},
	}

	cmd.Flags().StringVar(&summary, "summary", "", "Completion summary for the branch.")
	cmd.Flags().StringVar(&branch, "branch", "", "Branch name override (default: auto-detected current git branch).")
	cmd.Flags().StringVar(&mergeCommit, "merge-commit", "", "Optional hexadecimal merge commit SHA (7-64 hex chars).")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview without writing.")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output result as JSON.")

	_ = cmd.MarkFlagRequired("summary")
	return cmd
}

func (a *App) newFindingsArchiveCommand() *cobra.Command {
	var (
		branch     string
		deleteFile bool
		keepRecent int
		dryRun     bool
		homeFlag   string
		asJSON     bool
	)

	cmd := &cobra.Command{
		Use:   "archive [repo]",
		Short: "Archive completed branch history (single-file) or archive/delete a per-branch findings file.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("findings archive", err, asJSON)
			}

			opts := findings.ArchiveOptions{
				Delete:     deleteFile,
				KeepRecent: keepRecent,
				DryRun:     dryRun,
				HomeDir:    homeDir,
			}
			if cmd.Flags().Changed("branch") {
				b := branch
				opts.Branch = &b
			}

			res, err := findings.ArchiveFindings(cmd.Context(), repoArg, opts)
			if err != nil {
				return a.emitError("findings archive", err, asJSON)
			}
			return a.emitFindingsResult("findings_archive", res, asJSON)
		},
	}

	cmd.Flags().StringVar(&branch, "branch", "", "Branch name for per-branch findings directory mode (default: current git branch).")
	cmd.Flags().BoolVar(&deleteFile, "delete", false, "Delete a per-branch findings file instead of moving to archive/ (rejected in single-file mode).")
	cmd.Flags().IntVar(&keepRecent, "keep-recent", 0, "Number of newest Completed Branches rows to retain in single-file mode (default: 0).")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview without writing.")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output result as JSON.")
	return cmd
}

func (a *App) newFindingsListCommand() *cobra.Command {
	var (
		status   string
		branch   string
		homeFlag string
		asJSON   bool
	)

	cmd := &cobra.Command{
		Use:   "list [repo]",
		Short: "List, filter, and summarize active findings ledger entries with follow-up and drop-reason gates.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("findings list", err, asJSON)
			}

			opts := findings.ListOptions{
				StatusFilter: status,
				HomeDir:      homeDir,
			}
			if cmd.Flags().Changed("branch") {
				b := branch
				opts.Branch = &b
			}

			res, err := findings.ListFindings(cmd.Context(), repoArg, opts)
			if err != nil {
				return a.emitError("findings list", err, asJSON)
			}

			if asJSON {
				items := res.Items
				if items == nil {
					items = []findings.FindingItem{}
				}
				payload := findingsListJSONPayload{
					OK:                        true,
					Mode:                      res.Mode,
					StateMode:                 res.StateMode,
					StorageMode:               res.StorageMode,
					File:                      res.File,
					Branch:                    res.Branch,
					Exists:                    res.Exists,
					StatusFilter:              res.StatusFilter,
					TotalCount:                res.TotalCount,
					OpenCount:                 res.OpenCount,
					ClosedCount:               res.ClosedCount,
					DroppedCount:              res.DroppedCount,
					OpenFollowupCount:         res.OpenFollowupCount,
					MaxFollowupsBeforeCheckin: res.MaxFollowupsBeforeCheckin,
					FollowupCheckinRequired:   res.FollowupCheckinRequired,
					MissingDropReasons:        nonNilStrings(res.MissingDropReasons),
					Items:                     items,
				}
				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("findings list", err, false)
				}
				return nil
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
	}

	cmd.Flags().StringVar(&status, "status", "all", "Filter findings by status category (all, open, closed, dropped, followup).")
	cmd.Flags().StringVar(&branch, "branch", "", "Branch name override for per-branch findings directory mode (default: auto-detected current git branch).")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output findings list as JSON.")
	return cmd
}
