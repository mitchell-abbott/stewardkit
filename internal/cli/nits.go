package cli

import (
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/nits"
)

type nitsAddJSONPayload struct {
	OK          bool   `json:"ok"`
	Category    string `json:"category"`
	File        string `json:"file"`
	Status      string `json:"status"`
	Issue       string `json:"issue"`
	Location    string `json:"location"`
	Note        string `json:"note"`
	Timestamp   string `json:"timestamp"`
	RenderedRow string `json:"rendered_row"`
	CreatedFile bool   `json:"created_file"`
	Written     bool   `json:"written"`
	DryRun      bool   `json:"dry_run"`
	Mode        string `json:"mode"`
	StateMode   string `json:"state_mode"`
}

type nitsArchiveJSONPayload struct {
	OK                  bool           `json:"ok"`
	NitsDir             string         `json:"nits_dir"`
	DryRun              bool           `json:"dry_run"`
	ArchivedCount       int            `json:"archived_count"`
	DeduplicatedCount   int            `json:"deduplicated_count"`
	OpenRemaining       int            `json:"open_remaining"`
	FilesUpdated        []string       `json:"files_updated"`
	ArchiveFilesUpdated []string       `json:"archive_files_updated"`
	ByCategory          map[string]int `json:"by_category"`
}

type nitsSyncGitHubJSONPayload struct {
	OK                    bool     `json:"ok"`
	GitHubRepo            string   `json:"github_repo"`
	NitsDir               string   `json:"nits_dir"`
	DryRun                bool     `json:"dry_run"`
	NoWrite               bool     `json:"no_write"`
	LabelsEnsured         []string `json:"labels_ensured"`
	Created               []string `json:"created"`
	Linked                []string `json:"linked"`
	Closed                []string `json:"closed"`
	Unchanged             int      `json:"unchanged"`
	SkippedUnlinkedClosed int      `json:"skipped_unlinked_closed"`
	StateMismatches       []string `json:"state_mismatches"`
	FilesUpdated          []string `json:"files_updated"`
}

type nitsListJSONPayload struct {
	OK             bool                          `json:"ok"`
	Mode           string                        `json:"mode"`
	StateMode      string                        `json:"state_mode"`
	NitsDir        string                        `json:"nits_dir"`
	Exists         bool                          `json:"exists"`
	StatusFilter   string                        `json:"status_filter"`
	CategoryFilter string                        `json:"category_filter"`
	IncludeArchive bool                          `json:"include_archive"`
	TotalCount     int                           `json:"total_count"`
	OpenCount      int                           `json:"open_count"`
	ResolvedCount  int                           `json:"resolved_count"`
	ArchivedCount  int                           `json:"archived_count"`
	ByCategory     map[string]nits.CategoryCount `json:"by_category"`
	Items          []nits.NitListItem            `json:"items"`
}

func (a *App) newNitsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "nits",
		Short: "List, log, archive, or one-way sync categorized nits to GitHub Issues.",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return fmt.Errorf("missing subcommand for nits (available: add, archive, sync-github, list)")
		},
	}

	cmd.AddCommand(
		a.newNitsAddCommand(),
		a.newNitsArchiveCommand(),
		a.newNitsSyncGitHubCommand(),
		a.newNitsListCommand(),
	)
	return cmd
}

func (a *App) newNitsAddCommand() *cobra.Command {
	var (
		category  string
		location  string
		note      string
		status    string
		issue     string
		branch    string
		nitsDir   string
		noNewNits bool
		dryRun    bool
		homeFlag  string
		asJSON    bool
	)

	cmd := &cobra.Command{
		Use:   "add [repo]",
		Short: "Deterministically append a GFM-escaped, timestamped nit to <nits_dir>/<category>.md.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("nits add", err, asJSON)
			}

			statusCopy := status
			opts := nits.AddNitOptions{
				Category:  category,
				Location:  location,
				Note:      note,
				Status:    &statusCopy,
				Issue:     issue,
				NoNewNits: noNewNits,
				DryRun:    dryRun,
				HomeDir:   homeDir,
			}
			if cmd.Flags().Changed("branch") {
				b := branch
				opts.Branch = &b
			}
			if cmd.Flags().Changed("nits-dir") {
				nd := nitsDir
				opts.NitsDir = &nd
			}

			res, err := nits.AddNit(cmd.Context(), repoArg, opts)
			if err != nil {
				return a.emitError("nits add", err, asJSON)
			}

			if asJSON {
				payload := nitsAddJSONPayload{
					OK:          true,
					Category:    res.Category,
					File:        res.File,
					Status:      res.Status,
					Issue:       res.Issue,
					Location:    res.Location,
					Note:        res.Note,
					Timestamp:   res.Timestamp,
					RenderedRow: res.RenderedRow,
					CreatedFile: res.CreatedFile,
					Written:     res.Written,
					DryRun:      res.DryRun,
					Mode:        res.Mode,
					StateMode:   res.StateMode,
				}
				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("nits add", err, false)
				}
				return nil
			}

			if res.Mode == "global" && res.StateMode == "chat" {
				printTable(a.Stdout, [][3]string{{
					"INFO",
					"nits/" + res.Category,
					fmt.Sprintf("global chat mode (not written) row=%s", res.RenderedRow),
				}})
				return nil
			}

			prefix := "PASS"
			if res.DryRun {
				prefix = "DRY-RUN"
			}
			verb := "appended"
			if res.CreatedFile {
				verb = "created"
			}
			printTable(a.Stdout, [][3]string{{
				prefix,
				res.File,
				fmt.Sprintf("%s category=%s status=%s timestamp=%s", verb, res.Category, res.Status, res.Timestamp),
			}})
			return nil
		},
	}

	cmd.Flags().StringVar(&category, "category", "", "Nit category filename stem (e.g., style, wording, coverage, refactor, dx).")
	cmd.Flags().StringVar(&location, "location", "", "File or symbol location for the nit.")
	cmd.Flags().StringVar(&note, "note", "", "Concise description of the out-of-bar nit.")
	cmd.Flags().StringVar(&status, "status", "Open", "Nit status (default: Open).")
	cmd.Flags().StringVar(&issue, "issue", "", "Optional GitHub issue link or #NN reference.")
	cmd.Flags().StringVar(&branch, "branch", "", "Branch name for provenance suffix (default: auto-detected current git branch).")
	cmd.Flags().StringVar(&nitsDir, "nits-dir", "", "Relative nits directory override in Project Mode (default: [stewardkit.docs].nits_dir).")
	cmd.Flags().BoolVar(&noNewNits, "no-new-nits", false, "Fail closed when adding new nits is forbidden (e.g., during a nit-clearing pass).")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview without writing.")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output nit add result as JSON.")

	_ = cmd.MarkFlagRequired("category")
	_ = cmd.MarkFlagRequired("location")
	_ = cmd.MarkFlagRequired("note")
	return cmd
}

func (a *App) newNitsArchiveCommand() *cobra.Command {
	var (
		nitsDir  string
		dryRun   bool
		homeFlag string
		asJSON   bool
	)

	cmd := &cobra.Command{
		Use:   "archive [repo]",
		Short: "Move resolved/closed nits from <nits_dir>/<category>.md into <nits_dir>/archive/<category>.md.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("nits archive", err, asJSON)
			}

			opts := nits.ArchiveOptions{
				DryRun:  dryRun,
				HomeDir: homeDir,
			}
			if cmd.Flags().Changed("nits-dir") {
				nd := nitsDir
				opts.NitsDir = &nd
			}

			res, err := nits.ArchiveNits(cmd.Context(), repoArg, opts)
			if err != nil {
				return a.emitError("nits archive", err, asJSON)
			}

			if asJSON {
				filesUpdated := res.FilesUpdated
				if filesUpdated == nil {
					filesUpdated = []string{}
				}
				archiveFilesUpdated := res.ArchiveFilesUpdated
				if archiveFilesUpdated == nil {
					archiveFilesUpdated = []string{}
				}
				byCategory := res.ByCategory
				if byCategory == nil {
					byCategory = map[string]int{}
				}
				payload := nitsArchiveJSONPayload{
					OK:                  true,
					NitsDir:             res.NitsDir,
					DryRun:              res.DryRun,
					ArchivedCount:       res.ArchivedCount,
					DeduplicatedCount:   res.DeduplicatedCount,
					OpenRemaining:       res.OpenRemaining,
					FilesUpdated:        filesUpdated,
					ArchiveFilesUpdated: archiveFilesUpdated,
					ByCategory:          byCategory,
				}
				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("nits archive", err, false)
				}
				return nil
			}

			prefix := "PASS"
			if res.DryRun {
				prefix = "DRY-RUN"
			}
			rows := make([][3]string, 0, 1+len(res.ByCategory))
			rows = append(rows, [3]string{
				prefix,
				"nits_archive",
				fmt.Sprintf(
					"archived=%d deduplicated=%d open_remaining=%d nits_dir=%s",
					res.ArchivedCount,
					res.DeduplicatedCount,
					res.OpenRemaining,
					res.NitsDir,
				),
			})
			cats := make([]string, 0, len(res.ByCategory))
			for cat := range res.ByCategory {
				cats = append(cats, cat)
			}
			sort.Strings(cats)
			for _, cat := range cats {
				rows = append(rows, [3]string{
					prefix,
					fmt.Sprintf("archive/%s.md", cat),
					fmt.Sprintf("moved %d resolved/closed row(s)", res.ByCategory[cat]),
				})
			}
			printTable(a.Stdout, rows)
			return nil
		},
	}

	cmd.Flags().StringVar(&nitsDir, "nits-dir", "", "Relative nits directory override in Project Mode (default: [stewardkit.docs].nits_dir).")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview without writing.")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output archive results as JSON.")
	return cmd
}

func (a *App) newNitsSyncGitHubCommand() *cobra.Command {
	var (
		githubRepo     string
		nitsDir        string
		includeArchive bool
		backfillClosed bool
		noWrite        bool
		dryRun         bool
		homeFlag       string
		asJSON         bool
	)

	cmd := &cobra.Command{
		Use:   "sync-github [repo]",
		Short: "One-way sync categorized nits Markdown tables to GitHub Issues via `gh`.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("nits sync-github", err, asJSON)
			}

			opts := nits.SyncGitHubOptions{
				IncludeArchive: includeArchive,
				BackfillClosed: backfillClosed,
				NoWrite:        noWrite,
				DryRun:         dryRun,
				HomeDir:        homeDir,
			}
			if cmd.Flags().Changed("repo") {
				gr := githubRepo
				opts.GitHubRepo = &gr
			}
			if cmd.Flags().Changed("nits-dir") {
				nd := nitsDir
				opts.NitsDir = &nd
			}

			res, err := nits.SyncNitsGitHub(cmd.Context(), repoArg, opts)
			if err != nil {
				return a.emitError("nits sync-github", err, asJSON)
			}

			if asJSON {
				payload := nitsSyncGitHubJSONPayload{
					OK:                    true,
					GitHubRepo:            res.GitHubRepo,
					NitsDir:               res.NitsDir,
					DryRun:                res.DryRun,
					NoWrite:               res.NoWrite,
					LabelsEnsured:         nonNilStrings(res.LabelsEnsured),
					Created:               nonNilStrings(res.Created),
					Linked:                nonNilStrings(res.Linked),
					Closed:                nonNilStrings(res.Closed),
					Unchanged:             res.Unchanged,
					SkippedUnlinkedClosed: res.SkippedUnlinkedClosed,
					StateMismatches:       nonNilStrings(res.StateMismatches),
					FilesUpdated:          nonNilStrings(res.FilesUpdated),
				}
				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("nits sync-github", err, false)
				}
				return nil
			}

			prefix := "PASS"
			if res.DryRun {
				prefix = "DRY-RUN"
			}
			rows := make([][3]string, 0, 1+len(res.Created)+len(res.Linked)+len(res.Closed)+len(res.StateMismatches))
			rows = append(rows, [3]string{
				prefix,
				"nits_sync_github",
				fmt.Sprintf(
					"repo=%s created=%d linked=%d closed=%d unchanged=%d skipped_unlinked_closed=%d mismatches=%d",
					res.GitHubRepo,
					len(res.Created),
					len(res.Linked),
					len(res.Closed),
					res.Unchanged,
					res.SkippedUnlinkedClosed,
					len(res.StateMismatches),
				),
			})
			for _, item := range res.Created {
				rows = append(rows, [3]string{prefix, "created", item})
			}
			for _, item := range res.Linked {
				rows = append(rows, [3]string{prefix, "linked", item})
			}
			for _, item := range res.Closed {
				rows = append(rows, [3]string{prefix, "closed", item})
			}
			for _, msg := range res.StateMismatches {
				rows = append(rows, [3]string{"WARN", "state_mismatch", msg})
			}
			printTable(a.Stdout, rows)
			return nil
		},
	}

	cmd.Flags().StringVar(&githubRepo, "repo", "", "Target GitHub repository in OWNER/REPO format (default: detected from origin remote).")
	cmd.Flags().StringVar(&nitsDir, "nits-dir", "", "Relative nits directory override in Project Mode (default: [stewardkit.docs].nits_dir).")
	cmd.Flags().BoolVar(&includeArchive, "include-archive", false, "Also scan <nits_dir>/archive/*.md files.")
	cmd.Flags().BoolVar(&backfillClosed, "backfill-closed", false, "Create and immediately close GitHub issues for unlinked resolved/closed nits.")
	cmd.Flags().BoolVar(&noWrite, "no-write", false, "Do not write `#NN` issue links back to Markdown files.")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview without calling mutating `gh` commands or writing files.")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output GitHub sync results as JSON.")
	return cmd
}

func (a *App) newNitsListCommand() *cobra.Command {
	var (
		status         string
		category       string
		nitsDir        string
		includeArchive bool
		homeFlag       string
		asJSON         bool
	)

	cmd := &cobra.Command{
		Use:   "list [repo]",
		Short: "List, filter, and summarize categorized nits across active and optional archive tables.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("nits list", err, asJSON)
			}

			opts := nits.ListNitsOptions{
				StatusFilter:   status,
				Category:       category,
				IncludeArchive: includeArchive,
				HomeDir:        homeDir,
			}
			if cmd.Flags().Changed("nits-dir") {
				nd := nitsDir
				opts.NitsDir = &nd
			}

			res, err := nits.ListNits(cmd.Context(), repoArg, opts)
			if err != nil {
				return a.emitError("nits list", err, asJSON)
			}

			if asJSON {
				byCategory := res.ByCategory
				if byCategory == nil {
					byCategory = map[string]nits.CategoryCount{}
				}
				items := res.Items
				if items == nil {
					items = []nits.NitListItem{}
				}
				payload := nitsListJSONPayload{
					OK:             true,
					Mode:           res.Mode,
					StateMode:      res.StateMode,
					NitsDir:        res.NitsDir,
					Exists:         res.Exists,
					StatusFilter:   res.StatusFilter,
					CategoryFilter: res.CategoryFilter,
					IncludeArchive: res.IncludeArchive,
					TotalCount:     res.TotalCount,
					OpenCount:      res.OpenCount,
					ResolvedCount:  res.ResolvedCount,
					ArchivedCount:  res.ArchivedCount,
					ByCategory:     byCategory,
					Items:          items,
				}
				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("nits list", err, false)
				}
				return nil
			}

			rows := make([][3]string, 0, 1+len(res.ByCategory)+len(res.Items))
			switch {
			case res.Mode == "excluded":
				rows = append(rows, [3]string{"INFO", "nits_list", "excluded mode (projectless.exclude_paths matched)"})
			case res.Mode == "global" && res.StateMode == "chat" && res.NitsDir == "":
				rows = append(rows, [3]string{"INFO", "nits_list", "global chat mode (no nits directory on disk)"})
			case res.Mode == "project" && res.NitsDir == "":
				rows = append(rows, [3]string{"INFO", "nits_list", "nits directory disabled (docs.nits_dir is empty)"})
			default:
				summaryParts := []string{
					fmt.Sprintf("total=%d", res.TotalCount),
					fmt.Sprintf("open=%d", res.OpenCount),
					fmt.Sprintf("resolved=%d", res.ResolvedCount),
					fmt.Sprintf("archived=%d", res.ArchivedCount),
					fmt.Sprintf("filter=%s", sanitizeTerminalText(res.StatusFilter)),
				}
				if res.CategoryFilter != "" {
					summaryParts = append(summaryParts, "category="+sanitizeTerminalText(res.CategoryFilter))
				}
				if res.IncludeArchive {
					summaryParts = append(summaryParts, "include_archive=true")
				}
				if res.NitsDir != "" {
					summaryParts = append(summaryParts, "nits_dir="+sanitizeTerminalText(res.NitsDir))
				}
				if !res.Exists {
					summaryParts = append(summaryParts, "exists=false")
				}
				rows = append(rows, [3]string{"INFO", "nits_list", strings.Join(summaryParts, " ")})
			}

			cats := make([]string, 0, len(res.ByCategory))
			for cat := range res.ByCategory {
				cats = append(cats, cat)
			}
			sort.Strings(cats)
			for _, cat := range cats {
				cc := res.ByCategory[cat]
				rows = append(rows, [3]string{
					"CAT",
					sanitizeTerminalText(cat),
					fmt.Sprintf("open=%d resolved=%d total=%d", cc.Open, cc.Resolved, cc.Total),
				})
			}

			for _, item := range res.Items {
				tag := "OPEN"
				if item.IsResolved {
					tag = "RESOLVED"
				}
				if item.Archived {
					tag += "(ARCH)"
				}
				label := sanitizeTerminalText(item.Category)
				if loc := sanitizeTerminalText(item.Location); loc != "" {
					label = fmt.Sprintf("%s:%s", label, loc)
				}
				detailParts := make([]string, 0, 3)
				if st := sanitizeTerminalText(item.Status); st != "" {
					detailParts = append(detailParts, "status="+st)
				}
				if iss := sanitizeTerminalText(item.Issue); iss != "" && iss != "-" && iss != "—" {
					detailParts = append(detailParts, "issue="+iss)
				}
				if note := sanitizeTerminalText(item.Note); note != "" {
					detailParts = append(detailParts, note)
				}
				rows = append(rows, [3]string{
					tag,
					label,
					strings.Join(detailParts, " | "),
				})
			}

			printTable(a.Stdout, rows)
			return nil
		},
	}

	cmd.Flags().StringVar(&status, "status", "all", "Filter nits by status (all, open, resolved).")
	cmd.Flags().StringVar(&category, "category", "", "Filter nits to a single category filename stem.")
	cmd.Flags().StringVar(&nitsDir, "nits-dir", "", "Relative nits directory override (default: [stewardkit.docs].nits_dir).")
	cmd.Flags().BoolVar(&includeArchive, "include-archive", false, "Also include <nits_dir>/archive/*.md files.")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output nits list as JSON.")
	return cmd
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
