package cli

import (
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/nits"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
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
	return newParentCommand(
		"nits",
		"List, log, archive, or one-way sync categorized nits to GitHub Issues.",
		a.newNitsAddCommand(),
		a.newNitsArchiveCommand(),
		a.newNitsSyncGitHubCommand(),
		a.newNitsListCommand(),
	)
}

type nitsRunContext struct {
	cmd     *cobra.Command
	cmdName string
	repoArg string
	homeDir string
	nitsDir *string
	dryRun  bool
	asJSON  bool
}

func nitsDryRunPrefix(dryRun bool) string {
	if dryRun {
		return "DRY-RUN"
	}
	return "PASS"
}

func runNitsAction[T any](
	a *App,
	rc nitsRunContext,
	runFn func() (T, error),
	jsonFn func(T) any,
	rowsFn func(T) [][3]string,
) error {
	res, err := runFn()
	if err != nil {
		return a.emitError(rc.cmdName, err, rc.asJSON)
	}
	if rc.asJSON {
		return a.emitCommandJSON(rc.cmdName, jsonFn(res))
	}
	printTable(a.Stdout, rowsFn(res))
	return nil
}

func (a *App) newNitsSubcommand(
	useName, short, nitsDirUsage, dryRunUsage, jsonUsage string,
	bindExtra func(cmd *cobra.Command),
	run func(rc nitsRunContext) error,
) *cobra.Command {
	var (
		nitsDir string
		dryRun  bool
		common  homeJSONFlags
	)
	cmdName := "nits " + useName
	cmd := a.newRepoArgHomeCommand(useName+" [repo]", short, cmdName, &common, func(cmd *cobra.Command, repoArg, homeDir string) error {
		rc := nitsRunContext{
			cmd:     cmd,
			cmdName: cmdName,
			repoArg: repoArg,
			homeDir: homeDir,
			dryRun:  dryRun,
			asJSON:  common.asJSON,
		}
		applyChangedFlag(cmd.Flags(), "nits-dir", nitsDir, &rc.nitsDir)
		return run(rc)
	})
	if bindExtra != nil {
		bindExtra(cmd)
	}
	cmd.Flags().StringVar(&nitsDir, "nits-dir", "", nitsDirUsage)
	if dryRunUsage != "" {
		cmd.Flags().BoolVar(&dryRun, "dry-run", false, dryRunUsage)
	}
	common.bind(cmd.Flags(), jsonUsage)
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
		noNewNits bool
	)

	return a.newNitsSubcommand(
		"add",
		"Deterministically append a GFM-escaped, timestamped nit to <nits_dir>/<category>.md.",
		"Relative nits directory override in Project Mode (default: [stewardkit.docs].nits_dir).",
		"Preview without writing.",
		"Output nit add result as JSON.",
		func(cmd *cobra.Command) {
			cmd.Flags().StringVar(&category, "category", "", "Nit category filename stem (e.g., style, wording, coverage, refactor, dx).")
			cmd.Flags().StringVar(&location, "location", "", "File or symbol location for the nit.")
			cmd.Flags().StringVar(&note, "note", "", "Concise description of the out-of-bar nit.")
			cmd.Flags().StringVar(&status, "status", "Open", "Nit status (default: Open).")
			cmd.Flags().StringVar(&issue, "issue", "", "Optional GitHub issue link or #NN reference.")
			cmd.Flags().StringVar(&branch, "branch", "", "Branch name for provenance suffix (default: auto-detected current git branch).")
			cmd.Flags().BoolVar(&noNewNits, "no-new-nits", false, "Fail closed when adding new nits is forbidden (e.g., during a nit-clearing pass).")
			_ = cmd.MarkFlagRequired("category")
			_ = cmd.MarkFlagRequired("location")
			_ = cmd.MarkFlagRequired("note")
		},
		func(rc nitsRunContext) error {
			return runNitsAction(
				a,
				rc,
				func() (*nits.AddNitResult, error) {
					statusCopy := status
					opts := nits.AddNitOptions{
						Category:  category,
						Location:  location,
						Note:      note,
						Status:    &statusCopy,
						Issue:     issue,
						NitsDir:   rc.nitsDir,
						NoNewNits: noNewNits,
						DryRun:    rc.dryRun,
						HomeDir:   rc.homeDir,
					}
					applyChangedFlag(rc.cmd.Flags(), "branch", branch, &opts.Branch)
					return nits.AddNit(rc.cmd.Context(), rc.repoArg, opts)
				},
				func(res *nits.AddNitResult) any {
					return nitsAddJSONPayload{
						OK:          true,
						Category:    prescreens.RedactSecretsInText(res.Category),
						File:        prescreens.RedactSecretsInText(res.File),
						Status:      prescreens.RedactSecretsInText(res.Status),
						Issue:       prescreens.RedactSecretsInText(res.Issue),
						Location:    prescreens.RedactSecretsInText(res.Location),
						Note:        prescreens.RedactSecretsInText(res.Note),
						Timestamp:   prescreens.RedactSecretsInText(res.Timestamp),
						RenderedRow: prescreens.RedactSecretsInText(res.RenderedRow),
						CreatedFile: res.CreatedFile,
						Written:     res.Written,
						DryRun:      res.DryRun,
						Mode:        prescreens.RedactSecretsInText(res.Mode),
						StateMode:   prescreens.RedactSecretsInText(res.StateMode),
					}
				},
				func(res *nits.AddNitResult) [][3]string {
					if res.Mode == "global" && res.StateMode == "chat" {
						return [][3]string{{
							"INFO",
							"nits/" + res.Category,
							fmt.Sprintf("global chat mode (not written) row=%s", res.RenderedRow),
						}}
					}
					verb := "appended"
					if res.CreatedFile {
						verb = "created"
					}
					return [][3]string{{
						nitsDryRunPrefix(res.DryRun),
						res.File,
						fmt.Sprintf("%s category=%s status=%s timestamp=%s", verb, res.Category, res.Status, res.Timestamp),
					}}
				},
			)
		},
	)
}

func (a *App) newNitsArchiveCommand() *cobra.Command {
	return a.newNitsSubcommand(
		"archive",
		"Move resolved/closed nits from <nits_dir>/<category>.md into <nits_dir>/archive/<category>.md.",
		"Relative nits directory override in Project Mode (default: [stewardkit.docs].nits_dir).",
		"Preview without writing.",
		"Output archive results as JSON.",
		nil,
		func(rc nitsRunContext) error {
			return runNitsAction(
				a,
				rc,
				func() (*nits.ArchiveResult, error) {
					return nits.ArchiveNits(rc.cmd.Context(), rc.repoArg, nits.ArchiveOptions{
						NitsDir: rc.nitsDir,
						DryRun:  rc.dryRun,
						HomeDir: rc.homeDir,
					})
				},
				func(res *nits.ArchiveResult) any {
					byCategory := make(map[string]int, len(res.ByCategory))
					for k, v := range res.ByCategory {
						byCategory[prescreens.RedactSecretsInText(k)] += v
					}
					return nitsArchiveJSONPayload{
						OK:                  true,
						NitsDir:             prescreens.RedactSecretsInText(res.NitsDir),
						DryRun:              res.DryRun,
						ArchivedCount:       res.ArchivedCount,
						DeduplicatedCount:   res.DeduplicatedCount,
						OpenRemaining:       res.OpenRemaining,
						FilesUpdated:        prescreens.RedactStringSlice(res.FilesUpdated),
						ArchiveFilesUpdated: prescreens.RedactStringSlice(res.ArchiveFilesUpdated),
						ByCategory:          byCategory,
					}
				},
				func(res *nits.ArchiveResult) [][3]string {
					prefix := nitsDryRunPrefix(res.DryRun)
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
					return rows
				},
			)
		},
	)
}

func (a *App) newNitsSyncGitHubCommand() *cobra.Command {
	var (
		githubRepo     string
		includeArchive bool
		backfillClosed bool
		noWrite        bool
	)

	return a.newNitsSubcommand(
		"sync-github",
		"One-way sync categorized nits Markdown tables to GitHub Issues via `gh`.",
		"Relative nits directory override in Project Mode (default: [stewardkit.docs].nits_dir).",
		"Preview without calling mutating `gh` commands or writing files.",
		"Output GitHub sync results as JSON.",
		func(cmd *cobra.Command) {
			cmd.Flags().StringVar(&githubRepo, "repo", "", "Target GitHub repository in OWNER/REPO format (default: detected from origin remote).")
			cmd.Flags().BoolVar(&includeArchive, "include-archive", false, "Also scan <nits_dir>/archive/*.md files.")
			cmd.Flags().BoolVar(&backfillClosed, "backfill-closed", false, "Create and immediately close GitHub issues for unlinked resolved/closed nits.")
			cmd.Flags().BoolVar(&noWrite, "no-write", false, "Do not write `#NN` issue links back to Markdown files.")
		},
		func(rc nitsRunContext) error {
			return runNitsAction(
				a,
				rc,
				func() (*nits.SyncGitHubResult, error) {
					opts := nits.SyncGitHubOptions{
						NitsDir:        rc.nitsDir,
						IncludeArchive: includeArchive,
						BackfillClosed: backfillClosed,
						NoWrite:        noWrite,
						DryRun:         rc.dryRun,
						HomeDir:        rc.homeDir,
					}
					applyChangedFlag(rc.cmd.Flags(), "repo", githubRepo, &opts.GitHubRepo)
					return nits.SyncNitsGitHub(rc.cmd.Context(), rc.repoArg, opts)
				},
				func(res *nits.SyncGitHubResult) any {
					return nitsSyncGitHubJSONPayload{
						OK:                    true,
						GitHubRepo:            prescreens.RedactSecretsInText(res.GitHubRepo),
						NitsDir:               prescreens.RedactSecretsInText(res.NitsDir),
						DryRun:                res.DryRun,
						NoWrite:               res.NoWrite,
						LabelsEnsured:         prescreens.RedactStringSlice(res.LabelsEnsured),
						Created:               prescreens.RedactStringSlice(res.Created),
						Linked:                prescreens.RedactStringSlice(res.Linked),
						Closed:                prescreens.RedactStringSlice(res.Closed),
						Unchanged:             res.Unchanged,
						SkippedUnlinkedClosed: res.SkippedUnlinkedClosed,
						StateMismatches:       prescreens.RedactStringSlice(res.StateMismatches),
						FilesUpdated:          prescreens.RedactStringSlice(res.FilesUpdated),
					}
				},
				func(res *nits.SyncGitHubResult) [][3]string {
					prefix := nitsDryRunPrefix(res.DryRun)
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
					return rows
				},
			)
		},
	)
}

func (a *App) newNitsListCommand() *cobra.Command {
	var (
		status         string
		category       string
		includeArchive bool
	)

	return a.newNitsSubcommand(
		"list",
		"List, filter, and summarize categorized nits across active and optional archive tables.",
		"Relative nits directory override (default: [stewardkit.docs].nits_dir).",
		"",
		"Output nits list as JSON.",
		func(cmd *cobra.Command) {
			cmd.Flags().StringVar(&status, "status", "all", "Filter nits by status (all, open, resolved).")
			cmd.Flags().StringVar(&category, "category", "", "Filter nits to a single category filename stem.")
			cmd.Flags().BoolVar(&includeArchive, "include-archive", false, "Also include <nits_dir>/archive/*.md files.")
		},
		func(rc nitsRunContext) error {
			return runNitsAction(
				a,
				rc,
				func() (*nits.NitsListResult, error) {
					return nits.ListNits(rc.cmd.Context(), rc.repoArg, nits.ListNitsOptions{
						StatusFilter:   status,
						Category:       category,
						NitsDir:        rc.nitsDir,
						IncludeArchive: includeArchive,
						HomeDir:        rc.homeDir,
					})
				},
				func(res *nits.NitsListResult) any {
					byCategory := make(map[string]nits.CategoryCount, len(res.ByCategory))
					for k, v := range res.ByCategory {
						rk := prescreens.RedactSecretsInText(k)
						agg := byCategory[rk]
						agg.Open += v.Open
						agg.Resolved += v.Resolved
						agg.Total += v.Total
						byCategory[rk] = agg
					}
					items := res.Items
					if items == nil {
						items = []nits.NitListItem{}
					}
					return nitsListJSONPayload{
						OK:             true,
						Mode:           prescreens.RedactSecretsInText(res.Mode),
						StateMode:      prescreens.RedactSecretsInText(res.StateMode),
						NitsDir:        prescreens.RedactSecretsInText(res.NitsDir),
						Exists:         res.Exists,
						StatusFilter:   prescreens.RedactSecretsInText(res.StatusFilter),
						CategoryFilter: prescreens.RedactSecretsInText(res.CategoryFilter),
						IncludeArchive: res.IncludeArchive,
						TotalCount:     res.TotalCount,
						OpenCount:      res.OpenCount,
						ResolvedCount:  res.ResolvedCount,
						ArchivedCount:  res.ArchivedCount,
						ByCategory:     byCategory,
						Items:          items,
					}
				},
				func(res *nits.NitsListResult) [][3]string {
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
							label = label + ":" + loc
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
					return rows
				},
			)
		},
	)
}
