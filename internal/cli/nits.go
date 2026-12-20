package cli

import (
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/nits"
)

// Unexported defined types (not `=` aliases) intentionally hide the domain
// structs' MarshalJSON methods so encoding/json serializes the outer payload's
// "ok" field alongside all promoted body fields in declaration order.
type nitsAddBody nits.AddNitResult
type nitsArchiveBody nits.ArchiveResult
type nitsSyncGitHubBody nits.SyncGitHubResult
type nitsListBody nits.NitsListResult

type nitsAddJSONPayload struct {
	OK bool `json:"ok"`
	nitsAddBody
}

type nitsArchiveJSONPayload struct {
	OK bool `json:"ok"`
	nitsArchiveBody
}

type nitsSyncGitHubJSONPayload struct {
	OK bool `json:"ok"`
	nitsSyncGitHubBody
}

type nitsListJSONPayload struct {
	OK bool `json:"ok"`
	nitsListBody
}

func (a *App) newNitsCommand() *cobra.Command {
	return newParentCommand(
		"nits",
		"List, log, resolve, lint, archive, or one-way sync categorized nits to GitHub Issues.",
		a.newNitsAddCommand(),
		a.newNitsResolveCommand(),
		a.newNitsLintCommand(),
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
		category       string
		location       string
		note           string
		status         string
		issue          string
		branch         string
		noNewNits      bool
		allowDuplicate bool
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
			cmd.Flags().BoolVar(&allowDuplicate, "allow-duplicate", false, "Allow adding a nit even when an identical open nit already exists in the category.")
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
						Category:       category,
						Location:       location,
						Note:           note,
						Status:         &statusCopy,
						Issue:          issue,
						NitsDir:        rc.nitsDir,
						NoNewNits:      noNewNits,
						AllowDuplicate: allowDuplicate,
						DryRun:         rc.dryRun,
						HomeDir:        rc.homeDir,
					}
					applyChangedFlag(rc.cmd.Flags(), "branch", branch, &opts.Branch)
					return nits.AddNit(rc.cmd.Context(), rc.repoArg, opts)
				},
				func(res *nits.AddNitResult) any {
					return nitsAddJSONPayload{
						OK:          true,
						nitsAddBody: nitsAddBody(res.RedactedCopy()),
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
					if res.Deduplicated {
						return [][3]string{{
							nitsDryRunPrefix(res.DryRun),
							res.File,
							fmt.Sprintf("deduplicated existing_id=%s category=%s status=%s", res.ExistingID, res.Category, res.Status),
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

func (a *App) newNitsResolveCommand() *cobra.Command {
	var (
		category string
		status   string
		issue    string
		note     string
		nitsDir  string
		dryRun   bool
		common   homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "resolve <id> [repo]",
		Short: "Atomically mark a categorized nit as Resolved or Closed by ID.",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			homeDir, err := resolveHomeFlag(common.home)
			if err != nil {
				return a.emitError("nits resolve", err, common.asJSON)
			}
			repoArg := resolveRepoArg(args[1:])
			opts := nits.ResolveOptions{
				ID:       args[0],
				Category: category,
				Status:   status,
				Issue:    issue,
				Note:     note,
				DryRun:   dryRun,
				HomeDir:  homeDir,
			}
			applyChangedFlag(cmd.Flags(), "nits-dir", nitsDir, &opts.NitsDir)

			res, err := nits.ResolveNit(cmd.Context(), repoArg, opts)
			if err != nil {
				return a.emitError("nits resolve", err, common.asJSON)
			}
			redacted := res.RedactedCopy()
			if common.asJSON {
				return a.emitCommandJSON("nits resolve", redacted)
			}
			detail := fmt.Sprintf("id=%s category=%s %s->%s", redacted.ID, redacted.Category, redacted.OldStatus, redacted.Status)
			if redacted.Issue != "" && redacted.Issue != "-" && redacted.Issue != "—" {
				detail += " issue=" + redacted.Issue
			}
			printTable(a.Stdout, [][3]string{{
				nitsDryRunPrefix(redacted.DryRun),
				redacted.File,
				detail,
			}})
			return nil
		},
	}

	cmd.Flags().StringVar(&category, "category", "", "Optional nit category filename stem (searches all active categories when omitted).")
	cmd.Flags().StringVar(&status, "status", "Resolved", "Target status for the nit (Resolved or Closed; default: Resolved).")
	cmd.Flags().StringVar(&issue, "issue", "", "Optional GitHub issue link or #NN reference to set on the row.")
	cmd.Flags().StringVar(&note, "note", "", "Optional resolution note to append to the nit.")
	cmd.Flags().StringVar(&nitsDir, "nits-dir", "", "Relative nits directory override in Project Mode (default: [stewardkit.docs].nits_dir).")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview without writing.")
	common.bind(cmd.Flags(), "Output nit resolve result as JSON.")
	return cmd
}

func (a *App) newNitsLintCommand() *cobra.Command {
	var strict bool

	return a.newNitsSubcommand(
		"lint",
		"Verify structural integrity, duplicate IDs/fingerprints, and exempt_review_files hygiene for categorized nits.",
		"Relative nits directory override in Project Mode (default: [stewardkit.docs].nits_dir).",
		"",
		"Output nits lint result as JSON.",
		func(cmd *cobra.Command) {
			cmd.Flags().BoolVar(&strict, "strict", false, "Promote advisory warnings (duplicate open fingerprints, exempt_review_files drift) to FAIL.")
		},
		func(rc nitsRunContext) error {
			res, err := nits.LintNits(rc.cmd.Context(), rc.repoArg, nits.LintOptions{
				Strict:  strict,
				NitsDir: rc.nitsDir,
				HomeDir: rc.homeDir,
			})
			if err != nil {
				return a.emitError(rc.cmdName, err, rc.asJSON)
			}
			redacted := res.RedactedCopy()
			if rc.asJSON {
				return a.emitCommandJSONStatus(rc.cmdName, redacted, redacted.OK)
			}

			summaryStatus := "PASS"
			if !redacted.OK {
				summaryStatus = "FAIL"
			} else if len(redacted.Issues) > 0 {
				summaryStatus = "WARN"
			}
			rows := make([][3]string, 0, 1+len(redacted.Issues))
			rows = append(rows, [3]string{
				summaryStatus,
				"nits_lint",
				sanitizeTableCell(redacted.Detail),
			})
			for _, iss := range redacted.Issues {
				detail := sanitizeTableCell(iss.Detail)
				if iss.File != "" {
					loc := sanitizeTableCell(iss.File)
					if iss.Line > 0 {
						loc = fmt.Sprintf("%s:%d", loc, iss.Line)
					}
					detail = loc + " — " + detail
				}
				rows = append(rows, [3]string{
					sanitizeTableCell(iss.Severity),
					sanitizeTableCell(iss.Code),
					detail,
				})
			}
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	)
}

func (a *App) newNitsArchiveCommand() *cobra.Command {
	var category string

	return a.newNitsSubcommand(
		"archive",
		"Move resolved/closed nits from <nits_dir>/<category>.md into <nits_dir>/archive/<category>.md.",
		"Relative nits directory override in Project Mode (default: [stewardkit.docs].nits_dir).",
		"Preview without writing.",
		"Output archive results as JSON.",
		func(cmd *cobra.Command) {
			cmd.Flags().StringVar(&category, "category", "", "Archive resolved/closed nits only from this single category filename stem.")
		},
		func(rc nitsRunContext) error {
			return runNitsAction(
				a,
				rc,
				func() (*nits.ArchiveResult, error) {
					return nits.ArchiveNits(rc.cmd.Context(), rc.repoArg, nits.ArchiveOptions{
						NitsDir:  rc.nitsDir,
						Category: category,
						DryRun:   rc.dryRun,
						HomeDir:  rc.homeDir,
					})
				},
				func(res *nits.ArchiveResult) any {
					return nitsArchiveJSONPayload{
						OK:              true,
						nitsArchiveBody: nitsArchiveBody(res.RedactedCopy()),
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
						OK:                 true,
						nitsSyncGitHubBody: nitsSyncGitHubBody(res.RedactedCopy()),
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
		unlinked       bool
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
			cmd.Flags().BoolVar(&unlinked, "unlinked", false, "Filter to open nits without a linked GitHub issue number.")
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
						UnlinkedOnly:   unlinked,
						HomeDir:        rc.homeDir,
					})
				},
				func(res *nits.NitsListResult) any {
					return nitsListJSONPayload{
						OK:           true,
						nitsListBody: nitsListBody(res.RedactedCopy()),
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
						if res.UnlinkedOnly {
							summaryParts = append(summaryParts, "unlinked=true")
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
