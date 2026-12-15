package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

type tailorBriefJSONPayload struct {
	OK            bool                       `json:"ok"`
	Domain        string                     `json:"domain"`
	Kind          skills.DomainKind          `json:"kind"`
	Storage       skills.TailoredStorageKind `json:"storage"`
	TargetPath    string                     `json:"target_path"`
	OutPath       string                     `json:"out_path,omitempty"`
	Fingerprint   skills.TailorFingerprint   `json:"fingerprint"`
	Context       *skills.RepoContextPacket  `json:"context"`
	Blueprint     skills.DomainBlueprint     `json:"blueprint"`
	ChangedFiles  []string                   `json:"changed_files"`
	Task          string                     `json:"task"`
	BriefMarkdown string                     `json:"brief_markdown"`
	Warnings      []string                   `json:"warnings"`
}

type promoteTailoredJSONPayload struct {
	OK bool `json:"ok"`
	*skills.PromoteTailoredResult
}

type cacheListJSONPayload struct {
	OK       bool                         `json:"ok"`
	CacheDir string                       `json:"cache_dir"`
	RepoID   string                       `json:"repo_id"`
	Skills   []skills.TailoredSkillRecord `json:"skills"`
	Warnings []string                     `json:"warnings"`
	Counts   map[string]int               `json:"counts"`
}

type cacheCleanJSONPayload struct {
	OK bool `json:"ok"`
	*skills.TailorCacheCleanResult
}

func (a *App) newSkillsTailorBriefCommand() *cobra.Command {
	var (
		domainFlag   string
		repoFlag     string
		baseFlag     string
		fileFlags    []string
		taskFlag     string
		storageFlag  string
		homeFlag     string
		cacheDirFlag string
		outFlag      string
		asJSON       bool
	)

	cmd := &cobra.Command{
		Use:   "tailor-brief",
		Short: "Render a deterministic Specialist Author brief grounded in the repository's live stack and policy context.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(domainFlag) == "" {
				return a.emitError("skills tailor-brief", &skills.SkillsError{Msg: "--domain is required"}, asJSON)
			}
			slug, err := skills.ValidateDomainSlug(domainFlag)
			if err != nil {
				return a.emitError("skills tailor-brief", err, asJSON)
			}

			repo, err := config.FindRepoRoot(repoFlag)
			if err != nil {
				return a.emitError("skills tailor-brief", err, asJSON)
			}
			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("skills tailor-brief", err, asJSON)
			}
			cfg, err := config.Load(cmd.Context(), repo, config.LoadOptions{HomeDir: homeDir})
			if err != nil {
				return a.emitError("skills tailor-brief", err, asJSON)
			}
			if cfg.Mode == config.ModeExcluded {
				return a.emitError("skills tailor-brief", &skills.SkillsError{Msg: "directory is excluded by user config (projectless.exclude_paths)"}, asJSON)
			}

			pkt, err := skills.InspectRepoContext(cmd.Context(), repo, cfg, skills.TailorContextOptions{})
			if err != nil {
				return a.emitError("skills tailor-brief", err, asJSON)
			}

			storeOpts := skills.TailorStoreOptions{
				RepoRoot:         pkt.RepoRoot,
				Config:           cfg,
				CacheDirOverride: cacheDirFlag,
				StorageOverride:  storageFlag,
				HomeDir:          homeDir,
			}
			targetPath, storageKind, err := skills.TailoredSkillPath(storeOpts, slug)
			if err != nil {
				return a.emitError("skills tailor-brief", err, asJSON)
			}

			explicitBase := cmd.Flags().Changed("base")
			diffFiles, err := skills.CollectTailorChangedFiles(cmd.Context(), pkt.RepoRoot, cfg, baseFlag, explicitBase)
			if err != nil {
				return a.emitError("skills tailor-brief", err, asJSON)
			}
			changedFiles := mergeUniqueStrings(diffFiles, flattenCSV(fileFlags))

			briefMD, err := skills.RenderTailorBrief(skills.TailorBriefOptions{
				Domain:       slug,
				Context:      pkt,
				Storage:      storageKind,
				TargetPath:   targetPath,
				TaskDesc:     taskFlag,
				ChangedFiles: changedFiles,
			})
			if err != nil {
				return a.emitError("skills tailor-brief", err, asJSON)
			}

			writtenPath := ""
			if cmd.Flags().Changed("out") {
				trimmedOut := strings.TrimSpace(outFlag)
				if trimmedOut == "" {
					return a.emitError("skills tailor-brief", &skills.SkillsError{Msg: "--out path must be non-empty"}, asJSON)
				}
				if strings.HasSuffix(trimmedOut, "/") || (runtime.GOOS == "windows" && strings.HasSuffix(trimmedOut, `\`)) {
					return a.emitError("skills tailor-brief", &skills.SkillsError{Msg: fmt.Sprintf("output path must not end with a path separator: %s", outFlag)}, asJSON)
				}
				expandedOut, expErr := config.ExpandUser(trimmedOut)
				if expErr != nil {
					return a.emitError("skills tailor-brief", expErr, asJSON)
				}
				saved, writeErr := fsutil.WriteFileSafelyForRepo(expandedOut, pkt.RepoRoot, []byte(briefMD))
				if writeErr != nil {
					return a.emitError("skills tailor-brief", writeErr, asJSON)
				}
				writtenPath = saved
			}

			bp := skills.BlueprintForDomain(slug)
			warnings := pkt.Warnings
			if warnings == nil {
				warnings = []string{}
			}

			if asJSON {
				payload := tailorBriefJSONPayload{
					OK:            true,
					Domain:        slug,
					Kind:          bp.Kind,
					Storage:       storageKind,
					TargetPath:    targetPath,
					OutPath:       writtenPath,
					Fingerprint:   pkt.Fingerprint,
					Context:       pkt,
					Blueprint:     bp,
					ChangedFiles:  changedFiles,
					Task:          taskFlag,
					BriefMarkdown: briefMD,
					Warnings:      warnings,
				}
				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("skills tailor-brief", err, false)
				}
				return nil
			}

			if writtenPath != "" {
				rows := [][3]string{
					{"INFO", "domain", fmt.Sprintf("%s (%s)", slug, bp.Kind)},
					{"INFO", "storage", string(storageKind)},
					{"INFO", "target", sanitizeTerminalPath(targetPath)},
					{"PASS", "written", sanitizeTerminalPath(writtenPath)},
					{"INFO", "fingerprint", fmt.Sprintf("version=%s stack=%s rules=%s",
						pkt.Fingerprint.StewardKitVersion,
						shortHashDisplay(pkt.Fingerprint.StackManifestHash),
						shortHashDisplay(pkt.Fingerprint.RulesHash),
					)},
				}
				for _, w := range warnings {
					rows = append(rows, [3]string{"WARN", "warning", w})
				}
				printTable(a.Stdout, rows)
				return nil
			}

			if _, err := io.WriteString(a.Stdout, briefMD); err != nil {
				return a.emitError("skills tailor-brief", err, false)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&domainFlag, "domain", "", "Specialist domain slug (required, e.g. backend, security-audit, payments-billing).")
	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref for collecting changed diff files (default: best-effort from git.default_branch).")
	cmd.Flags().StringArrayVar(&fileFlags, "file", nil, "Explicit changed file path(s) to include in the focus overlay (repeatable or comma-separated).")
	cmd.Flags().StringVar(&taskFlag, "task", "", "Optional active task description for the focus overlay.")
	cmd.Flags().StringVar(&storageFlag, "storage", "", "Override storage mode ('cache' or 'repo'; 'repo' requires Project Mode).")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().StringVar(&cacheDirFlag, "cache-dir", "", "Override external tailored specialist cache base directory.")
	cmd.Flags().StringVar(&outFlag, "out", "", "Write rendered brief Markdown safely to this file path.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output structured brief metadata and Markdown as JSON.")
	return cmd
}

func (a *App) newSkillsValidateCommand() *cobra.Command {
	var (
		domainFlag        string
		repoFlag          string
		homeFlag          string
		noRepo            bool
		strictFingerprint bool
		asJSON            bool
	)

	cmd := &cobra.Command{
		Use:   "validate <path>",
		Short: "Validate a tailored SKILL.md for structure, depth, stack grounding, secrets, and anti-poisoning guardrails.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("skills validate", err, asJSON)
			}
			opts := skills.ValidateTailoredOptions{
				Domain:            domainFlag,
				StrictFingerprint: strictFingerprint,
				HomeDir:           homeDir,
			}
			if !noRepo {
				repo, err := config.FindRepoRoot(repoFlag)
				if err != nil {
					return a.emitError("skills validate", err, asJSON)
				}
				opts.RepoRoot = repo
			}

			result, err := skills.ValidateTailoredSkillFile(cmd.Context(), args[0], opts)
			if err != nil {
				return a.emitError("skills validate", err, asJSON)
			}

			if asJSON {
				if err := emitJSON(a.Stdout, result); err != nil {
					return a.emitError("skills validate", err, false)
				}
				if !result.OK {
					return &exitError{code: 1, reported: true}
				}
				return nil
			}

			status := "PASS"
			if !result.OK {
				status = "FAIL"
			}
			domainLabel := result.Domain
			if domainLabel == "" {
				domainLabel = "unknown"
			}

			rows := make([][3]string, 0, 3+len(result.Errors)+len(result.Warnings))
			rows = append(rows, [3]string{
				status,
				"validate",
				fmt.Sprintf("%s (%s)", domainLabel, sanitizeTerminalPath(result.Path)),
			})
			if result.Freshness != "" {
				freshStatus := "INFO"
				if result.Freshness != skills.FreshnessFresh {
					freshStatus = "WARN"
					if strictFingerprint || result.Freshness == skills.FreshnessInvalid {
						freshStatus = "FAIL"
					}
				}
				rows = append(rows, [3]string{freshStatus, "freshness", string(result.Freshness)})
			}
			rows = append(rows, [3]string{
				"INFO",
				"sections",
				fmt.Sprintf("%d H2 section(s) found", len(result.SectionsFound)),
			})
			for _, e := range result.Errors {
				rows = append(rows, [3]string{"FAIL", e.Code, formatValidationIssue(e)})
			}
			for _, w := range result.Warnings {
				rows = append(rows, [3]string{"WARN", w.Code, formatValidationIssue(w)})
			}
			printTable(a.Stdout, rows)
			if !result.OK {
				return &exitError{code: 1, reported: true}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&domainFlag, "domain", "", "Expected specialist domain slug.")
	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Repository directory for live stack-grounding and freshness checks (default: .).")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&noRepo, "no-repo", false, "Skip repository stack-grounding and freshness checks.")
	cmd.Flags().BoolVar(&strictFingerprint, "strict-fingerprint", false, "Treat stale version, fingerprint, or TTL against --repo as validation errors.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output validation results as JSON.")
	return cmd
}

func (a *App) newSkillsPromoteCommand() *cobra.Command {
	var (
		toFlag         string
		repoFlag       string
		storageFlag    string
		harnessFlags   []string
		harnessesFlags []string
		homeFlag       string
		cacheDirFlag   string
		forceFlag      bool
		dryRunFlag     bool
		asJSON         bool
	)

	cmd := &cobra.Command{
		Use:   "promote <domain|path>",
		Short: "Promote a validated tailored skill to global harness directories or Project Mode repository storage.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			targetArg := strings.TrimSpace(args[0])
			if targetArg == "" {
				return a.emitError("skills promote", &skills.SkillsError{Msg: "promote source domain or path must be non-empty"}, asJSON)
			}

			repo, err := config.FindRepoRoot(repoFlag)
			if err != nil {
				return a.emitError("skills promote", err, asJSON)
			}
			if err := verifyCLIRepoDir(repo, repoFlag); err != nil {
				return a.emitError("skills promote", err, asJSON)
			}
			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("skills promote", err, asJSON)
			}

			cfg, err := config.Load(cmd.Context(), repo, config.LoadOptions{HomeDir: homeDir})
			if err != nil {
				return a.emitError("skills promote", err, asJSON)
			}
			if cfg.Mode == config.ModeExcluded {
				return a.emitError("skills promote", &skills.SkillsError{Msg: "directory is excluded by user config (projectless.exclude_paths)"}, asJSON)
			}

			var selectedHarnesses []string
			if cmd.Flags().Changed("harness") || cmd.Flags().Changed("harnesses") {
				combined := append(slices.Clone(harnessFlags), harnessesFlags...)
				selectedHarnesses, err = parseStrictHarnessFlags(combined)
				if err != nil {
					return a.emitError("skills promote", err, asJSON)
				}
			}

			promoteOpts := skills.PromoteTailoredOptions{
				Store: skills.TailorStoreOptions{
					RepoRoot:         repo,
					Config:           cfg,
					CacheDirOverride: cacheDirFlag,
					StorageOverride:  storageFlag,
					HomeDir:          homeDir,
				},
				Target:    toFlag,
				Harnesses: selectedHarnesses,
				HomeDir:   homeDir,
				Force:     forceFlag,
				DryRun:    dryRunFlag,
			}

			if isPromoteFilePathArg(targetArg) {
				if cmd.Flags().Changed("storage") {
					return a.emitError("skills promote", &skills.SkillsError{Msg: "cannot combine --storage with an explicit file path source"}, asJSON)
				}
				promoteOpts.SourcePath = targetArg
			} else {
				promoteOpts.Domain = targetArg
			}

			res, err := skills.PromoteTailoredSkill(promoteOpts)
			if err != nil {
				return a.emitError("skills promote", err, asJSON)
			}

			if asJSON {
				payload := promoteTailoredJSONPayload{
					OK:                    true,
					PromoteTailoredResult: res,
				}
				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("skills promote", err, false)
				}
				return nil
			}

			rows := make([][3]string, 0, len(res.Actions)+1)
			for _, act := range res.Actions {
				dest := act.Harness
				if dest == "" {
					dest = "repo"
				}
				rows = append(rows, [3]string{
					formatPromoteActionLabel(act.Status),
					dest,
					sanitizeTerminalPath(act.TargetPath),
				})
			}
			summary := fmt.Sprintf("domain=%s target=%s actions=%d", res.Domain, res.Target, len(res.Actions))
			if res.DryRun {
				summary += " (dry-run)"
			}
			rows = append(rows, [3]string{"INFO", "summary", summary})
			printTable(a.Stdout, rows)
			return nil
		},
	}

	cmd.Flags().StringVar(&toFlag, "to", "global", "Promotion destination: 'global' or 'repo' (default: global).")
	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().StringVar(&storageFlag, "storage", "", "Source store override ('cache' or 'repo') when promoting by domain.")
	cmd.Flags().StringArrayVar(&harnessFlags, "harness", nil, "Target harness ID(s) for --to global (repeatable or comma-separated).")
	cmd.Flags().StringArrayVar(&harnessesFlags, "harnesses", nil, "Alias for --harness (repeatable or comma-separated).")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().StringVar(&cacheDirFlag, "cache-dir", "", "Override tailored specialist cache base directory.")
	cmd.Flags().BoolVar(&forceFlag, "force", false, "Overwrite existing destination SKILL.md.")
	cmd.Flags().BoolVar(&dryRunFlag, "dry-run", false, "Validate and plan promotion without writing files.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output promotion result as JSON.")
	return cmd
}

func (a *App) newSkillsCacheCommand() *cobra.Command {
	var (
		repoFlag     string
		homeFlag     string
		cacheDirFlag string
		asJSON       bool
	)

	runList := func(cmd *cobra.Command, _ []string) error {
		repo, err := config.FindRepoRoot(repoFlag)
		if err != nil {
			return a.emitError("skills cache list", err, asJSON)
		}
		homeDir, err := resolveHomeFlag(homeFlag)
		if err != nil {
			return a.emitError("skills cache list", err, asJSON)
		}
		cfg, err := config.Load(cmd.Context(), repo, config.LoadOptions{HomeDir: homeDir})
		if err != nil {
			return a.emitError("skills cache list", err, asJSON)
		}
		if cfg.Mode == config.ModeExcluded {
			return a.emitError("skills cache list", &skills.SkillsError{Msg: "directory is excluded by user config (projectless.exclude_paths)"}, asJSON)
		}
		pkt, err := skills.InspectRepoContext(cmd.Context(), repo, cfg, skills.TailorContextOptions{})
		if err != nil {
			return a.emitError("skills cache list", err, asJSON)
		}
		storeOpts := skills.TailorStoreOptions{
			RepoRoot:         pkt.RepoRoot,
			Config:           cfg,
			CacheDirOverride: cacheDirFlag,
			StorageOverride:  string(skills.TailoredStorageCache),
			HomeDir:          homeDir,
		}
		cacheDir, _, err := skills.ResolveTailoredStoreDir(storeOpts)
		if err != nil {
			return a.emitError("skills cache list", err, asJSON)
		}
		records, warnings, err := skills.ListTailoredSkillsWithWarnings(storeOpts, pkt.Fingerprint)
		if err != nil {
			return a.emitError("skills cache list", err, asJSON)
		}
		if records == nil {
			records = []skills.TailoredSkillRecord{}
		}
		if warnings == nil {
			warnings = []string{}
		}

		counts := map[string]int{
			string(skills.FreshnessFresh):            0,
			string(skills.FreshnessStaleVersion):     0,
			string(skills.FreshnessStaleFingerprint): 0,
			string(skills.FreshnessStaleTTL):         0,
			string(skills.FreshnessInvalid):          0,
		}
		for _, rec := range records {
			counts[string(rec.Freshness)]++
		}

		if asJSON {
			payload := cacheListJSONPayload{
				OK:       true,
				CacheDir: cacheDir,
				RepoID:   pkt.RepoCacheID,
				Skills:   records,
				Warnings: warnings,
				Counts:   counts,
			}
			if err := emitJSON(a.Stdout, payload); err != nil {
				return a.emitError("skills cache list", err, false)
			}
			return nil
		}

		rows := make([][3]string, 0, len(records)+len(warnings)+2)
		if len(records) == 0 {
			rows = append(rows, [3]string{
				"INFO",
				"cache",
				fmt.Sprintf("no cached tailored skills for repo %s (%s)", pkt.RepoCacheID, sanitizeTerminalPath(cacheDir)),
			})
		} else {
			for _, rec := range records {
				detail := sanitizeTerminalPath(rec.Path)
				if rec.Reason != "" {
					detail = fmt.Sprintf("%s (%s)", sanitizeTerminalText(rec.Reason), detail)
				}
				rows = append(rows, [3]string{
					strings.ToUpper(string(rec.Freshness)),
					rec.Domain,
					detail,
				})
			}
			rows = append(rows, [3]string{
				"INFO",
				"summary",
				fmt.Sprintf(
					"%d cached skill(s): fresh=%d stale_version=%d stale_fingerprint=%d stale_ttl=%d invalid=%d",
					len(records),
					counts[string(skills.FreshnessFresh)],
					counts[string(skills.FreshnessStaleVersion)],
					counts[string(skills.FreshnessStaleFingerprint)],
					counts[string(skills.FreshnessStaleTTL)],
					counts[string(skills.FreshnessInvalid)],
				),
			})
		}
		for _, w := range warnings {
			rows = append(rows, [3]string{"WARN", "warning", w})
		}
		printTable(a.Stdout, rows)
		return nil
	}

	runPrune := func(cmd *cobra.Command, _ []string) error {
		repo, err := config.FindRepoRoot(repoFlag)
		if err != nil {
			return a.emitError("skills cache prune", err, asJSON)
		}
		homeDir, err := resolveHomeFlag(homeFlag)
		if err != nil {
			return a.emitError("skills cache prune", err, asJSON)
		}
		cfg, err := config.Load(cmd.Context(), repo, config.LoadOptions{HomeDir: homeDir})
		if err != nil {
			return a.emitError("skills cache prune", err, asJSON)
		}
		if cfg.Mode == config.ModeExcluded {
			return a.emitError("skills cache prune", &skills.SkillsError{Msg: "directory is excluded by user config (projectless.exclude_paths)"}, asJSON)
		}
		pkt, err := skills.InspectRepoContext(cmd.Context(), repo, cfg, skills.TailorContextOptions{})
		if err != nil {
			return a.emitError("skills cache prune", err, asJSON)
		}
		storeOpts := skills.TailorStoreOptions{
			RepoRoot:         pkt.RepoRoot,
			Config:           cfg,
			CacheDirOverride: cacheDirFlag,
			StorageOverride:  string(skills.TailoredStorageCache),
			HomeDir:          homeDir,
		}
		res, err := skills.PruneTailoredCache(storeOpts, pkt.Fingerprint)
		if err != nil {
			return a.emitError("skills cache prune", err, asJSON)
		}

		if asJSON {
			payload := cacheCleanJSONPayload{
				OK:                     true,
				TailorCacheCleanResult: res,
			}
			if err := emitJSON(a.Stdout, payload); err != nil {
				return a.emitError("skills cache prune", err, false)
			}
			return nil
		}

		rows := make([][3]string, 0, len(res.RemovedDomains)+len(res.KeptDomains)+len(res.Skipped)+1)
		for _, dom := range res.RemovedDomains {
			rows = append(rows, [3]string{"REMOVED", dom, "pruned stale/invalid cached skill"})
		}
		for _, dom := range res.KeptDomains {
			rows = append(rows, [3]string{"KEPT", dom, "fresh cached skill retained"})
		}
		for _, sk := range res.Skipped {
			rows = append(rows, [3]string{"WARN", "skipped", sk})
		}
		rows = append(rows, [3]string{
			"INFO",
			"summary",
			fmt.Sprintf("removed=%d kept=%d (%s)", len(res.RemovedDomains), len(res.KeptDomains), sanitizeTerminalPath(res.CacheDir)),
		})
		printTable(a.Stdout, rows)
		return nil
	}

	runClear := func(cmd *cobra.Command, _ []string) error {
		repo, err := config.FindRepoRoot(repoFlag)
		if err != nil {
			return a.emitError("skills cache clear", err, asJSON)
		}
		if err := verifyCLIRepoDir(repo, repoFlag); err != nil {
			return a.emitError("skills cache clear", err, asJSON)
		}
		homeDir, err := resolveHomeFlag(homeFlag)
		if err != nil {
			return a.emitError("skills cache clear", err, asJSON)
		}
		cfg, err := config.Load(cmd.Context(), repo, config.LoadOptions{HomeDir: homeDir})
		if err != nil {
			return a.emitError("skills cache clear", err, asJSON)
		}
		if cfg.Mode == config.ModeExcluded {
			return a.emitError("skills cache clear", &skills.SkillsError{Msg: "directory is excluded by user config (projectless.exclude_paths)"}, asJSON)
		}
		storeOpts := skills.TailorStoreOptions{
			RepoRoot:         repo,
			Config:           cfg,
			CacheDirOverride: cacheDirFlag,
			StorageOverride:  string(skills.TailoredStorageCache),
			HomeDir:          homeDir,
		}
		res, err := skills.ClearTailoredCache(storeOpts)
		if err != nil {
			return a.emitError("skills cache clear", err, asJSON)
		}

		if asJSON {
			payload := cacheCleanJSONPayload{
				OK:                     true,
				TailorCacheCleanResult: res,
			}
			if err := emitJSON(a.Stdout, payload); err != nil {
				return a.emitError("skills cache clear", err, false)
			}
			return nil
		}

		rows := make([][3]string, 0, len(res.RemovedDomains)+len(res.Skipped)+1)
		for _, dom := range res.RemovedDomains {
			rows = append(rows, [3]string{"REMOVED", dom, "cleared cached skill"})
		}
		for _, sk := range res.Skipped {
			rows = append(rows, [3]string{"WARN", "skipped", sk})
		}
		rows = append(rows, [3]string{
			"INFO",
			"summary",
			fmt.Sprintf("removed=%d (%s)", len(res.RemovedDomains), sanitizeTerminalPath(res.CacheDir)),
		})
		printTable(a.Stdout, rows)
		return nil
	}

	cacheCmd := &cobra.Command{
		Use:   "cache",
		Short: "Inspect, prune, or clear cached tailored specialist skills for a repository (defaults to list).",
		Args:  cobra.NoArgs,
		RunE:  runList,
	}
	cacheCmd.PersistentFlags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cacheCmd.PersistentFlags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cacheCmd.PersistentFlags().StringVar(&cacheDirFlag, "cache-dir", "", "Override tailored specialist cache base directory.")
	cacheCmd.PersistentFlags().BoolVar(&asJSON, "json", false, "Output cache results as JSON.")

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List cached tailored skills and their freshness states for a repository.",
		Args:  cobra.NoArgs,
		RunE:  runList,
	}
	pruneCmd := &cobra.Command{
		Use:   "prune",
		Short: "Remove stale and invalid cached tailored skills for a repository while keeping fresh ones.",
		Args:  cobra.NoArgs,
		RunE:  runPrune,
	}
	clearCmd := &cobra.Command{
		Use:   "clear",
		Short: "Remove all cached tailored skills for a repository without touching repository files.",
		Args:  cobra.NoArgs,
		RunE:  runClear,
	}

	cacheCmd.AddCommand(listCmd, pruneCmd, clearCmd)
	return cacheCmd
}

func mergeUniqueStrings(groups ...[]string) []string {
	out := make([]string, 0)
	seen := make(map[string]bool)
	for _, g := range groups {
		for _, raw := range g {
			s := strings.TrimSpace(raw)
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

func shortHashDisplay(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func formatValidationIssue(issue skills.ValidationIssue) string {
	if issue.Section != "" {
		return fmt.Sprintf("[%s] %s", issue.Section, issue.Message)
	}
	return issue.Message
}

func formatPromoteActionLabel(status string) string {
	switch status {
	case "promoted":
		return "PROMOTE"
	case "would_promote":
		return "WOULD_PROMOTE"
	case "overwritten":
		return "OVERWRITE"
	case "would_overwrite":
		return "WOULD_OVERWRITE"
	default:
		return strings.ToUpper(status)
	}
}

func verifyCLIRepoDir(resolvedRepo, rawArg string) error {
	info, err := os.Stat(resolvedRepo)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &skills.SkillsError{Msg: fmt.Sprintf("repository directory does not exist: %s", rawArg)}
		}
		return &skills.SkillsError{Msg: fmt.Sprintf("unable to inspect repository directory %s: %v", rawArg, err), Err: err}
	}
	if !info.IsDir() {
		return &skills.SkillsError{Msg: fmt.Sprintf("repository path is not a directory: %s", resolvedRepo)}
	}
	return nil
}

func isPromoteFilePathArg(arg string) bool {
	if strings.ContainsAny(arg, `/\`) {
		return true
	}
	if strings.HasPrefix(arg, ".") || strings.HasPrefix(arg, "~") {
		return true
	}
	if len(arg) >= 2 && ((arg[0] >= 'A' && arg[0] <= 'Z') || (arg[0] >= 'a' && arg[0] <= 'z')) && arg[1] == ':' {
		return true
	}
	return strings.HasSuffix(strings.ToLower(arg), ".md")
}
