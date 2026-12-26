package cli

import (
	"context"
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
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

type blueprintsPresetsJSONPayload struct {
	OK       bool                 `json:"ok"`
	Mode     string               `json:"mode"`
	Count    int                  `json:"count"`
	Presets  []skills.SwarmPreset `json:"presets"`
	Warnings []string             `json:"warnings"`
}

func (a *App) newSkillsBlueprintsCommand() *cobra.Command {
	var (
		repoFlag     string
		cacheDirFlag string
		kindFlag     string
		presetsFlag  bool
		common       homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "blueprints",
		Short: "List all 38 canonical SDLC specialist blueprints (with live repo status) or all 7 /swarm playbook presets.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if presetsFlag && (cmd.Flags().Changed("kind") || strings.TrimSpace(kindFlag) != "") {
				return a.emitError("skills blueprints", &skills.SkillsError{Msg: "cannot combine --kind with --presets"}, common.asJSON)
			}

			if presetsFlag {
				_, _, cfg, err := loadTailorRepoConfig(cmd.Context(), repoFlag, common.home)
				if err != nil {
					return a.emitError("skills blueprints", err, common.asJSON)
				}
				presets := skills.CanonicalSwarmPresets()
				warnings := prescreens.RedactStringSlice(mergeUniqueStrings(cfg.ConfigWarnings, nil))
				if common.asJSON {
					return a.emitCommandJSON("skills blueprints", blueprintsPresetsJSONPayload{
						OK:       true,
						Mode:     cfg.Mode,
						Count:    len(presets),
						Presets:  presets,
						Warnings: warnings,
					})
				}
				rows := make([][3]string, 0, len(presets)+len(warnings)+1)
				for _, p := range presets {
					detail := fmt.Sprintf("%s | domains: %s", sanitizeTerminalText(p.Description), strings.Join(p.Domains, ", "))
					rows = append(rows, [3]string{"PRESET", p.Name, detail})
				}
				rows = append(rows, [3]string{"INFO", "summary", fmt.Sprintf("%d /swarm preset(s)", len(presets))})
				for _, w := range warnings {
					rows = append(rows, [3]string{"WARN", "warning", sanitizeTerminalText(w)})
				}
				printTable(a.Stdout, rows)
				return nil
			}

			homeDir, err := resolveHomeFlag(common.home)
			if err != nil {
				return a.emitError("skills blueprints", err, common.asJSON)
			}
			repo, err := config.FindRepoRoot(repoFlag)
			if err != nil {
				return a.emitError("skills blueprints", err, common.asJSON)
			}
			if err := verifyCLIRepoDir(repo, repoFlag); err != nil {
				return a.emitError("skills blueprints", err, common.asJSON)
			}

			res, err := skills.ListBlueprints(cmd.Context(), skills.ListBlueprintsOptions{
				RepoRoot:         repo,
				Kind:             kindFlag,
				CacheDirOverride: strings.TrimSpace(cacheDirFlag),
				HomeDir:          homeDir,
			})
			if err != nil {
				return a.emitError("skills blueprints", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSON("skills blueprints", res)
			}

			red := res.RedactedCopy()
			rows := make([][3]string, 0, len(red.Blueprints)+len(red.Warnings)+1)
			for _, entry := range red.Blueprints {
				statusLabel := strings.ToUpper(entry.Status)
				if entry.Status == "blueprint_only" {
					statusLabel = "BLUEPRINT"
				}
				detail := fmt.Sprintf(
					"%s | %s | %s/%s (floor %s/%s) | %s",
					entry.Kind,
					entry.WriteAuthority,
					entry.RecommendedModelTier,
					entry.RecommendedEffort,
					entry.MinModelTier,
					entry.MinEffort,
					skills.SingleLineTruncate(entry.Mission, 72),
				)
				if entry.BoundPath != "" {
					detail += " — " + sanitizeTerminalPath(entry.BoundPath)
				}
				rows = append(rows, [3]string{statusLabel, entry.Domain, sanitizeTerminalText(detail)})
			}
			rows = append(rows, [3]string{"INFO", "summary", fmt.Sprintf("%d blueprint(s) (%s mode)", red.Count, red.Mode)})
			for _, w := range red.Warnings {
				rows = append(rows, [3]string{"WARN", "warning", sanitizeTerminalText(w)})
			}
			printTable(a.Stdout, rows)
			return nil
		},
	}

	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().StringVar(&cacheDirFlag, "cache-dir", "", "Override external tailored specialist cache base directory.")
	cmd.Flags().StringVar(&kindFlag, "kind", "", "Filter blueprints by kind (role, stack, sdlc; cannot combine with --presets).")
	cmd.Flags().BoolVar(&presetsFlag, "presets", false, "List all 7 named /swarm SDLC playbook presets instead of individual blueprints.")
	common.bind(cmd.Flags(), "Output blueprints or presets as JSON.")
	return cmd
}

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
	OK           bool                   `json:"ok"`
	Domain       string                 `json:"domain"`
	SourcePath   string                 `json:"source_path"`
	PromotedFrom string                 `json:"promoted_from"`
	Target       string                 `json:"target"`
	DryRun       bool                   `json:"dry_run"`
	PromotedAt   string                 `json:"promoted_at"`
	Actions      []skills.PromoteAction `json:"actions"`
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
	OK             bool     `json:"ok"`
	CacheDir       string   `json:"cache_dir"`
	RemovedDomains []string `json:"removed_domains"`
	KeptDomains    []string `json:"kept_domains"`
	Skipped        []string `json:"skipped,omitempty"`
}

func (a *App) newSkillsTailorBriefCommand() *cobra.Command {
	var (
		domainFlag   string
		repoFlag     string
		baseFlag     string
		fileFlags    []string
		taskFlag     string
		storageFlag  string
		cacheDirFlag string
		outFlag      string
		common       homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "tailor-brief",
		Short: "Render a deterministic Specialist Author brief grounded in the repository's live stack and policy context.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(domainFlag) == "" {
				return a.emitError("skills tailor-brief", &skills.SkillsError{Msg: "--domain is required"}, common.asJSON)
			}
			slug, err := skills.ValidateDomainSlug(domainFlag)
			if err != nil {
				return a.emitError("skills tailor-brief", err, common.asJSON)
			}

			tailorCtx, err := loadTailorRepoContext(cmd.Context(), repoFlag, common.home)
			if err != nil {
				return a.emitError("skills tailor-brief", err, common.asJSON)
			}
			cfg, pkt := tailorCtx.cfg, tailorCtx.pkt

			storeOpts := tailorCtx.storeOptions(cacheDirFlag, storageFlag)
			targetPath, storageKind, err := skills.TailoredSkillPath(storeOpts, slug)
			if err != nil {
				return a.emitError("skills tailor-brief", err, common.asJSON)
			}

			explicitBase := cmd.Flags().Changed("base")
			diffFiles, err := skills.CollectTailorChangedFiles(cmd.Context(), pkt.RepoRoot, cfg, baseFlag, explicitBase)
			if err != nil {
				return a.emitError("skills tailor-brief", err, common.asJSON)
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
				return a.emitError("skills tailor-brief", err, common.asJSON)
			}

			writtenPath := ""
			if cmd.Flags().Changed("out") {
				trimmedOut := strings.TrimSpace(outFlag)
				if trimmedOut == "" {
					return a.emitError("skills tailor-brief", &skills.SkillsError{Msg: "--out path must be non-empty"}, common.asJSON)
				}
				if strings.HasSuffix(trimmedOut, "/") || (runtime.GOOS == "windows" && strings.HasSuffix(trimmedOut, `\`)) {
					return a.emitError("skills tailor-brief", &skills.SkillsError{Msg: fmt.Sprintf("output path must not end with a path separator: %s", outFlag)}, common.asJSON)
				}
				expandedOut, expErr := config.ExpandUser(trimmedOut)
				if expErr != nil {
					return a.emitError("skills tailor-brief", expErr, common.asJSON)
				}
				saved, writeErr := fsutil.WriteFileSafelyForRepo(expandedOut, pkt.RepoRoot, []byte(briefMD))
				if writeErr != nil {
					return a.emitError("skills tailor-brief", writeErr, common.asJSON)
				}
				writtenPath = saved
			}

			bp := skills.BlueprintForDomain(slug)
			warnings := nonNilStrings(pkt.Warnings)

			if common.asJSON {
				return a.emitCommandJSON("skills tailor-brief", tailorBriefJSONPayload{
					OK:            true,
					Domain:        prescreens.RedactSecretsInText(slug),
					Kind:          bp.Kind,
					Storage:       storageKind,
					TargetPath:    prescreens.RedactSecretsInText(targetPath),
					OutPath:       prescreens.RedactSecretsInText(writtenPath),
					Fingerprint:   pkt.Fingerprint,
					Context:       pkt,
					Blueprint:     bp,
					ChangedFiles:  prescreens.RedactStringSlice(changedFiles),
					Task:          prescreens.RedactSecretsInText(taskFlag),
					BriefMarkdown: prescreens.RedactSecretsInText(briefMD),
					Warnings:      prescreens.RedactStringSlice(warnings),
				})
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

			if _, err := io.WriteString(a.Stdout, prescreens.RedactSecretsInText(briefMD)); err != nil {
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
	cmd.Flags().StringVar(&cacheDirFlag, "cache-dir", "", "Override external tailored specialist cache base directory.")
	cmd.Flags().StringVar(&outFlag, "out", "", "Write rendered brief Markdown safely to this file path.")
	common.bind(cmd.Flags(), "Output structured brief metadata and Markdown as JSON.")
	return cmd
}

func (a *App) newSkillsValidateCommand() *cobra.Command {
	var (
		domainFlag        string
		repoFlag          string
		noRepo            bool
		strictFingerprint bool
		allRepo           bool
		allCache          bool
		cacheDirFlag      string
		common            homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "validate [<path>]",
		Short: "Validate a tailored SKILL.md (or all repo/cache specialists via --all-repo / --all-cache) for structure, depth, stack grounding, secrets, and anti-poisoning guardrails.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if allRepo && allCache {
				return errors.New("cannot combine --all-repo and --all-cache")
			}
			batchMode := allRepo || allCache
			if batchMode {
				if len(args) > 0 {
					return errors.New("cannot pass a positional <path> alongside --all-repo or --all-cache")
				}
				if cmd.Flags().Changed("domain") || strings.TrimSpace(domainFlag) != "" {
					return errors.New("cannot combine --domain with --all-repo or --all-cache")
				}
				if noRepo {
					return errors.New("cannot combine --no-repo with --all-repo or --all-cache")
				}
				if allRepo && (cmd.Flags().Changed("cache-dir") || strings.TrimSpace(cacheDirFlag) != "") {
					return errors.New("cannot combine --cache-dir with --all-repo")
				}
			} else {
				if len(args) != 1 {
					return errors.New("accepts 1 arg(s), received 0 (pass <path>, or use --all-repo / --all-cache)")
				}
				if cmd.Flags().Changed("cache-dir") || strings.TrimSpace(cacheDirFlag) != "" {
					return errors.New("--cache-dir is only valid with --all-cache")
				}
			}

			homeDir, err := resolveHomeFlag(common.home)
			if err != nil {
				return a.emitError("skills validate", err, common.asJSON)
			}

			if batchMode {
				storage := skills.TailoredStorageRepo
				if allCache {
					storage = skills.TailoredStorageCache
				}
				report, err := skills.ValidateTailoredStoreBatch(cmd.Context(), skills.BatchValidationOptions{
					RepoRoot:          repoFlag,
					Storage:           storage,
					StrictFingerprint: strictFingerprint,
					CacheDirOverride:  cacheDirFlag,
					HomeDir:           homeDir,
				})
				if err != nil {
					return a.emitError("skills validate", err, common.asJSON)
				}
				if common.asJSON {
					return a.emitCommandJSONStatus("skills validate", report, report.OK)
				}

				rows := make([][3]string, 0, len(report.Results)*2+len(report.Warnings)+2)
				if report.CheckedCount == 0 {
					rows = append(rows, [3]string{
						"PASS",
						"validate",
						fmt.Sprintf("0 %s specialist(s) found (%s)", report.Storage, sanitizeTerminalPath(prescreens.RedactSecretsInText(report.TargetDir))),
					})
				} else {
					for _, entry := range report.Results {
						st := "PASS"
						if !entry.OK {
							st = "FAIL"
						}
						detail := sanitizeTerminalPath(prescreens.RedactSecretsInText(entry.Path))
						if entry.Freshness != "" {
							detail = fmt.Sprintf("%s (freshness=%s)", detail, entry.Freshness)
						}
						rows = append(rows, [3]string{st, sanitizeTerminalText(prescreens.RedactSecretsInText(entry.Domain)), detail})
						for _, e := range entry.Errors {
							rows = append(rows, [3]string{
								"FAIL",
								fmt.Sprintf("%s:%s", sanitizeTerminalText(prescreens.RedactSecretsInText(entry.Domain)), e.Code),
								sanitizeTerminalText(prescreens.RedactSecretsInText(formatValidationIssue(e))),
							})
						}
						for _, w := range entry.Warnings {
							rows = append(rows, [3]string{
								"WARN",
								fmt.Sprintf("%s:%s", sanitizeTerminalText(prescreens.RedactSecretsInText(entry.Domain)), w.Code),
								sanitizeTerminalText(prescreens.RedactSecretsInText(formatValidationIssue(w))),
							})
						}
					}
				}
				rows = append(rows, [3]string{
					"INFO",
					"summary",
					fmt.Sprintf(
						"checked=%d passed=%d failed=%d storage=%s (%s)",
						report.CheckedCount,
						report.PassedCount,
						report.FailedCount,
						report.Storage,
						sanitizeTerminalPath(prescreens.RedactSecretsInText(report.TargetDir)),
					),
				})
				for _, w := range report.Warnings {
					rows = append(rows, [3]string{"WARN", "warning", sanitizeTerminalText(prescreens.RedactSecretsInText(w))})
				}
				printTable(a.Stdout, rows)
				return statusExitError(report.OK)
			}

			opts := skills.ValidateTailoredOptions{
				Domain:            domainFlag,
				StrictFingerprint: strictFingerprint,
				HomeDir:           homeDir,
			}
			if !noRepo {
				repo, err := config.FindRepoRoot(repoFlag)
				if err != nil {
					return a.emitError("skills validate", err, common.asJSON)
				}
				opts.RepoRoot = repo
			}

			result, err := skills.ValidateTailoredSkillFile(cmd.Context(), args[0], opts)
			if err != nil {
				return a.emitError("skills validate", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSONStatus("skills validate", result, result.OK)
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
			return statusExitError(result.OK)
		},
	}

	cmd.Flags().StringVar(&domainFlag, "domain", "", "Expected specialist domain slug.")
	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Repository directory for live stack-grounding and freshness checks (default: .).")
	cmd.Flags().BoolVar(&noRepo, "no-repo", false, "Skip repository stack-grounding and freshness checks.")
	cmd.Flags().BoolVar(&strictFingerprint, "strict-fingerprint", false, "Treat stale version, fingerprint, or TTL against --repo as validation errors.")
	cmd.Flags().BoolVar(&allRepo, "all-repo", false, "Batch-validate all Project Mode repo-stored specialists under specialists.repo_dir.")
	cmd.Flags().BoolVar(&allCache, "all-cache", false, "Batch-validate all external cached specialists for the target repository.")
	cmd.Flags().StringVar(&cacheDirFlag, "cache-dir", "", "Override external tailored specialist cache base directory (valid with --all-cache).")
	common.bind(cmd.Flags(), "Output validation results as JSON.")
	return cmd
}

func (a *App) newSkillsPromoteCommand() *cobra.Command {
	var (
		toFlag         string
		repoFlag       string
		storageFlag    string
		harnessFlags   []string
		harnessesFlags []string
		cacheDirFlag   string
		forceFlag      bool
		common         dryRunHomeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "promote <domain|path>",
		Short: "Promote a validated tailored skill to global harness directories or Project Mode repository storage.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			targetArg := strings.TrimSpace(args[0])
			if targetArg == "" {
				return a.emitError("skills promote", &skills.SkillsError{Msg: "promote source domain or path must be non-empty"}, common.asJSON)
			}

			repo, homeDir, cfg, err := loadTailorRepoConfig(cmd.Context(), repoFlag, common.home)
			if err != nil {
				return a.emitError("skills promote", err, common.asJSON)
			}

			var selectedHarnesses []string
			if cmd.Flags().Changed("harness") || cmd.Flags().Changed("harnesses") {
				combined := append(slices.Clone(harnessFlags), harnessesFlags...)
				selectedHarnesses, err = skills.ParseStrictHarnessFilter(combined)
				if err != nil {
					return a.emitError("skills promote", err, common.asJSON)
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
				DryRun:    common.dryRun,
			}

			if isPromoteFilePathArg(targetArg) {
				if cmd.Flags().Changed("storage") {
					return a.emitError("skills promote", &skills.SkillsError{Msg: "cannot combine --storage with an explicit file path source"}, common.asJSON)
				}
				promoteOpts.SourcePath = targetArg
			} else {
				promoteOpts.Domain = targetArg
			}

			res, err := skills.PromoteTailoredSkill(promoteOpts)
			if err != nil {
				return a.emitError("skills promote", err, common.asJSON)
			}

			if common.asJSON {
				redacted := res.RedactedCopy()
				return a.emitCommandJSON("skills promote", promoteTailoredJSONPayload{
					OK:           true,
					Domain:       redacted.Domain,
					SourcePath:   redacted.SourcePath,
					PromotedFrom: redacted.PromotedFrom,
					Target:       redacted.Target,
					DryRun:       redacted.DryRun,
					PromotedAt:   redacted.PromotedAt,
					Actions:      redacted.Actions,
				})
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
	cmd.Flags().StringVar(&cacheDirFlag, "cache-dir", "", "Override tailored specialist cache base directory.")
	cmd.Flags().BoolVar(&forceFlag, "force", false, "Overwrite existing destination SKILL.md.")
	common.bind(cmd.Flags(), "Validate and plan promotion without writing files.", "Output promotion result as JSON.")
	return cmd
}

func (a *App) newSkillsCacheCommand() *cobra.Command {
	var (
		repoFlag     string
		cacheDirFlag string
		common       homeJSONFlags
	)

	runList := func(cmd *cobra.Command, _ []string) error {
		tailorCtx, err := loadTailorRepoContext(cmd.Context(), repoFlag, common.home)
		if err != nil {
			return a.emitError("skills cache list", err, common.asJSON)
		}
		pkt := tailorCtx.pkt
		storeOpts := tailorCtx.storeOptions(cacheDirFlag, string(skills.TailoredStorageCache))
		cacheDir, _, err := skills.ResolveTailoredStoreDir(storeOpts)
		if err != nil {
			return a.emitError("skills cache list", err, common.asJSON)
		}
		records, warnings, err := skills.ListTailoredSkillsWithWarnings(storeOpts, pkt.Fingerprint)
		if err != nil {
			return a.emitError("skills cache list", err, common.asJSON)
		}
		if records == nil {
			records = []skills.TailoredSkillRecord{}
		}
		warnings = nonNilStrings(warnings)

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

		if common.asJSON {
			return a.emitCommandJSON("skills cache list", cacheListJSONPayload{
				OK:       true,
				CacheDir: prescreens.RedactSecretsInText(cacheDir),
				RepoID:   prescreens.RedactSecretsInText(pkt.RepoCacheID),
				Skills:   records,
				Warnings: prescreens.RedactStringSlice(warnings),
				Counts:   counts,
			})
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
				detail += formatTierEffortTag(rec.Meta.RecommendedModelTier, rec.Meta.RecommendedEffort)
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
		tailorCtx, err := loadTailorRepoContext(cmd.Context(), repoFlag, common.home)
		if err != nil {
			return a.emitError("skills cache prune", err, common.asJSON)
		}
		storeOpts := tailorCtx.storeOptions(cacheDirFlag, string(skills.TailoredStorageCache))
		res, err := skills.PruneTailoredCache(storeOpts, tailorCtx.pkt.Fingerprint)
		if err != nil {
			return a.emitError("skills cache prune", err, common.asJSON)
		}
		return a.emitCacheCleanResult("skills cache prune", res, "pruned stale/invalid cached skill", true, common.asJSON)
	}

	runClear := func(cmd *cobra.Command, _ []string) error {
		repo, homeDir, cfg, err := loadTailorRepoConfig(cmd.Context(), repoFlag, common.home)
		if err != nil {
			return a.emitError("skills cache clear", err, common.asJSON)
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
			return a.emitError("skills cache clear", err, common.asJSON)
		}
		return a.emitCacheCleanResult("skills cache clear", res, "cleared cached skill", false, common.asJSON)
	}

	cacheCmd := &cobra.Command{
		Use:   "cache",
		Short: "Inspect, prune, or clear cached tailored specialist skills for a repository (defaults to list).",
		Args:  cobra.NoArgs,
		RunE:  runList,
	}
	cacheCmd.PersistentFlags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cacheCmd.PersistentFlags().StringVar(&cacheDirFlag, "cache-dir", "", "Override tailored specialist cache base directory.")
	common.bind(cacheCmd.PersistentFlags(), "Output cache results as JSON.")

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

func (a *App) emitCacheCleanResult(command string, res *skills.TailorCacheCleanResult, removedDetail string, includeKept, asJSON bool) error {
	if asJSON {
		redacted := res.RedactedCopy()
		return a.emitCommandJSON(command, cacheCleanJSONPayload{
			OK:             true,
			CacheDir:       redacted.CacheDir,
			RemovedDomains: redacted.RemovedDomains,
			KeptDomains:    redacted.KeptDomains,
			Skipped:        redacted.Skipped,
		})
	}
	extraCap := len(res.RemovedDomains) + len(res.Skipped) + 1
	if includeKept {
		extraCap += len(res.KeptDomains)
	}
	rows := make([][3]string, 0, extraCap)
	for _, dom := range res.RemovedDomains {
		rows = append(rows, [3]string{"REMOVED", dom, removedDetail})
	}
	if includeKept {
		for _, dom := range res.KeptDomains {
			rows = append(rows, [3]string{"KEPT", dom, "fresh cached skill retained"})
		}
	}
	for _, sk := range res.Skipped {
		rows = append(rows, [3]string{"WARN", "skipped", sk})
	}
	summary := fmt.Sprintf("removed=%d (%s)", len(res.RemovedDomains), sanitizeTerminalPath(res.CacheDir))
	if includeKept {
		summary = fmt.Sprintf("removed=%d kept=%d (%s)", len(res.RemovedDomains), len(res.KeptDomains), sanitizeTerminalPath(res.CacheDir))
	}
	rows = append(rows, [3]string{"INFO", "summary", summary})
	printTable(a.Stdout, rows)
	return nil
}

type tailorRepoContext struct {
	homeDir string
	cfg     *config.Config
	pkt     *skills.RepoContextPacket
}

func (c *tailorRepoContext) storeOptions(cacheDirOverride, storageOverride string) skills.TailorStoreOptions {
	return skills.TailorStoreOptions{
		RepoRoot:         c.pkt.RepoRoot,
		Config:           c.cfg,
		CacheDirOverride: cacheDirOverride,
		StorageOverride:  storageOverride,
		HomeDir:          c.homeDir,
	}
}

func loadTailorRepoConfig(ctx context.Context, repoFlag, homeFlag string) (string, string, *config.Config, error) {
	repo, err := config.FindRepoRoot(repoFlag)
	if err != nil {
		return "", "", nil, err
	}
	if err := verifyCLIRepoDir(repo, repoFlag); err != nil {
		return "", "", nil, err
	}
	homeDir, err := resolveHomeFlag(homeFlag)
	if err != nil {
		return "", "", nil, err
	}
	cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: homeDir})
	if err != nil {
		return "", "", nil, err
	}
	if cfg.Mode == config.ModeExcluded {
		return "", "", nil, &skills.SkillsError{Msg: "directory is excluded by user config (projectless.exclude_paths)"}
	}
	return repo, homeDir, cfg, nil
}

func loadTailorRepoContext(ctx context.Context, repoFlag, homeFlag string) (*tailorRepoContext, error) {
	repo, err := config.FindRepoRoot(repoFlag)
	if err != nil {
		return nil, err
	}
	homeDir, err := resolveHomeFlag(homeFlag)
	if err != nil {
		return nil, err
	}
	cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: homeDir})
	if err != nil {
		return nil, err
	}
	if cfg.Mode == config.ModeExcluded {
		return nil, &skills.SkillsError{Msg: "directory is excluded by user config (projectless.exclude_paths)"}
	}
	pkt, err := skills.InspectRepoContext(ctx, repo, cfg, skills.TailorContextOptions{})
	if err != nil {
		return nil, err
	}
	return &tailorRepoContext{
		homeDir: homeDir,
		cfg:     cfg,
		pkt:     pkt,
	}, nil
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
