// Package templates renders the byte-exact managed-block workflow contract,
// Copilot instructions YAML frontmatter, and optional starter doc scaffolds.
package templates

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/markers"
)

var (
	emptyFrontmatterRE = regexp.MustCompile(`\A(---\r?\n)(---[ \t]*(?:\r?\n|\z))`)
	frontmatterRE      = regexp.MustCompile(`(?s)\A(---\r?\n)(.*?)(\r?\n---[ \t]*(?:\r?\n|\z))`)
	applyToLineRE      = regexp.MustCompile(`(?m)^(applyTo\s*:)[^\r\n]*(\r?)$`)
)

const rulesBlockTemplate = "## Workflow Contract (`stewardkit`)\n\n" +
	"Read `.stewardkit.toml` (`profile`, keys below); `.stewardkit.local.toml` = gitignored local overrides only. Light profile trims review/findings/nits. Keep unmanaged rules in one canonical file (`AGENTS.md`); point secondary files to it.\n\n" +
	"- **Hard Bans (all turns, incl. post-compaction):** When subagents are active, lead NEVER edits repo files (incl. `docs.findings`) or runs mutating git/PR cmds—delegate to matched specialists (state rare exceptions first). NEVER push any post-sweep code/test edit without a fresh re-sweep. ALWAYS run independent triage (distinct triager/hat; skipped in Light) + pre-commit fix-verification triage on Round 2+. Re-read `steward-orchestrate` + `steward-sweep` after compaction or new branch.\n" +
	"- **Specialists (`orchestration_mode`; `skills_mode` global, never copy):** Lead orchestrates. Order: validated repo-stored > strong installed (`>= specialists.min_match_score`) > fresh cache > tailor (`specialists.tailor_missing`; `skills tailor-brief` -> Author -> `skills validate` -> `[tailored]`; `specialists.storage`, Global=cache; never edit repo skills in sweeps; `invalid_repo_skill` pauses). Off+unmatched: warn (pause if `require_specialist_skills`; `recommended_specialist_catalog`). No subagents: switch hats + clean-diff review; never fabricate delegation.\n" +
	"- **Branches & sweep:** Feature branch only (never `git.default_branch`). Diff + interaction surface (callers/readers/UI/data/docs); whole-repo = opt-in baseline. Auto diff-scoped `steward-simplify` (`simplify.auto_sweep`; `--scope`/`--baseline` opt-in). Clean sweep -> deliver per `git.delivery_mode`/`git.merge_strategy`; never merge PRs before required CI passes.\n" +
	"- **Intent & Bar:** `docs.intent` is truth (`steward-init` onboards); gaps = findings; propagate decisions there, `docs.how_it_works`, and README same turn. Timestamps: `docs.timezone` + `docs.clock_format`. **Only findings:** bugs; bad alerts; safety bypasses; wrong docs; doc-reading tests (`tests.check_doc_readers`); `docs.tests` parity (`bar.require_tests_doc_parity`: 1:1 + `### <file>`, `stewardkit check-tests`); avoidable manual steps. Nits (`docs.nits_dir`) -> `<nits_dir>/<category>.md` (exempt). If `bar.real_cases_only`, edge cases need verified real instance in `docs.tests`/comment; drop hypotheticals, never guards.\n" +
	"- **Reviews, fixes & coherence:** Reviewers/repeat checkers are read-only (no shell); never edit while running. Pass `git diff --stat` + full `git diff <default_branch>..HEAD` + grep/file-list outputs upfront; never ask them to inspect `.git/` or run git/grep commands. Pin failure classes as failing tests in `tests.roots` (`tests.ignore_globs`), fix whole class in one round. Re-reviews: fresh same-specialty reviewer + prior report/tests. Same-spot conflicts: pass both test sets, log in `docs.how_it_works`.\n" +
	"- **Tests, findings & hygiene:** If `bar.no_test_figures_in_docs`, keep test figures in tests only (never `.md`). `docs.findings` tracks sweeps; `bar.exempt_review_files` exempt; keep `Dropped` + reason; zero-code/test rounds skip re-sweep. Honor `hygiene.allow_overnight_loops`; pause on non-convergence or >`hygiene.max_followups_before_checkin` follow-ups. Never narrow rules, edit `bar.protected_files` unapproved, or weaken guards. Check `hygiene.min_free_disk_gb` at `hygiene.disk_check_path`; use scratchpad `--basetemp`, clean temps. Never force-push or stage `git.blocked_staged_globs`."

// jsonQuoteASCII encodes s as a JSON string matching Python's json.dumps(s)
// (ensure_ascii=True, no HTML escaping of '<', '>', '&').
func jsonQuoteASCII(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else if r < 0x80 {
				b.WriteByte(byte(r))
			} else if r <= 0xFFFF {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(&b, `\u%04x\u%04x`, r1, r2)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// RenderCopilotFrontmatter renders YAML frontmatter for
// `.github/instructions/stewardkit.instructions.md`.
func RenderCopilotFrontmatter(applyTo string) string {
	escaped := jsonQuoteASCII(applyTo)
	return "---\n" +
		"applyTo: " + escaped + "\n" +
		"description: \"Project workflow rules managed by stewardkit (specialists, branch-and-sweep, intent-first bar, test parity).\"\n" +
		"---"
}

// SyncCopilotFrontmatter keeps the leading YAML frontmatter `applyTo:` line
// synchronized with applyTo while preserving existing frontmatter keys,
// trailing horizontal whitespace on the closing fence, and dominant EOL.
func SyncCopilotFrontmatter(existing, applyTo string) string {
	escaped := jsonQuoteASCII(applyTo)

	if loc := emptyFrontmatterRE.FindStringSubmatchIndex(existing); loc != nil {
		head := existing[loc[2]:loc[3]]
		tail := existing[loc[4]:loc[5]]
		eol := "\n"
		if strings.Contains(head, "\r\n") {
			eol = "\r\n"
		}
		return head + "applyTo: " + escaped + eol + tail + existing[loc[1]:]
	}

	loc := frontmatterRE.FindStringSubmatchIndex(existing)
	if loc == nil {
		eol := "\n"
		if strings.Contains(existing, "\r\n") {
			eol = "\r\n"
		}
		fm := strings.ReplaceAll(RenderCopilotFrontmatter(applyTo), "\n", eol)
		if existing == "" {
			return fm + eol
		}
		if strings.HasPrefix(existing, "\r\n") || strings.HasPrefix(existing, "\n") {
			return fm + eol + existing
		}
		return fm + eol + eol + existing
	}

	head := existing[loc[2]:loc[3]]
	body := existing[loc[4]:loc[5]]
	tail := existing[loc[6]:loc[7]]

	var newBody string
	if applyLoc := applyToLineRE.FindStringSubmatchIndex(body); applyLoc != nil {
		prefix := body[applyLoc[2]:applyLoc[3]]
		cr := body[applyLoc[4]:applyLoc[5]]
		newBody = body[:applyLoc[0]] + prefix + " " + escaped + cr + body[applyLoc[1]:]
	} else {
		eol := "\n"
		if strings.Contains(head, "\r\n") {
			eol = "\r\n"
		}
		if body != "" {
			newBody = "applyTo: " + escaped + eol + body
		} else {
			newBody = "applyTo: " + escaped
		}
	}
	return head + newBody + tail + existing[loc[1]:]
}

// RenderRulesBlock renders the concise, harness-agnostic workflow contract (< 3.5 KB).
//
// All configurable settings point generically to `.stewardkit.toml` rather than
// baking concrete configured values into synced rule files.
func RenderRulesBlock(cfg *config.Config) string {
	_ = cfg
	return rulesBlockTemplate
}

// RenderTargetContent computes the desired file content for target without
// losing unmanaged content. An empty existing string represents a new or empty file.
func RenderTargetContent(target harnesses.RepoTarget, existing string, cfg *config.Config) (string, error) {
	block := RenderRulesBlock(cfg)
	if target.Kind == harnesses.TargetKindCopilotInstructions {
		applyTo := "**"
		if cfg != nil && cfg.CopilotApplyTo != "" {
			applyTo = cfg.CopilotApplyTo
		}
		if existing == "" {
			base := RenderCopilotFrontmatter(applyTo) + "\n"
			return markers.UpsertManagedBlock(base, block, target.RelPath)
		}
		synced := SyncCopilotFrontmatter(existing, applyTo)
		return markers.UpsertManagedBlock(synced, block, target.RelPath)
	}
	return markers.UpsertManagedBlock(existing, block, target.RelPath)
}

// RenderIntentScaffold renders the starter scaffold for the configured intent doc
// (`[stewardkit.docs].intent`).
func RenderIntentScaffold() string {
	return "# Project Intent\n\n" +
		"Record owner-confirmed decisions about what this application must do and why.\n" +
		"Code and tests must align with this document; gaps are review findings.\n\n" +
		"## 1 Core Goals\n\n" +
		"- `1.1`: Describe the primary goal and non-negotiable behavior.\n\n" +
		"## 2 Safety & Boundaries\n\n" +
		"- `2.1`: Document hard safety guards that must never be weakened without owner approval.\n"
}

// RenderHowItWorksScaffold renders the starter scaffold for the configured
// architecture/decisions doc (`[stewardkit.docs].how_it_works`).
func RenderHowItWorksScaffold() string {
	return "# How It Works\n\n" +
		"Record architecture, runtime behavior, and consolidated design decisions here.\n" +
		"Keep one current entry per decision aligned with `[stewardkit.docs].intent` in `.stewardkit.toml`.\n\n" +
		"## Architecture\n\n" +
		"- Describe the core components and data flow.\n\n" +
		"## Same-spot choices\n\n" +
		"- Record settled multi-fix resolutions here when two fixes touch the same code path.\n"
}

// RenderTestsScaffold renders the starter scaffold for the configured tests doc
// (`[stewardkit.docs].tests`).
func RenderTestsScaffold(cfg *config.Config) string {
	_ = cfg
	return "# Tests\n\n" +
		"Every test under `[stewardkit.tests].roots` (configured in `.stewardkit.toml`), " +
		"with the application behavior it protects, grouped by category and `### <relative/path>` heading.\n" +
		"Update this file in the same change whenever a test is added, renamed, or removed.\n" +
		"When `[stewardkit.bar].no_test_figures_in_docs` is `true`, keep concrete test figures inside unit tests—never in Markdown.\n\n" +
		"## 1 Core Behavior\n\n" +
		"<!-- Add `### <test_root>/test_example.py` sections and `- test_name: Behavior protected.` bullets here. -->\n"
}

// RenderFindingsScaffold renders the starter scaffold for the configured
// findings doc (`[stewardkit.docs].findings`).
func RenderFindingsScaffold(cfg *config.Config) string {
	_ = cfg
	return "# Findings & Sweep Log\n\n" +
		"Tracks the active branch's review rounds, kept findings, and follow-ups.\n" +
		"Exempt from reviewer findings per `[stewardkit.bar].exempt_review_files` in `.stewardkit.toml`. " +
		"Never delete dropped findings—mark them `Dropped` with the reason.\n" +
		"Format timestamps per `[stewardkit.docs].timezone` and `[stewardkit.docs].clock_format`.\n\n" +
		"## Current Branch\n\n" +
		"| Branch | Status | Notes |\n" +
		"| --- | --- | --- |\n" +
		"| `<active-branch>` | Clean | Initialized with `stewardkit` (default branch in `[stewardkit.git].default_branch`) |\n\n" +
		"## Kept Findings\n\n" +
		"| ID | Status | Summary |\n" +
		"| --- | --- | --- |\n" +
		"| — | — | None yet |\n"
}

// RenderFindingsDirReadme renders the starter README scaffold for a per-branch
// findings directory (`[stewardkit.docs].findings`).
func RenderFindingsDirReadme(cfg *config.Config) string {
	_ = cfg
	return "# Per-Branch Findings & Sweep Logs\n\n" +
		"To avoid merge conflicts across concurrent feature branches, keep one Markdown file per active branch " +
		"in this directory (`[stewardkit.docs].findings` in `.stewardkit.toml`) named `<branch-slug>.md` " +
		"(for example, `feat-billing-retries.md`).\n\n" +
		"- Exempt from reviewer findings per `[stewardkit.bar].exempt_review_files` in `.stewardkit.toml`.\n" +
		"- Record each review round, kept findings, `Dropped` findings with reasons (never delete dropped items), " +
		"and follow-ups in the active branch file.\n" +
		"- Format timestamps per `[stewardkit.docs].timezone` and `[stewardkit.docs].clock_format`.\n" +
		"- Delete or archive the branch file once the branch merges onto `[stewardkit.git].default_branch`.\n\n" +
		"## Per-Branch Template\n\n" +
		"Copy into `<branch-slug>.md` when starting a sweep:\n\n" +
		"```markdown\n" +
		"# Sweep Log: `<branch-name>`\n\n" +
		"| Branch | Status | Notes |\n" +
		"| --- | --- | --- |\n" +
		"| `<branch-name>` | In progress | Target: `[stewardkit.git].default_branch` |\n\n" +
		"## Kept Findings\n\n" +
		"| ID | Status | Summary |\n" +
		"| --- | --- | --- |\n" +
		"| — | — | None yet |\n\n" +
		"## Dropped Findings\n\n" +
		"| ID | Status | Reason |\n" +
		"| --- | --- | --- |\n" +
		"| — | — | None yet |\n\n" +
		"## Follow-Ups\n\n" +
		"- None yet.\n" +
		"```\n"
}

// ScaffoldNitsReadme renders the starter README scaffold for
// `[stewardkit.docs].nits_dir`/README.md.
func ScaffoldNitsReadme(cfg *config.Config) string {
	_ = cfg
	return "# Categorized Nits\n\n" +
		"Items outside **The Bar** are **not** findings and are never fixed or built for by default.\n" +
		"This folder (`[stewardkit.docs].nits_dir` in `.stewardkit.toml`) is exempt from review sweeps " +
		"via `[stewardkit.bar].exempt_review_files`, never blocks merges, and is cleaned up strictly on the owner's schedule.\n\n" +
		"## Categories\n\n" +
		"Keep one Markdown file per category in this folder (never one giant `nits.md`), for example:\n\n" +
		"- `style.md` — formatting, naming, and stylistic nits\n" +
		"- `wording.md` — prose, comments, and phrasing polish\n" +
		"- `coverage.md` — non-bug edge-case test ideas\n" +
		"- `refactor.md` — optional structural cleanups\n" +
		"- `dx.md` — developer ergonomics and local workflow conveniences\n\n" +
		"## Entry Format\n\n" +
		"| Status | Issue | Location | Note |\n" +
		"| --- | --- | --- | --- |\n" +
		"| `Open` | | `path/to/file` | Concise description (respect `[stewardkit.bar].no_test_figures_in_docs`) |\n\n" +
		"The `Issue` column is optional (3-column `| Status | Location | Note |` tables are also supported and " +
		"automatically upgraded when GitHub issue links are written back).\n\n" +
		"Allowed statuses: `Open`, `Resolved` / `Done`, `Closed (by design)` / `Wontfix`.\n\n" +
		"## Maintenance\n\n" +
		"- **Archive resolved/closed nits:** Run `stewardkit nits archive` to move resolved and closed rows into " +
		"`archive/<category>.md` while keeping active files compact.\n" +
		"- **One-way GitHub Issues sync:** Run `stewardkit nits sync-github` to mirror open nits to GitHub Issues " +
		"(labeled `nit` and `nit:<category>`), link `#NN` back into the `Issue` column, and close issues when rows " +
		"are marked resolved or closed.\n"
}
