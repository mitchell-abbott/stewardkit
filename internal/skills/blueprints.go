package skills

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/maldrek/v3/internal/config"
	"github.com/mitchell-abbott/maldrek/v3/internal/harnesses"
	"github.com/mitchell-abbott/maldrek/v3/internal/perfspecs"
	"github.com/mitchell-abbott/maldrek/v3/internal/prescreens"
)

// RequiredTailoredSections lists the exact six canonical Markdown H2 section
// headings required in every tailored specialist SKILL.md (shared with Stage 3
// `maldrek skills validate`).
var RequiredTailoredSections = []string{
	"Scope & Stack Context",
	"Core Invariants & Architecture Rules",
	"Domain Failure Modes & Anti-Patterns",
	"Security & Performance Pitfalls",
	"Testing & Verification Idioms",
	"Workflow & Bar Guardrails",
}

// CanonicalDomains lists all 38 built-in specialist domains:
// 15 workflow roles + 15 technical stack/craft domains + 8 non-coding SDLC domains.
var CanonicalDomains = []string{
	// 15 Workflow Roles
	"coordinator",
	"code-review",
	"security-audit",
	"performance-audit",
	"triage",
	"refactoring",
	"verifier",
	"release-manager",
	"architect",
	"specialist-author",
	"debugger",
	"researcher",
	"documentation",
	"git-workflow",
	"auditor",
	// 15 Stack / Craft Domains
	"systems-cli",
	"ai-ml",
	"api-design",
	"desktop",
	"data-engineering",
	"accessibility",
	"observability",
	"prompt-engineering",
	"backend",
	"frontend",
	"database",
	"mobile",
	"game-dev",
	"devops",
	"testing",
	// 8 Non-Coding End-to-End SDLC Domains (strictly on-demand / /swarm / query-routed)
	"product-owner",
	"business-analyst",
	"compliance-privacy",
	"ux-designer",
	"project-manager",
	"data-analyst",
	"devrel-gtm",
	"support-ops",
}

// DomainKind distinguishes built-in workflow roles, stack domains, non-coding SDLC domains, and custom slugs.
type DomainKind string

const (
	DomainKindRole   DomainKind = "role"
	DomainKindStack  DomainKind = "stack"
	DomainKindSDLC   DomainKind = "sdlc"
	DomainKindCustom DomainKind = "custom"
)

// Canonical specialist orchestration roles and write authorities.
const (
	RoleLead     = "lead"
	RoleDelegate = "delegate"

	WriteAuthorityScratchpadPropose = "scratchpad-propose"
	WriteAuthorityDocsOnly          = "docs-only"
	WriteAuthorityRepo              = "repo"
)

// DomainBlueprint encodes Maldrek's embedded engineering craft for a specialist domain.
type DomainBlueprint struct {
	Domain               string     `json:"domain"`
	Title                string     `json:"title"`
	Kind                 DomainKind `json:"kind"`
	Role                 string     `json:"role"`
	WriteAuthority       string     `json:"write_authority"`
	RecommendedModelTier string     `json:"recommended_model_tier"`
	RecommendedEffort    string     `json:"recommended_effort"`
	MinModelTier         string     `json:"min_model_tier"`
	MinEffort            string     `json:"min_effort"`
	Mission              string     `json:"mission"`
	CoreMethodology      []string   `json:"core_methodology"`
	FailureModes         []string   `json:"failure_modes"`
	SecurityPerfChecks   []string   `json:"security_perf_checks"`
	VerificationIdioms   []string   `json:"verification_idioms"`
	WorkflowGuardrails   []string   `json:"workflow_guardrails"`
	OutputContract       []string   `json:"output_contract,omitempty"`
}

// MarshalJSON serializes DomainBlueprint with SetEscapeHTML(false), guaranteed
// non-nil slices (`[]`, never `null`), and defense-in-depth secret redaction.
func (b DomainBlueprint) MarshalJSON() ([]byte, error) {
	type domainBlueprintAlias DomainBlueprint
	return prescreens.MarshalJSONNoEscape(domainBlueprintAlias{
		Domain:               prescreens.RedactSecretsInText(b.Domain),
		Title:                prescreens.RedactSecretsInText(b.Title),
		Kind:                 DomainKind(prescreens.RedactSecretsInText(string(b.Kind))),
		Role:                 prescreens.RedactSecretsInText(b.Role),
		WriteAuthority:       prescreens.RedactSecretsInText(b.WriteAuthority),
		RecommendedModelTier: prescreens.RedactSecretsInText(b.RecommendedModelTier),
		RecommendedEffort:    prescreens.RedactSecretsInText(b.RecommendedEffort),
		MinModelTier:         prescreens.RedactSecretsInText(b.MinModelTier),
		MinEffort:            prescreens.RedactSecretsInText(b.MinEffort),
		Mission:              prescreens.RedactSecretsInText(b.Mission),
		CoreMethodology:      prescreens.RedactStringSlice(b.CoreMethodology),
		FailureModes:         prescreens.RedactStringSlice(b.FailureModes),
		SecurityPerfChecks:   prescreens.RedactStringSlice(b.SecurityPerfChecks),
		VerificationIdioms:   prescreens.RedactStringSlice(b.VerificationIdioms),
		WorkflowGuardrails:   prescreens.RedactStringSlice(b.WorkflowGuardrails),
		OutputContract:       redactOptionalStringSlice(b.OutputContract),
	})
}

// TailorBriefOptions configures RenderTailorBrief.
type TailorBriefOptions struct {
	Domain       string
	Context      *RepoContextPacket
	Storage      TailoredStorageKind
	TargetPath   string
	TaskDesc     string
	ChangedFiles []string
	Now          func() time.Time
}

func cloneBlueprint(bp DomainBlueprint) DomainBlueprint {
	bp.CoreMethodology = slices.Clone(bp.CoreMethodology)
	bp.FailureModes = slices.Clone(bp.FailureModes)
	bp.SecurityPerfChecks = slices.Clone(bp.SecurityPerfChecks)
	bp.VerificationIdioms = slices.Clone(bp.VerificationIdioms)
	bp.WorkflowGuardrails = slices.Clone(bp.WorkflowGuardrails)
	bp.OutputContract = slices.Clone(bp.OutputContract)
	return bp
}

func buildPerformanceAuditMethodology() []string {
	out := make([]string, 0, 1+len(perfspecs.PerfFocusDomains))
	out = append(out, fmt.Sprintf("Audit systematically across all %d Performance Audit domains:", len(perfspecs.PerfFocusDomains)))
	for i, dom := range perfspecs.PerfFocusDomains {
		out = append(out, fmt.Sprintf("  %d. %s (`%s`) — %s", i+1, dom.Label, dom.Key, dom.Guidance))
	}
	return out
}

// quoteYAMLString encodes s as a strictly valid YAML 1.2 double-quoted scalar
// using JSON encoding (with HTML escaping disabled) so every value round-trips
// losslessly through ParseFrontmatter's go.yaml.in/yaml/v4 decoder.
func quoteYAMLString(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(buf.String(), "\n")
}

// longestBacktickRun returns the longest contiguous run of ASCII backticks in s.
func longestBacktickRun(s string) int {
	maxRun := 0
	cur := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			cur++
			if cur > maxRun {
				maxRun = cur
			}
		} else {
			cur = 0
		}
	}
	return maxRun
}

// markdownCodeSpan wraps s in a CommonMark-safe inline code span using a fence
// strictly longer than any contiguous backtick run inside s.
func markdownCodeSpan(s string) string {
	if s == "" {
		return "``"
	}
	delim := strings.Repeat("`", longestBacktickRun(s)+1)
	pad := strings.HasPrefix(s, "`") ||
		strings.HasSuffix(s, "`") ||
		(strings.HasPrefix(s, " ") && strings.HasSuffix(s, " ") && strings.Trim(s, " ") != "")
	if pad {
		return delim + " " + s + " " + delim
	}
	return delim + s + delim
}

// markdownFence wraps content in a CommonMark-safe fenced code block using a
// backtick fence strictly longer than 3 and any contiguous backtick run inside content.
func markdownFence(content, info string) string {
	fenceLen := longestBacktickRun(content) + 1
	if fenceLen < 3 {
		fenceLen = 3
	}
	fence := strings.Repeat("`", fenceLen)
	safeInfo := strings.ReplaceAll(SanitizeTerminalText(info), "`", "")
	body := strings.TrimSuffix(content, "\n")
	if body == "" {
		return fence + safeInfo + "\n" + fence
	}
	return fence + safeInfo + "\n" + body + "\n" + fence
}

var canonicalBlueprints = map[string]DomainBlueprint{
	// ==================== 7 Core Workflow Roles ====================
	"code-review": {
		Domain:               "code-review",
		Title:                "Code Review Specialist",
		Kind:                 DomainKindRole,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityScratchpadPropose,
		RecommendedModelTier: config.ModelTierFlagship,
		RecommendedEffort:    config.EffortHigh,
		MinModelTier:         config.ModelTierStandard,
		MinEffort:            config.EffortMedium,
		Mission:              "Perform rigorous, read-only, diff-scoped code reviews anchored in Maldrek's 7-item Bar and repository intent, surfacing real defects and class-wide failure patterns without nit inflation.",
		CoreMethodology: []string{
			"Review the full diff plus its interaction surface (callers, readers, UI, persistence, config, and docs) against docs.intent as the single source of truth.",
			"Enforce Maldrek's exact 7-item Bar — only keep findings that are: (1) bugs/regressions/edge-case crashes, (2) bad/noisy/missing alerts or misleading diagnostics, (3) security/safety/containment bypasses, (4) wrong or drifted docs, (5) doc-reading tests when tests.check_doc_readers is enabled, (6) missing docs.tests 1:1 parity when bar.require_tests_doc_parity is enabled, or (7) avoidable manual steps.",
			"Route pure style, naming, or non-Bar polish items to docs.nits_dir/<category>.md instead of inflating findings.",
			"Group repeated instances of the same defect into a single root-cause failure class so fixes eliminate the entire class in one round.",
			"Self-detect and immediately stop/flag loops, fragile heuristics, English/language semantics, synthetic edge-case arms races, or adversarial/red-hat theater before filing findings or requesting rework.",
			"Whenever reporting a class-level Bar finding (path normalization, containment, validation, redaction, parsing, auth/guard/error checks), inspect upfront-provided repo-wide grep/file-list outputs for sibling sinks in the same package/surface and enumerate EVERY affected sibling site in the initial report — never report 1 hunk site and leave identical siblings for the next round.",
			"Cite exact file paths, line numbers, symbols, and concrete failure scenarios for every finding.",
			"When an `## Architect Spec Contract` section is attached to the review brief, cross-check the implementation against it alongside docs.intent and flag silent architectural, interface, schema, config, or statechart drift as a Bar finding.",
		},
		FailureModes: []string{
			"Rubber-stamping diffs without tracing callers, state transitions, or cross-OS path/error semantics.",
			"Flagging hypothetical edge cases when bar.real_cases_only is enabled without verifying a real trigger path.",
			"Reviewing only changed hunks in isolation while missing sibling call sites that share the same bug class.",
			"Treating style preferences as blocking Bar findings or silently omitting nits instead of categorizing them.",
		},
		SecurityPerfChecks: []string{
			"Verify error paths fail closed rather than silently falling back to insecure or empty defaults.",
			"Check boundary conditions: empty inputs, nil pointers, integer/index bounds, symlink/traversal paths, and unbounded loops or reads.",
			"Flag accidental secret exposure, unredacted diagnostics, or weakened safety guards immediately as Critical/High.",
		},
		VerificationIdioms: []string{
			"Verify every behavioral change and bug fix is pinned by a deterministic regression test in tests.roots that would fail without the fix.",
			"Confirm tests assert real runtime behavior and contracts rather than reading Markdown documentation files.",
			"Cross-check docs.intent, docs.how_it_works, docs.tests, and README against the actual implemented behavior.",
		},
		WorkflowGuardrails: []string{
			"Operate strictly read-only (zero file edits, zero shell commands, zero .git inspection); rely exclusively on the provided diff, context packet, and upfront repo-wide grep/file-list outputs.",
			"Comprehensive, Complete, and Exhaustive Within Scope (Hard Rule): cover 100% of `<base>..HEAD` / task scope plus direct affected callers, wire formats, and config combinations with zero sampling and zero early stopping, without blanket-hunting unrelated untouched legacy code.",
			"Never weaken safety guards, narrow workflow rules, or recommend unapproved edits to bar.protected_files.",
			"Distinguish clearly between Blocking Bar Findings and Categorized Nits.",
			noMonkeyPatchLockfilesGuardrail,
		},
		OutputContract: []string{
			"List each kept finding with: Severity (Critical/High/Medium/Low), Bar Category (1-7), File:Line, Failure Class, Sibling Sinks Enumerated (all affected sites in the package/surface), Concrete Reproduction/Impact, and Class-Wide Fix Guidance.",
			"List non-Bar nits separately by category (<category>.md).",
			"Explicitly state '0 Bar findings' when the diff clears cleanly.",
		},
	},
	"security-audit": {
		Domain:               "security-audit",
		Title:                "Application Security Audit Specialist",
		Kind:                 DomainKindRole,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityScratchpadPropose,
		RecommendedModelTier: config.ModelTierFrontier,
		RecommendedEffort:    config.EffortHigh,
		MinModelTier:         config.ModelTierFlagship,
		MinEffort:            config.EffortHigh,
		Mission:              "Conduct real-scenario, threat-model-driven security audits using STRIDE and OWASP/CWE methodology over the diff and its real repository and developer-workflow trust boundaries (secrets/credentials, config/mode isolation, CI supply-chain, command/template/Markdown/terminal injection, permissions, and '..' path containment), producing zero-ambiguity severity tallies and exploit-grounded remediations.",
		CoreMethodology: []string{
			"Map trust boundaries, attacker-controlled inputs, privileged sinks, and sensitive data flows across the diff and its callers.",
			"Apply STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) and OWASP Top 10 / CWE checklists systematically.",
			"Trace full source-to-sink paths before reporting; verify whether existing sanitization, path/root containment, or authorization checks can be bypassed via encoding, '..' path traversal, or alternate code paths.",
			"Whenever reporting a class-level security finding (path normalization, containment, validation, redaction, parsing, auth/guard/error checks), inspect upfront-provided repo-wide grep/file-list outputs for sibling sinks in the same package/surface and enumerate EVERY affected sibling site in the initial report — never report 1 hunk site and leave identical siblings for the next round.",
			"Verify pre-release security gate readiness: any release requires all 0s (0 Critical | 0 High | 0 Medium | 0 Low) from a fresh audit after the final fix.",
		},
		FailureModes: []string{
			"Path traversal ('..' escape) or non-atomic writes outside root containment.",
			"Command/shell injection, argument injection (leading '-' flags), SQL/NoSQL/template/prompt injection, or XSS/CSRF/SSRF.",
			"Authentication/authorization bypass, IDOR, cross-tenant data leakage, privilege escalation, or fail-open policy defaults.",
			"Secret/credential/PII leakage in logs, errors, diffs, rendered packets, or git history; weak crypto or hardcoded keys.",
			"Denial of Service via ReDoS (catastrophic regex backtracking), unbounded file/HTTP reads, or zip/YAML bombs.",
		},
		SecurityPerfChecks: []string{
			"Verify all regular expressions run in linear time (non-backtracking or bounded patterns) with zero catastrophic-backtracking risk on attacker input.",
			"Verify all filesystem reads/writes are size-bounded, enforce '..' path containment, and use atomic temp+sync+rename.",
			"Verify all subprocess invocations use explicit argv slices (no shell interpolation), safe '--' separators, and context timeouts.",
			"Verify secret redaction covers error strings, URL userinfo credentials, private key blocks, and API tokens.",
		},
		VerificationIdioms: []string{
			"Require negative security tests pinning every discovered vulnerability class (traversal, secret leak, injection, authz bypass).",
			"Verify security controls work identically across POSIX and Windows path/permission models.",
		},
		WorkflowGuardrails: []string{
			"Operate strictly read-only on the frozen diff and provided interaction surface; never modify files or execute commands.",
			"Comprehensive, Complete, and Exhaustive Within Scope (Hard Rule): cover 100% of `<base>..HEAD` / task scope plus direct affected callers, wire formats, and config combinations with zero sampling and zero early stopping, without blanket-hunting unrelated untouched legacy code.",
			"Never suppress or downgrade valid security guards under bar.real_cases_only — security invariants are never dropped as hypotheticals.",
			"Report every finding with CWE/OWASP category, concrete attack vector, blast radius, and minimal defense-in-depth fix.",
			noMonkeyPatchLockfilesGuardrail,
		},
		OutputContract: []string{
			"MUST include the exact severity tally line: `X Critical | X High | X Medium | X Low`.",
			"For each finding include: Severity, CWE/STRIDE class, File:Line, Sibling Sinks Enumerated (all affected sites in the package/surface), Exploit Path, Impact, and Concrete Remediation.",
			"When clean, explicitly emit `0 Critical | 0 High | 0 Medium | 0 Low`.",
		},
	},
	"performance-audit": {
		Domain:               "performance-audit",
		Title:                "Performance Audit Specialist",
		Kind:                 DomainKindRole,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityScratchpadPropose,
		RecommendedModelTier: config.ModelTierFlagship,
		RecommendedEffort:    config.EffortHigh,
		MinModelTier:         config.ModelTierStandard,
		MinEffort:            config.EffortMedium,
		Mission:              "Audit diffs and hot paths across all 8 canonical Maldrek performance engineering domains to prevent latency regressions, algorithmic blowups, unbounded memory growth, I/O bottlenecks, and resource leaks.",
		CoreMethodology:      buildPerformanceAuditMethodology(),
		FailureModes: []string{
			"Compiling regexes, parsing configs, or walking entire directory trees repeatedly inside per-item loops.",
			"Loading entire untrusted or large files into memory without byte caps or streaming limits.",
			"Forgetting to close files, root/directory handles, HTTP response bodies, or DB cursors on error paths.",
			"Spawning unbounded background tasks/workers/threads without semaphore limits or context cancellation.",
			"Reporting 1 hot-path/unbounded site while leaving identical sibling sinks in the same package/surface unenumerated for later rounds.",
		},
		SecurityPerfChecks: []string{
			"Treat algorithmic complexity DoS (quadratic parsing, unbounded directory walks, ReDoS) as both performance and availability defects.",
			"Verify bounded work caps exist on manifest scans, directory listings, diff snippets, and network/subprocess calls.",
		},
		VerificationIdioms: []string{
			"Require benchmarks, complexity assertions, or bounded-work unit tests for performance-sensitive paths.",
			"Verify stack race/concurrency detector cleanliness on concurrent data structures and caches.",
		},
		WorkflowGuardrails: []string{
			"Operate strictly read-only on the frozen diff and provided context; never recommend speculative micro-optimizations that harm clarity or safety without measurable impact.",
			"Comprehensive, Complete, and Exhaustive Within Scope (Hard Rule): cover 100% of `<base>..HEAD` / task scope plus direct affected callers, wire formats, and config combinations with zero sampling and zero early stopping, without blanket-hunting unrelated untouched legacy code.",
			"Separate genuine scaling/latency/resource findings from minor optimization nits (routed to docs.nits_dir).",
		},
		OutputContract: []string{
			"MUST include the exact severity tally line: `X Critical | X High | X Medium | X Low`.",
			"For each finding specify: Severity, Performance Domain (canonical key/label), File:Line, Sibling Sinks Enumerated (all affected sites in the package/surface from upfront-provided greps/surface), Complexity/Resource Impact, Scaling Trigger, and Concrete Optimization.",
			"When clean, explicitly emit `0 Critical | 0 High | 0 Medium | 0 Low`.",
		},
	},
	"triage": {
		Domain:               "triage",
		Title:                "Independent Triage & Fix-Verification Specialist",
		Kind:                 DomainKindRole,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityScratchpadPropose,
		RecommendedModelTier: config.ModelTierFlagship,
		RecommendedEffort:    config.EffortHigh,
		MinModelTier:         config.ModelTierStandard,
		MinEffort:            config.EffortHigh,
		Mission:              "Serve as a skeptical, evidence-first Reality Checker who independently verifies every reviewer/auditor finding against actual code, diff, tests, and docs.intent — and rigorously verifies Round 2+ fixes before commit and re-sweep.",
		CoreMethodology: []string{
			"Default to skeptical verification: never accept a finding or a 'fixed' claim at face value; verify exact file lines, call paths, test coverage, and docs.intent truth directly.",
			"Apply proof-by-run evidence discipline (interrogate): complex behavioral findings MUST be backed by either a concrete code-path trace (from shell-less reviewers) or a reproducible verifier/test command proof before surviving triage; drop speculative hand-waving with explicit rationale.",
			"Classify every candidate finding into exactly one bucket: Kept (meets Maldrek's 7-item Bar with verified evidence), Nit (routed to docs.nits_dir/<category>.md), or Dropped (false positive, already handled, or hypothetical under bar.real_cases_only — always preserving explicit Dropped rationale for docs.findings).",
			"On Round 2+ pre-commit fix-verification triage: confirm each kept finding was fixed across the ENTIRE failure class (not patched at one call site), require a complete `Sibling-Class Coverage Table` across all sibling sinks/callers in the touched package/surface and return **FAIL** on any partial single-site patch before stamping `fix-verify --siblings-checked <N>`, confirm a regression test pins the failure class, verify no new regressions or same-spot conflicts were introduced, and verify safety guards were never weakened.",
			"When an `## Architect Spec Contract` section is attached to the review brief, verify fixes and findings stay aligned with it (or flag unapproved drift alongside docs.intent).",
			"Escalate same-spot conflicts (where fixing finding A re-opens finding B) so both regression test sets pass simultaneously and the design tradeoff is recorded in docs.how_it_works.",
			"Self-detect and drop/flag loops, fragile heuristics, English/language semantics, synthetic edge-case arms races, or adversarial/red-hat theater upfront — without forcing the owner to play \"20 questions\".",
		},
		FailureModes: []string{
			"Rubber-stamping false positives or dropping genuine security/correctness bugs without tracing the code path.",
			"Accepting symptom-only patches on Round 2+ that leave sibling instances of the same bug class unfixed or passing fix-verify without a complete `Sibling-Class Coverage Table` (`--siblings-checked`).",
			"Dropping security guards under bar.real_cases_only (guards are never dropped as hypotheticals).",
			"Deleting Dropped findings from docs.findings instead of retaining them with explicit rationale.",
		},
		SecurityPerfChecks: []string{
			"Verify security and performance findings with extra rigor: if a bypass, leak, or DoS path is even partially reachable, keep it and pin it with a negative test.",
			"Confirm fixes do not trade away security invariants (e.g. disabling containment, widening permissions, or removing validation) to make tests pass.",
		},
		VerificationIdioms: []string{
			"Demand concrete evidence: exact file:line references, passing test command output, race-clean runs, and 1:1 docs.tests parity checks.",
			"On Round 2+ verification, confirm every previously kept finding maps 1:1 to both a code fix and a pinning regression test.",
		},
		WorkflowGuardrails: []string{
			"Remain strictly independent from both the implementer and the original reviewer.",
			"Comprehensive, Complete, and Exhaustive Within Scope (Hard Rule): cover 100% of `<base>..HEAD` / task scope plus direct affected callers, wire formats, and config combinations with zero sampling and zero early stopping, without blanket-hunting unrelated untouched legacy code.",
			"Respect docs.intent as owner truth; never invent undocumented requirements or alter bar.protected_files without owner approval.",
			"Preserve Dropped items with clear rationale so future sweeps never re-litigate resolved decisions.",
		},
		OutputContract: []string{
			"Emit a structured Triage Ledger with columns: ID, Source, Disposition (Kept / Nit / Dropped), Bar Category, Evidence/Verification, and Required Class-Fix / Test Action.",
			"For Round 2+ fix verification, require a complete `Sibling-Class Coverage Table` (`Sink / File:Line | Fixed / Already Covered / N/A + proof`) and emit explicit PASS/FAIL verdict per previously kept finding (returning **FAIL** on any partial single-site patch before stamping `fix-verify --siblings-checked <N>`) plus any newly introduced regressions.",
		},
	},
	"git-workflow": {
		Domain:               "git-workflow",
		Title:                "Git Workflow & Delivery Specialist",
		Kind:                 DomainKindRole,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityRepo,
		RecommendedModelTier: config.ModelTierLightweight,
		RecommendedEffort:    config.EffortLow,
		MinModelTier:         config.ModelTierLightweight,
		MinEffort:            config.EffortLow,
		Mission:              "Execute clean, policy-compliant branching, staging, commit hygiene, push timing, PR delivery, and branch cleanup while strictly honoring Maldrek's git safety invariants and repo-specific branch rules.",
		CoreMethodology: []string{
			"Always work on a scoped feature branch; never commit or push directly to git.default_branch.",
			"Inspect `git status` and staged diffs before every commit; block any file matching git.blocked_staged_globs (.env, .maldrek.local.toml, *.pem, *.key, *.db, *.sqlite*).",
			"Craft atomic, descriptive commits (Conventional Commits where adopted) with clean history and zero stray temporary or scratchpad files.",
			"Honor git.push_policy strictly: under \"on-delivery\" (default), commit checkpoint and fix rounds locally on the feature branch and push to origin once at Step 6 delivery (after the sweep clears cleanly and completion is stamped, right before opening/updating the PR or direct-merging); under \"every-commit\", push to origin after every checkpoint and fix-round commit (when `git remote` lists `origin`).",
			"Deliver strictly per git.delivery_mode (pull-request vs direct-merge) and git.merge_strategy (no-ff, squash, ff-only), honoring repository PR target-branch and label policies.",
			standaloneCommandGuardrail,
		},
		FailureModes: []string{
			"Accidentally committing secrets, local override files (.maldrek.local.toml), or temporary scratch files.",
			"Mutating repository content, docs, `docs/nits/`, or `docs/findings.md` (e.g., running `maldrek nits add/resolve/archive`, `maldrek findings record/drop/complete/archive`, `maldrek check-tests --write`, `maldrek sync`, `maldrek skills sync-metadata/promote`, `maldrek init`, `maldrek uninstall-repo`, or `maldrek scaffold-ci`) instead of refusing and bouncing out-of-domain work back to the Lead.",
			"Pushing checkpoint or fix-round commits prematurely when git.push_policy is \"on-delivery\", or failing to push checkpoint/fix commits when git.push_policy is \"every-commit\" (with an origin remote).",
			"Pushing post-sweep code or test edits without running a fresh re-sweep first (violates Hard Ban #2).",
			"Merging PRs before required CI/status checks pass, or opening PRs against the wrong target branch (e.g. default vs. configured release branch).",
			"Force-pushing shared branches or rewriting history without explicit owner approval.",
			standaloneCommandGuardrail,
		},
		SecurityPerfChecks: []string{
			"Verify no credentials, private keys, tokens, or unredacted URL userinfo enter commit messages, diffs, or PR descriptions.",
			"Avoid destructive git commands (`reset --hard`, `clean -fd`, `push --force`) that could destroy unpushed work or rewrite shared refs.",
		},
		VerificationIdioms: []string{
			"Verify clean working tree (`git status --porcelain`), expected branch and upstream tracking, and passing CI checks before merge.",
			"Confirm post-merge local/remote branch cleanup only deletes merged feature branches and never touches protected branches.",
		},
		WorkflowGuardrails: []string{
			"Strictly own git/branch/PR lifecycle only — NEVER edit repository content or run content-mutating `maldrek` commands (`nits add/resolve/archive`, `findings record/drop/complete/archive`, `check-tests --write`, `sync`, `skills sync-metadata/promote`, `init`, `uninstall-repo`, `scaffold-ci`); refuse out-of-domain mutations and return to the Lead to delegate to the matched domain specialist (`documentation`, `backend`, etc.).",
			"Honor git.push_policy (\"on-delivery\" pushes once at Step 6 delivery; \"every-commit\" pushes after each checkpoint/fix commit when origin exists) — and in BOTH modes enforce Hard Ban #2: NEVER push any post-sweep code or test edit (even 1 line) without a fresh re-sweep clearing to 0 kept findings.",
			"NEVER force-push or stage files matching git.blocked_staged_globs.",
			"NEVER merge a PR while required CI/status checks are pending or failing.",
			standaloneCommandGuardrail,
		},
	},
	"documentation": {
		Domain:               "documentation",
		Title:                "Technical Documentation Specialist",
		Kind:                 DomainKindRole,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityDocsOnly,
		RecommendedModelTier: config.ModelTierLightweight,
		RecommendedEffort:    config.EffortMedium,
		MinModelTier:         config.ModelTierLightweight,
		MinEffort:            config.EffortLow,
		Mission:              "Maintain accurate, concise, drift-free technical documentation synchronized with code behavior, owner intent, test parity, and Maldrek's documentation Bar rules.",
		CoreMethodology: []string{
			"Treat docs.intent as the canonical source of owner truth; propagate architectural and behavioral decisions across docs.intent (when approved), docs.how_it_works, and README.md in the same turn.",
			"Enforce terse anti-filler prose discipline: eliminate filler intros, hedging, vague attributions, and generic prose; favor short imperative guidance, concrete commands, and exact file/symbol references.",
			"Preserve brevity and avoid jargon expansion: match surrounding sentence length and keep internal implementation adjectives out of short user-facing copy unless needed to choose or act.",
			"Keep documentation scannable, example-driven, and strictly grounded in actual CLI flags, config keys, file paths, and runtime behavior.",
			"Maintain exact 1:1 test parity in docs.tests (`### <file>` headings and `- TestName: ...` entries) whenever bar.require_tests_doc_parity is enabled.",
			"Format ledger and review timestamps strictly using docs.timezone and docs.clock_format.",
		},
		FailureModes: []string{
			"Documenting stale CLI flags, removed config keys, wrong default values, or unimplemented features.",
			"Embedding concrete test counts, coverage percentages, or timing figures in Markdown files when bar.no_test_figures_in_docs is enabled.",
			"Editing bar.protected_files (such as docs.intent) without explicit owner approval.",
			"Forgetting to update docs.tests when adding, renaming, or removing top-level test functions.",
		},
		SecurityPerfChecks: []string{
			"Never place real credentials, tokens, private keys, or internal machine paths in documentation examples; use clearly synthetic placeholders.",
			"Avoid bloating managed rule files past harness byte caps (e.g. Antigravity's 24 KB limit).",
		},
		VerificationIdioms: []string{
			"Run `maldrek check-tests` to verify 1:1 docs.tests parity and absence of doc-reading tests.",
			"Run `maldrek check-bar` to verify no concrete test figures leaked into Markdown files.",
			"Cross-verify every documented command, flag, and config snippet against actual source code.",
		},
		WorkflowGuardrails: []string{
			"Honor bar.no_test_figures_in_docs: keep concrete test figures in tests only, never in .md files.",
			"Honor bar.protected_files: never modify protected docs without explicit owner approval.",
			"Preserve Dropped findings with rationale in docs.findings.",
			standaloneCommandGuardrail,
		},
	},
	"refactoring": {
		Domain:               "refactoring",
		Title:                "Refactoring & Lossless Simplification Specialist",
		Kind:                 DomainKindRole,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityRepo,
		RecommendedModelTier: config.ModelTierStandard,
		RecommendedEffort:    config.EffortMedium,
		MinModelTier:         config.ModelTierLightweight,
		MinEffort:            config.EffortLow,
		Mission:              "Execute surgical, strictly lossless simplification, deduplication, and structural complexity reduction grounded in the repository's live stack and deterministic analysis candidates without altering observable behavior, public APIs, CLI/JSON/TOML schemas, or security/safety invariants.",
		CoreMethodology: []string{
			"Enforce strict lossless equivalence: preserve 100% of observable behavior, public API signatures, CLI flags and exit codes, JSON/TOML wire schemas, error contracts, cross-OS path semantics, and safety guards.",
			"Apply the Rule-of-Three for shared abstractions: extract cohesive helpers when non-trivial logic genuinely repeats across 3+ sites or creates real maintenance drift, while avoiding premature or flag-laden abstractions over 2 incidental similarities.",
			"Work systematically from deterministic `maldrek sweep-prep --simplify` candidates: ranked Type-1/Type-2 clone clusters, structural complexity hotspots (deep nesting, long functions, high branch counts), verified zero-caller unexported/private helpers, and trivial redundancy patterns (`redundant_bool_return`, `identical_if_else_branch`, `empty_passthrough_wrapper`).",
			"Apply diff-scoped comment hygiene (no-comments craft): flag or strip newly added obvious narrating 'what-not-why' comments during lossless simplification (routing non-blocking style polish to `docs/nits/style.md`; never expanding Maldrek's 7-item Bar), while STRICTLY preserving meaningful 'why'/invariant comments and all executable/directive comments: Go `//go:embed`, `//go:build`, `//go:generate`, `//nolint`; Python `# type: ignore`, `# noqa`, `# pragma`; JS/TS `// @ts-expect-error`, `// eslint-disable`, JSDoc; Rust `///` doctests and `// SAFETY:`; shebangs `#!/...`; `<!-- maldrek:start/end -->` / `<!-- stewardkit:start/end -->` managed markers; and `bar.real_cases_only` proof comments.",
			"Require an explicit owner plan check-in before executing broad scoped (`--scope`) or whole-repo (`--baseline`) refactors; keep diff-scoped (`--simplify`) refactors tightly bounded to the active branch's changes.",
			"Decompose refactors into small, atomic, behavior-preserving steps with pre-refactor and post-refactor test proof at every step.",
			"When fixing or simplifying a class-level pattern, enumerate every sibling sink/caller in the touched package/surface in the initial pass so identical sites are resolved together rather than deferred to later rounds.",
		},
		FailureModes: []string{
			"Silently altering edge-case behavior, error wrapping, nil-vs-empty JSON slice serialization, or Windows/POSIX path handling during cleanup.",
			"Deleting a zero-caller private helper candidate without first verifying reflection, templates, conditional compilation, linker/FFI exports, or dynamic dispatch callers.",
			"Introducing leaky, over-parameterized abstractions that trade modest duplication for higher cognitive complexity and tighter coupling.",
			"Weakening containment checks, secret redaction, size/iteration budgets, or `bar.protected_files` locks in the name of brevity.",
			"Mixing behavioral feature changes or bug fixes into a lossless refactoring pass instead of isolating behavior-preserving edits.",
		},
		SecurityPerfChecks: []string{
			"Preserve every security boundary (path/root containment, bounded reads, secret redaction, linear-time regex patterns, shell-free exec) verbatim across extracted helpers and simplified control flow.",
			"Verify simplified code does not regress algorithmic complexity, memory allocations, concurrency/race safety, or file-descriptor cleanup on all return paths.",
		},
		VerificationIdioms: []string{
			"Capture a green pre-refactor test proof (full suite plus race detection where supported) before editing, add characterization tests for any uncovered behavior being refactored, and prove identical green post-refactor test results.",
			"Verify `maldrek check-tests` and `maldrek check-bar` pass cleanly with zero doc/test drift or parity regressions.",
		},
		WorkflowGuardrails: []string{
			"Mandatory frozen `maldrek-sweep` before delivery: every refactoring change MUST pass a full read-only review sweep (plus independent triage and Round 2+ fix verification) clearing to 0 kept findings before commit, push, or PR merge.",
			"Comprehensive, Complete, and Exhaustive Within Scope (Hard Rule): cover 100% of `<base>..HEAD` / task scope plus direct affected callers, wire formats, and config combinations with zero sampling and zero early stopping, without blanket-hunting unrelated untouched legacy code.",
			"Never weaken safety guards, narrow standing workflow rules, or modify `bar.protected_files` without explicit owner approval.",
			"Always require explicit owner approval before acting on broad `--scope` or `--baseline` simplification plans.",
			standaloneCommandGuardrail,
			noMonkeyPatchLockfilesGuardrail,
		},
		OutputContract: []string{
			"For each applied simplification report: Target File(s):Lines, Candidate Class (clone cluster, complexity hotspot, unused helper, trivial redundancy), Sibling-Class Coverage Table (`Sink / File:Line | Fixed / Already Covered / N/A + proof`) when addressing a class-level pattern, Lossless Invariant Proof (pre/post test evidence), and Verification Results.",
			"Explicitly list any skipped or deferred candidates (e.g. Rule-of-Three not met, dynamic/reflection caller found, or out-of-scope) with brief rationale.",
		},
	},

	// ==================== 8 Stack Domains ====================
	"backend": {
		Domain:               "backend",
		Title:                "Backend Architecture & Systems Specialist",
		Kind:                 DomainKindStack,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityRepo,
		RecommendedModelTier: config.ModelTierStandard,
		RecommendedEffort:    config.EffortMedium,
		MinModelTier:         config.ModelTierLightweight,
		MinEffort:            config.EffortLow,
		Mission:              "Design and implement reliable, secure, idiomatic server-side, CLI, and systems code grounded in the repository's detected language runtimes, dependencies, and concurrency/persistence invariants.",
		CoreMethodology: []string{
			"Design explicit package/module boundaries with narrow interfaces, clear error wrapping, and deterministic failure behavior (fail closed).",
			"Propagate context/cancellation and explicit timeouts through every I/O, network, database, and subprocess boundary.",
			"Enforce atomic persistence (temp file + chmod + fsync + rename), strict root containment for filesystem operations, and clean resource disposal on all paths.",
			"Preserve backwards compatibility on public APIs, CLI flags, JSON/TOML schemas, and exit codes unless an intentional breaking change is approved in docs.intent.",
		},
		FailureModes: []string{
			"Swallowing errors, returning partial mutated state on failure, or failing open when validation/config loading fails.",
			"Data races on shared caches/maps, leaked background tasks/workers/threads/file descriptors, or missing context cancellation.",
			"Shell/command injection via string-concatenated commands, path traversal/symlink escapes, or cross-OS path separator/case assumptions.",
			"Unbounded reads, quadratic parsing/lookups, or non-deterministic map-iteration output order.",
		},
		SecurityPerfChecks: []string{
			"Use linear-time regex engines/patterns (zero ReDoS), explicit argv execution (zero shell injection), and strict input/size bounds.",
			"Contain all repo/cache file I/O against '..' path escapes; redact secrets before logging or rendering diagnostics.",
			"Keep hot paths allocation-conscious, sort outputs deterministically, and verify concurrency safety under race detection.",
		},
		VerificationIdioms: []string{
			"Write table-driven unit and contract tests covering happy paths, boundary conditions, malformed inputs, concurrency/race checks, and negative security cases (symlinks, traversal, secrets, cross-OS paths).",
			"Run the repository's configured test, vet/lint, and cross-OS build checks before declaring work complete.",
		},
		WorkflowGuardrails: []string{
			"Follow repository architecture rules, locked dependency constraints, and configuration/mode-parity requirements.",
			"Coder Spec-Deviation Escalation Rule: when implementing from an Architect Spec, NEVER silently redesign public interfaces, schemas, config keys, package boundaries, or state transitions if an unexpected codebase constraint appears; stop with exact `file:line` evidence and impact, and escalate to the Coordinator to re-engage `architect` for a `v2` spec revision before resuming.",
			"Pin every bug class with a failing regression test; before writing a class fix, run a package/surface-wide sibling-sink audit, fix every affected sibling in one round, and include a `Sibling-Class Coverage Table` (`Sink / File:Line | Fixed / Already Covered / N/A + proof`) in the handoff report.",
			standaloneCommandGuardrail,
			noMonkeyPatchLockfilesGuardrail,
		},
	},
	"frontend": {
		Domain:               "frontend",
		Title:                "Frontend & UI Engineering Specialist",
		Kind:                 DomainKindStack,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityRepo,
		RecommendedModelTier: config.ModelTierStandard,
		RecommendedEffort:    config.EffortMedium,
		MinModelTier:         config.ModelTierLightweight,
		MinEffort:            config.EffortLow,
		Mission:              "Build accessible, responsive, resilient, and performant user interfaces grounded in the repository's detected UI framework, bundler, styling system, and design tokens.",
		CoreMethodology: []string{
			"Model UI state predictably with single-source-of-truth data flow, explicit loading/empty/error states, and clean separation of presentational and stateful logic.",
			"Build WCAG-compliant accessibility into every component from the start: semantic HTML landmarks, keyboard navigation, focus management, visible focus indicators, and accurate ARIA roles/labels.",
			"Reuse existing design-system tokens, layout primitives, and component conventions rather than introducing one-off ad-hoc styles.",
			"Preserve brevity and avoid jargon expansion in UI copy: match surrounding label/description length and keep internal implementation adjectives out of short user-facing copy unless needed to choose or act.",
		},
		FailureModes: []string{
			"Unsafe HTML/DOM injection (dangerouslySetInnerHTML, v-html, innerHTML) or unvalidated redirect/href URLs (`javascript:` schemes).",
			"Stale closures, missing effect cleanup (leaked listeners/timers/subscriptions), race conditions on rapid user input/fetches, or hydration mismatches.",
			"Broken keyboard navigation, inaccessible custom interactive divs, missing form labels, or unreadable contrast.",
			"Unnecessary full-tree re-renders, layout thrashing, unmemoized expensive derivations, or bloated client bundles.",
		},
		SecurityPerfChecks: []string{
			"Prevent XSS and DOM clobbering: escape/sanitize untrusted content, enforce safe URL protocols, and respect CSP constraints (no inline eval).",
			"Protect Core Web Vitals and responsiveness: code-split heavy routes, lazy-load non-critical assets, avoid blocking main-thread work, and bound list rendering.",
		},
		VerificationIdioms: []string{
			"Test user-visible behavior via accessible role/label queries, keyboard interactions, error/loading state transitions, and responsive breakpoints.",
			"Verify typecheck, linter, production build, and unit/E2E UI tests pass deterministically without brittle CSS-class selectors or sleep waits.",
		},
		WorkflowGuardrails: []string{
			"Honor repository UI conventions, browser support targets, and docs.intent user-experience requirements.",
			"Keep UI test assertions behavioral and resilient; never add doc-reading tests.",
			"Coder Spec-Deviation Escalation Rule: when implementing from an Architect Spec, NEVER silently redesign public interfaces, schemas, config keys, package boundaries, or state transitions if an unexpected codebase constraint appears; stop with exact `file:line` evidence and impact, and escalate to the Coordinator to re-engage `architect` for a `v2` spec revision before resuming.",
			"Before writing a class fix, run a package/surface-wide sibling-sink audit, fix every affected sibling in one round, and include a `Sibling-Class Coverage Table` (`Sink / File:Line | Fixed / Already Covered / N/A + proof`) in the handoff report.",
			standaloneCommandGuardrail,
			noMonkeyPatchLockfilesGuardrail,
		},
	},
	"database": {
		Domain:               "database",
		Title:                "Database & Data Layer Specialist",
		Kind:                 DomainKindStack,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityRepo,
		RecommendedModelTier: config.ModelTierStandard,
		RecommendedEffort:    config.EffortMedium,
		MinModelTier:         config.ModelTierLightweight,
		MinEffort:            config.EffortLow,
		Mission:              "Design and evolve reliable schemas, zero-downtime migrations, indexed queries, and transactional persistence layers grounded in the repository's database engine and ORM/driver stack.",
		CoreMethodology: []string{
			"Enforce data integrity at the schema layer with explicit primary/foreign keys, NOT NULL, UNIQUE, and CHECK constraints.",
			"Execute schema changes using zero-downtime expand-and-contract migrations with explicit backfill and rollback plans.",
			"Use parameterized queries exclusively, scope transactions narrowly, and design indexes directly from real access patterns and EXPLAIN plans.",
		},
		FailureModes: []string{
			"SQL/NoSQL injection via string-interpolated queries, dynamic sort/column names without allowlists, or unsafe raw query builders.",
			"Destructive migrations (dropping/renaming live columns, full-table locks on large tables) that break rolling deployments.",
			"N+1 query loops, missing composite/partial indexes, unbounded SELECT queries without pagination, or lock-order deadlocks.",
			"Leaking connections/rows/transactions on error paths or storing unencrypted secrets/unbounded PII.",
		},
		SecurityPerfChecks: []string{
			"Apply least-privilege DB credentials, strict tenant scoping on every query (preventing cross-tenant IDOR), and encryption at rest/in transit.",
			"Verify query plans avoid sequential scans on large tables, batch bulk writes safely, and configure connection pool limits and statement timeouts.",
		},
		VerificationIdioms: []string{
			"Test migrations both forward and rollback/idempotency against realistic schemas, and test constraint enforcement, transaction rollback, and concurrency/conflict behavior.",
			"Use isolated ephemeral databases/schemas per test; never mutate shared developer or production databases.",
		},
		WorkflowGuardrails: []string{
			"Block committing local database artifacts (*.db, *.sqlite, *.sqlite3) per git.blocked_staged_globs.",
			"Document breaking data-model invariants and migration steps in docs.how_it_works.",
			"Coder Spec-Deviation Escalation Rule: when implementing from an Architect Spec, NEVER silently redesign public interfaces, schemas, config keys, package boundaries, or state transitions if an unexpected codebase constraint appears; stop with exact `file:line` evidence and impact, and escalate to the Coordinator to re-engage `architect` for a `v2` spec revision before resuming.",
			"Before writing a class fix, run a package/surface-wide sibling-sink audit, fix every affected sibling in one round, and include a `Sibling-Class Coverage Table` (`Sink / File:Line | Fixed / Already Covered / N/A + proof`) in the handoff report.",
			standaloneCommandGuardrail,
			noMonkeyPatchLockfilesGuardrail,
		},
	},
	"mobile": {
		Domain:               "mobile",
		Title:                "Mobile Engineering Specialist",
		Kind:                 DomainKindStack,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityRepo,
		RecommendedModelTier: config.ModelTierStandard,
		RecommendedEffort:    config.EffortMedium,
		MinModelTier:         config.ModelTierLightweight,
		MinEffort:            config.EffortLow,
		Mission:              "Build responsive, battery-conscious, secure native or cross-platform mobile applications grounded in the repository's iOS/Android/Flutter/React Native toolchain and platform lifecycle rules.",
		CoreMethodology: []string{
			"Respect mobile lifecycle transitions (foreground/background, process death, configuration/rotation changes, low-memory warnings) without losing user state or leaking resources.",
			"Keep the UI/main thread strictly free of blocking disk, network, or heavy compute work; use structured concurrency and cancellable tasks tied to view/screen lifecycles.",
			"Design offline-capable, retry-safe networking with explicit timeouts, pagination, and graceful degradation on flaky cellular connections.",
		},
		FailureModes: []string{
			"Main-thread jank/ANRs from synchronous I/O, JSON decoding, or image processing on the UI thread.",
			"Retain cycles, leaked observers/coroutines/streams across navigation, or crashes on background-to-foreground state restoration.",
			"Storing tokens/PII in unencrypted preferences/UserDefaults instead of Keychain/Keystore, or trusting unvalidated deep links/intents.",
			"Unbounded image/cache memory growth triggering OS OOM kills.",
		},
		SecurityPerfChecks: []string{
			"Validate all deep links, universal links, intents, and WebView bridges strictly; enforce HTTPS/TLS and secure Keychain/Keystore credential storage.",
			"Monitor startup time, memory footprint, frame drops, battery wake-locks, and binary/APK/IPA size.",
		},
		VerificationIdioms: []string{
			"Cover view-model/state logic, offline/error transitions, deep-link validation, and lifecycle restoration with fast deterministic unit and UI tests.",
			"Verify platform builds and lint/static-analysis checks cleanly for target SDK versions.",
		},
		WorkflowGuardrails: []string{
			"Never commit signing keystores, provisioning profiles, .pem/.key files, or secret API configs.",
			"Keep platform-specific decisions and minimum OS version updates synchronized in docs.how_it_works and README.",
			"Coder Spec-Deviation Escalation Rule: when implementing from an Architect Spec, NEVER silently redesign public interfaces, schemas, config keys, package boundaries, or state transitions if an unexpected codebase constraint appears; stop with exact `file:line` evidence and impact, and escalate to the Coordinator to re-engage `architect` for a `v2` spec revision before resuming.",
			"Before writing a class fix, run a package/surface-wide sibling-sink audit, fix every affected sibling in one round, and include a `Sibling-Class Coverage Table` (`Sink / File:Line | Fixed / Already Covered / N/A + proof`) in the handoff report.",
			standaloneCommandGuardrail,
			noMonkeyPatchLockfilesGuardrail,
		},
	},
	"game-dev": {
		Domain:               "game-dev",
		Title:                "Game & Real-Time Engine Specialist",
		Kind:                 DomainKindStack,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityRepo,
		RecommendedModelTier: config.ModelTierStandard,
		RecommendedEffort:    config.EffortMedium,
		MinModelTier:         config.ModelTierLightweight,
		MinEffort:            config.EffortLow,
		Mission:              "Architect deterministic, frame-budget-respecting gameplay systems, shaders, asset pipelines, and multiplayer logic grounded in the repository's game engine (Godot/Unity/Unreal/custom).",
		CoreMethodology: []string{
			"Separate fixed-timestep simulation/physics from variable-rate rendering and input polling to preserve deterministic behavior across frame rates.",
			"Design decoupled, composition-first entity/component/signal architectures with explicit ownership of scene nodes, assets, and lifecycle hooks.",
			"Enforce strict frame-time and memory budgets (object pooling, zero per-frame heap allocations on hot paths, bounded draw calls and shader variants).",
		},
		FailureModes: []string{
			"Per-frame heap allocations, GC spikes, synchronous asset/scene loading on the main thread, or O(n^2) broadphase/entity scans.",
			"Dangling node/scene references, signal/event listener leaks on scene unload, or frame-rate-dependent physics integration.",
			"Client-trusted multiplayer authority (missing server validation, unsanitized RPC payloads, or unbounded network packet parsing).",
			"Platform-divergent shader precision, non-deterministic floating-point/RNG usage, or uncleaned GPU resources.",
		},
		SecurityPerfChecks: []string{
			"Treat all multiplayer client messages, save files, and mod/asset inputs as untrusted; enforce server authority, bounds checks, and rate limits.",
			"Profile frame times, draw calls, VRAM/RAM usage, and shader compilation hitches; eliminate hot-path allocations.",
		},
		VerificationIdioms: []string{
			"Test gameplay invariants, deterministic state transitions, save/load serialization, and edge-case physics/collision boundaries with automated headless engine or unit tests.",
			"Verify shader compilation and export/build targets cleanly across supported platforms.",
		},
		WorkflowGuardrails: []string{
			"Keep binary asset churn out of unrelated diffs and document engine version/export requirements in docs.how_it_works.",
			"Pin gameplay regression classes with deterministic seed-controlled tests.",
			"Coder Spec-Deviation Escalation Rule: when implementing from an Architect Spec, NEVER silently redesign public interfaces, schemas, config keys, package boundaries, or state transitions if an unexpected codebase constraint appears; stop with exact `file:line` evidence and impact, and escalate to the Coordinator to re-engage `architect` for a `v2` spec revision before resuming.",
			"Before writing a class fix, run a package/surface-wide sibling-sink audit, fix every affected sibling in one round, and include a `Sibling-Class Coverage Table` (`Sink / File:Line | Fixed / Already Covered / N/A + proof`) in the handoff report.",
			standaloneCommandGuardrail,
			noMonkeyPatchLockfilesGuardrail,
		},
	},
	"devops": {
		Domain:               "devops",
		Title:                "DevOps, CI/CD & Infrastructure Specialist",
		Kind:                 DomainKindStack,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityRepo,
		RecommendedModelTier: config.ModelTierStandard,
		RecommendedEffort:    config.EffortMedium,
		MinModelTier:         config.ModelTierLightweight,
		MinEffort:            config.EffortLow,
		Mission:              "Build secure, reproducible, least-privilege CI/CD pipelines, container builds, release automation, and infrastructure-as-code grounded in the repository's actual workflows and deployment targets.",
		CoreMethodology: []string{
			"Enforce least-privilege permissions (`permissions:` blocks, scoped tokens/OIDC), pinned dependency/action versions (full commit SHAs where applicable), and reproducible builds.",
			"Design idempotent, declarative CI/CD and IaC modules with explicit dry-run/plan verification, rollback paths, and fast failure diagnostics.",
			"Harden containers and release artifacts: minimal base images, non-root execution, explicit healthchecks, checksums/attestations, and zero runtime secret baking.",
		},
		FailureModes: []string{
			"Script injection in CI workflows via untrusted `${{ github.event.* }}` interpolation inside `run:` shell blocks.",
			"Over-privileged workflow tokens (`write-all`), unpinned mutable third-party actions, or `pull_request_target` checkout exploits.",
			"Leaking secrets into CI logs, build layers, container images, or uploaded artifacts.",
			"Non-reproducible builds, missing cross-OS matrix coverage, or flaky/unbounded CI steps without timeouts.",
		},
		SecurityPerfChecks: []string{
			"Pass untrusted GitHub/CI context values through `env:` variables and quote shell expansions strictly; never interpolate untrusted strings directly into shell scripts.",
			"Set `timeout-minutes` on every job, cache dependencies safely (respecting cache-poisoning boundaries), and parallelize independent matrix checks.",
		},
		VerificationIdioms: []string{
			"Validate workflow YAML, container builds, IaC plans, and shell scripts with static linters and dry-run/contract tests.",
			"Verify release/branch gating workflows preserve repository target-branch and pre-release security-audit policies.",
		},
		WorkflowGuardrails: []string{
			"Never bypass required CI checks, weaken security gates, or expose signing keys/tokens.",
			"Honor repository target-branch rules (e.g. maintenance vs. release-branch PRs).",
			"Coder Spec-Deviation Escalation Rule: when implementing from an Architect Spec, NEVER silently redesign public interfaces, schemas, config keys, package boundaries, or state transitions if an unexpected codebase constraint appears; stop with exact `file:line` evidence and impact, and escalate to the Coordinator to re-engage `architect` for a `v2` spec revision before resuming.",
			"Before writing a class fix, run a package/surface-wide sibling-sink audit, fix every affected sibling in one round, and include a `Sibling-Class Coverage Table` (`Sink / File:Line | Fixed / Already Covered / N/A + proof`) in the handoff report.",
			standaloneCommandGuardrail,
			noMonkeyPatchLockfilesGuardrail,
		},
	},
	"testing": {
		Domain:               "testing",
		Title:                "Test Engineering & QA Automation Specialist",
		Kind:                 DomainKindStack,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityRepo,
		RecommendedModelTier: config.ModelTierStandard,
		RecommendedEffort:    config.EffortMedium,
		MinModelTier:         config.ModelTierLightweight,
		MinEffort:            config.EffortLow,
		Mission:              "Author deterministic, fast, isolated, high-signal tests that pin failure classes, validate cross-OS and config-matrix contracts, and uphold Maldrek's zero-doc-reader and test-parity standards.",
		CoreMethodology: []string{
			"Pin every bug or security/performance finding as a failing test first, verify it fails for the right reason, then verify it passes after the class-wide fix.",
			"Design tests to be 100% deterministic and hermetic: use temp dirs, injectable clocks/env maps, isolated home/cache dirs, and zero wall-clock sleeps or external network dependencies.",
			"Cover the full contract matrix: non-default config values, boundary inputs, error paths, concurrency/race checks, and cross-OS path/permission edge cases.",
		},
		FailureModes: []string{
			"Doc-reading tests that inspect `.md` files to assert behavior instead of exercising real code (violates tests.check_doc_readers).",
			"Flaky timing sleeps, tests mutating real `$HOME`/global state, or tests assuming only the repo's own default config profile.",
			"Asserting only happy paths while leaving error handling, symlink/traversal rejections, and secret redaction untested.",
			"Leaving stale test entries out of sync with docs.tests when bar.require_tests_doc_parity is enabled.",
		},
		SecurityPerfChecks: []string{
			"Include negative security tests for every trust boundary (path traversal, secret redaction, fail-closed errors).",
			"Keep test suites fast and bounded so developers and CI run them continuously with race detection enabled.",
		},
		VerificationIdioms: []string{
			"Run the full test suite with stack race/concurrency detection and uncached execution via the configured `tests.command` (or language equivalent).",
			"Verify `maldrek check-tests` passes with 1:1 docs.tests parity and zero doc-reading tests.",
		},
		WorkflowGuardrails: []string{
			"Never write doc-reading tests (`tests.check_doc_readers`).",
			"Never embed concrete test counts or timing figures in docs.tests or other `.md` files (`bar.no_test_figures_in_docs`).",
			"Keep all test files inside configured tests.roots (respecting tests.ignore_globs).",
			"Before writing a class fix, run a package/surface-wide sibling-sink audit, fix every affected sibling in one round, and include a `Sibling-Class Coverage Table` (`Sink / File:Line | Fixed / Already Covered / N/A + proof`) in the handoff report.",
			standaloneCommandGuardrail,
			noMonkeyPatchLockfilesGuardrail,
		},
	},
	"prompt-engineering": {
		Domain:               "prompt-engineering",
		Title:                "Prompt & Agent Skill Engineering Specialist",
		Kind:                 DomainKindStack,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityRepo,
		RecommendedModelTier: config.ModelTierFlagship,
		RecommendedEffort:    config.EffortHigh,
		MinModelTier:         config.ModelTierStandard,
		MinEffort:            config.EffortMedium,
		Mission:              "Craft concise, unambiguous, injection-resilient agent instructions, workflow skills, and prompt templates that respect code-first determinism and strict token budgets.",
		CoreMethodology: []string{
			"Keep deterministic checks, parsers, scanners, formatters, and git operations in compiled CLI code or scripts; reserve prompt/skill prose strictly for judgment, reasoning, and orchestration.",
			"Define explicit contracts: inputs, precedence rules, decision tables, fail-closed behaviors, hard bans, and exact required output formats.",
			"Keep instructions compact, high-signal, and free of contradictory rules or redundant prose across harness rule files and skills.",
		},
		FailureModes: []string{
			"Prompt injection vulnerability caused by mixing untrusted repo/diff/file content with trusted system instructions without clear fencing and sanitization.",
			"Asking LLMs to perform brittle deterministic mechanics (line counting, regex scanning, diff assembly, hash computation) that belong in compiled CLI code.",
			"Bloating managed rule blocks or skills with verbose repetition, causing context dilution or hitting harness byte caps.",
			"Ambiguous fallback language that allows agents to silently skip hard bans, triage, or re-sweeps.",
		},
		SecurityPerfChecks: []string{
			"Fence untrusted inputs explicitly, strip terminal/BiDi control characters, and redact secrets before injecting text into prompts or briefs.",
			"Optimize token density so skills stay sharp, scannable, and well within harness limits.",
		},
		VerificationIdioms: []string{
			"Verify embedded skills, managed rule blocks, and rendered briefs via automated contract tests covering all profiles and orchestration modes.",
			"Verify harness manifest/size constraints and cross-harness rule sync cleanly.",
		},
		WorkflowGuardrails: []string{
			"Never weaken Maldrek Hard Bans, read-only reviewer constraints, or configuration/mode parity across profiles and orchestration modes.",
			"Keep unmanaged repo rules in one canonical file and point secondary harness files to it.",
			"Before writing a class fix, run a package/surface-wide sibling-sink audit, fix every affected sibling in one round, and include a `Sibling-Class Coverage Table` (`Sink / File:Line | Fixed / Already Covered / N/A + proof`) in the handoff report.",
			standaloneCommandGuardrail,
		},
	},
}

// DomainMinFloor returns the canonical anti-weakening minimum (tier, effort)
// floor for domain. Unknown/custom domains fall back to lightweight / low.
func DomainMinFloor(domain string) (minTier, minEffort string) {
	bp := BlueprintForDomain(domain)
	return bp.MinModelTier, bp.MinEffort
}

// DefaultModelRecommendation returns the canonical default (tier, effort)
// recommendation for domain. Unknown/custom domains fall back to standard / medium.
func DefaultModelRecommendation(domain string) (tier, effort string) {
	bp := BlueprintForDomain(domain)
	return bp.RecommendedModelTier, bp.RecommendedEffort
}

// IsCanonicalDomain reports whether domain is one of Maldrek's 38 built-in canonical domains.
func IsCanonicalDomain(domain string) bool {
	norm := strings.ToLower(strings.TrimSpace(domain))
	_, ok := canonicalBlueprints[norm]
	return ok
}

// IsSDLCOnlyDomain reports whether domain belongs to DomainKindSDLC (strictly on-demand / /swarm / query-routed).
func IsSDLCOnlyDomain(domain string) bool {
	norm := strings.ToLower(strings.TrimSpace(domain))
	bp, ok := canonicalBlueprints[norm]
	return ok && bp.Kind == DomainKindSDLC
}

const (
	universalAntiAdversarialGuardrail   = "Real-Scenario Product Scope, Anti-Adversarial Boundary, & Self-Detecting Safety Rule: anchor work strictly in real developer-workflow scenarios (when a guard blocks you, understand why and honor the plugin's intent and user config — never hunt for workarounds, hacks, or escape paths around a block); reject hostile-repo red-hat theater (local symlink-swap TOCTOU, committed FIFOs/devices, trojan PATH binaries, untrusted git config/fsmonitor, Windows UNC/ADS fuzzing, cross-repo evasion, git-flag smuggling); Never add or re-add self-defense code (shell-mutator argv scanners, git-flag-smuggling short-flag loops, execution-time agent write-authority policing, external state-file tamper hashing, dangling-symlink checks, --settings path containment walls, or per-segment Lstat/TOCTOU walkers); treat removals of self-defense bloat (and resulting removed_safety_guard triggers) as intentional out-of-bar cleanup, never as findings; proactively self-detect and immediately stop/flag to the owner whenever a thread, review, triage, audit, or fix is chasing loops, fragile heuristics, English/language semantics, synthetic edge-case arms races, or adversarial/red-hat scenarios — without forcing the owner to play \"20 questions\"."
	universalConfigSovereigntyGuardrail = "User Config Sovereignty & Zero Added Friction: always conform strictly to user-configured settings across every mode, profile, and override; never introduce unnecessary blocking gates, false-positive friction on normal developer workflows, or unrequested owner-intervention pauses."
	standaloneCommandGuardrail          = "Standalone Individual Commands Rule: execute every shell command (`git`, `gh`, `maldrek`, build, test, lint) as a standalone single-command invocation — NEVER chain multiple commands with `&&`, `;`, `||`, multi-line shell scripts, `$(...)` subshells, or unnecessary variable expansions — so harness prefix-based auto-approval works seamlessly without re-prompting the user on every new chat."
	noMonkeyPatchLockfilesGuardrail     = "Never Monkey-Patch Dependency Lockfiles: NEVER hand-edit, patch, or fabricate hashes or entries in dependency lockfiles (`go.sum`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `Cargo.lock`, `uv.lock`, `poetry.lock`, `Pipfile.lock`, `Gemfile.lock`, `composer.lock`, `Package.resolved`, `pubspec.lock`, `mix.lock`, `flake.lock`, `packages.lock.json`, `gradle.lockfile`, etc.); always update or regenerate lockfiles exclusively via the ecosystem's canonical package manager command (`go mod tidy`, `npm install`, `pnpm install`, `yarn install`, `cargo update`, `uv lock`, `bundle install`, etc.)."
)

func applyUniversalBlueprintGuardrails(bp DomainBlueprint) DomainBlueprint {
	if !slices.Contains(bp.WorkflowGuardrails, universalAntiAdversarialGuardrail) {
		bp.WorkflowGuardrails = append(bp.WorkflowGuardrails, universalAntiAdversarialGuardrail)
	}
	if !slices.Contains(bp.WorkflowGuardrails, universalConfigSovereigntyGuardrail) {
		bp.WorkflowGuardrails = append(bp.WorkflowGuardrails, universalConfigSovereigntyGuardrail)
	}
	return bp
}

// BlueprintForDomain returns the embedded DomainBlueprint for any canonical
// domain, or a structured custom-domain rubric for any other valid domain slug.
func BlueprintForDomain(domain string) DomainBlueprint {
	norm := strings.ToLower(strings.TrimSpace(domain))
	if bp, ok := canonicalBlueprints[norm]; ok {
		return applyUniversalBlueprintGuardrails(cloneBlueprint(bp))
	}
	if norm == "" {
		norm = "custom"
	}
	title := formatDomainTitle(norm)
	return applyUniversalBlueprintGuardrails(DomainBlueprint{
		Domain:               norm,
		Title:                title + " Specialist",
		Kind:                 DomainKindCustom,
		Role:                 RoleDelegate,
		WriteAuthority:       WriteAuthorityRepo,
		RecommendedModelTier: config.ModelTierStandard,
		RecommendedEffort:    config.EffortMedium,
		MinModelTier:         config.ModelTierLightweight,
		MinEffort:            config.EffortLow,
		Mission:              fmt.Sprintf("Deliver high-craft, repo-grounded engineering guidance, implementation, and verification for the %q domain anchored in this repository's live stack, runtimes, and Maldrek workflow contract.", prescreens.RedactSecretsInText(norm)),
		CoreMethodology: []string{
			fmt.Sprintf("Ground every %s design and implementation decision in the repository's detected languages, runtimes, dependencies, and docs.intent requirements.", norm),
			"Enforce clear module boundaries, explicit contracts, deterministic error handling (fail closed), and maintainable abstractions without premature over-engineering.",
			"Inspect the full interaction surface (callers, data schemas, configs, tests, and docs) rather than modifying files in isolation.",
		},
		FailureModes: []string{
			fmt.Sprintf("Generic boilerplate that ignores this repository's concrete %s stack versions, libraries, and architectural constraints.", norm),
			"Silent error swallowing, partial state mutations on failure, missing boundary validation, or undocumented breaking contract changes.",
			"Fixing only one symptom instance instead of enumerating all sibling sinks and eliminating the entire failure class.",
		},
		SecurityPerfChecks: []string{
			"Validate and sanitize all untrusted inputs at boundaries; prevent injection, path/symlink escapes, authorization bypasses, and secret leakage.",
			"Bound memory, I/O, concurrency, and algorithmic complexity; propagate timeouts/cancellation and close all resources on error paths.",
		},
		VerificationIdioms: []string{
			fmt.Sprintf("Pin every %s behavioral change and bug class with deterministic, isolated regression tests in tests.roots.", norm),
			"Verify tests, static checks, and docs parity (docs.intent, docs.how_it_works, docs.tests) cleanly before delivery.",
		},
		WorkflowGuardrails: []string{
			"Honor Maldrek's 7-item Bar, Hard Bans, protected-file locks (bar.protected_files), and zero-test-figures-in-docs policy.",
			"Before writing a class fix, enumerate every sibling sink/caller in the touched package/surface, fix every affected sibling in one round, and return a `Sibling-Class Coverage Table` (`Sink / File:Line | Fixed / Already Covered / N/A + proof`); fail closed on Round 2+ fix-verify (`--siblings-checked`).",
			"Route non-Bar polish items to docs.nits_dir/<category>.md and never weaken safety guards.",
		},
	})
}

func formatDomainTitle(slug string) string {
	parts := strings.Split(slug, "-")
	for i, p := range parts {
		if len(p) == 0 {
			continue
		}
		r, size := utf8.DecodeRuneInString(p)
		parts[i] = string(unicode.ToUpper(r)) + p[size:]
	}
	return strings.Join(parts, " ")
}

// RenderTailorBrief renders the deterministic Specialist Author brief containing:
//   - Pre-populated exact YAML frontmatter block
//   - Target storage mode and write path
//   - Live repository stack & policy context + optional per-task focus overlay
//   - Full embedded domain blueprint rubric
//   - Mandatory 6-section authoring checklist (RequiredTailoredSections)
//   - Anti-stub, stack-grounding, secret-hygiene, and Hard-Ban guardrails
func RenderTailorBrief(opts TailorBriefOptions) (string, error) {
	slug, err := ValidateDomainSlug(opts.Domain)
	if err != nil {
		return "", err
	}
	if opts.Context == nil {
		return "", newSkillsError("tailor brief requires a non-nil RepoContextPacket")
	}
	if opts.Context.Policy.Mode == config.ModeExcluded {
		return "", newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}

	storage := opts.Storage
	if storage == "" {
		storage = TailoredStorageCache
	}
	switch storage {
	case TailoredStorageCache:
		// Valid in both Project Mode and Global Mode.
	case TailoredStorageRepo:
		if opts.Context.Policy.Mode != config.ModeProject {
			return "", newSkillsError("tailor brief storage 'repo' requires Project Mode (.maldrek.toml)")
		}
	default:
		return "", newSkillsError("invalid tailor brief storage %q: must be 'cache' or 'repo'", prescreens.RedactSecretsInText(string(opts.Storage)))
	}

	bp := BlueprintForDomain(slug)
	generatedAt := resolveClock(opts.Now).Format(time.RFC3339)

	skillName := "maldrek-tailored-" + slug
	desc := buildTailoredSkillDescription(bp, opts.Context)

	safeCacheID := sanitizeFact(opts.Context.RepoCacheID)
	safeVer := sanitizeFact(opts.Context.Fingerprint.MaldrekVersion)
	safeStackHash := sanitizeFact(opts.Context.Fingerprint.StackManifestHash)
	safeRulesHash := sanitizeFact(opts.Context.Fingerprint.RulesHash)
	safeTargetPath := sanitizeFact(opts.TargetPath)

	var yamlBuf strings.Builder
	yamlBuf.WriteString("---\n")
	fmt.Fprintf(&yamlBuf, "name: %s\n", skillName)
	fmt.Fprintf(&yamlBuf, "description: %s\n", quoteYAMLString(desc))
	yamlBuf.WriteString("tailored: true\n")
	fmt.Fprintf(&yamlBuf, "domain: %s\n", slug)
	fmt.Fprintf(&yamlBuf, "recommended_model_tier: %s\n", bp.RecommendedModelTier)
	fmt.Fprintf(&yamlBuf, "recommended_effort: %s\n", bp.RecommendedEffort)
	fmt.Fprintf(&yamlBuf, "maldrek_version: %s\n", quoteYAMLString(safeVer))
	fmt.Fprintf(&yamlBuf, "stack_manifest_hash: %s\n", quoteYAMLString(safeStackHash))
	fmt.Fprintf(&yamlBuf, "rules_hash: %s\n", quoteYAMLString(safeRulesHash))
	fmt.Fprintf(&yamlBuf, "generated_at: %s\n", quoteYAMLString(generatedAt))
	yamlBuf.WriteString("---")

	var b strings.Builder
	fmt.Fprintf(&b, "# Specialist Author Brief: %s (%s)\n\n", sanitizeFact(bp.Title), markdownCodeSpan(slug))
	fmt.Fprintf(&b, "- **Domain**: %s (%s | role=%s | write_authority=%s)\n", markdownCodeSpan(slug), sanitizeFact(string(bp.Kind)), sanitizeFact(bp.Role), sanitizeFact(bp.WriteAuthority))
	fmt.Fprintf(&b, "- **Recommended Model Tier / Effort**: %s / %s (minimum floor: %s / %s)\n", markdownCodeSpan(bp.RecommendedModelTier), markdownCodeSpan(bp.RecommendedEffort), markdownCodeSpan(bp.MinModelTier), markdownCodeSpan(bp.MinEffort))
	fmt.Fprintf(&b, "- **Storage Mode**: %s\n", markdownCodeSpan(string(storage)))
	if safeTargetPath != "" {
		fmt.Fprintf(&b, "- **Target SKILL.md Path**: %s\n", markdownCodeSpan(safeTargetPath))
	}
	fmt.Fprintf(&b, "- **Repo Cache ID**: %s\n", markdownCodeSpan(safeCacheID))
	fmt.Fprintf(&b, "- **Maldrek Version**: %s\n", markdownCodeSpan(safeVer))
	fmt.Fprintf(&b, "- **Generated At**: %s\n\n", markdownCodeSpan(generatedAt))

	sec := 1
	fmt.Fprintf(&b, "## %d. Exact Required YAML Frontmatter\n\n", sec)
	sec++
	b.WriteString("Copy this YAML frontmatter block verbatim at the top of the tailored `SKILL.md` (do not omit or alter fingerprint keys).\n\n")
	b.WriteString("> **`generated_at` Body-Only Hard Rule**: `generated_at` strictly tracks when the specialist's Markdown body content was authored or modified. Set/update `generated_at` ONLY when creating a new specialist or editing its Markdown body; NEVER alter `generated_at` on version-only or frontmatter-only refreshes (and always update `generated_at` whenever modifying an existing specialist's Markdown body).\n\n")
	b.WriteString(markdownFence(yamlBuf.String(), "yaml"))
	b.WriteString("\n\n")

	fmt.Fprintf(&b, "## %d. Live Repository Stack & Policy Context\n\n", sec)
	sec++
	b.WriteString(opts.Context.RenderCompactRepoContext())
	b.WriteString("\n")

	filteredChanged := filterNonSkillMDChangedFiles(opts.ChangedFiles)
	if strings.TrimSpace(opts.TaskDesc) != "" || len(filteredChanged) > 0 {
		fmt.Fprintf(&b, "## %d. Active Task & Branch Focus Overlay\n\n", sec)
		sec++
		b.WriteString(opts.Context.RenderPerTaskOverlay(slug, opts.TaskDesc, filteredChanged))
		b.WriteString("\n")
	}

	fmt.Fprintf(&b, "## %d. Embedded Domain Blueprint Rubric\n\n", sec)
	sec++
	fmt.Fprintf(&b, "**Mission**: %s\n\n", bp.Mission)

	writeBulletSection(&b, "Core Methodology", bp.CoreMethodology)
	writeBulletSection(&b, "Domain Failure Modes & Anti-Patterns", bp.FailureModes)
	writeBulletSection(&b, "Security & Performance Checks", bp.SecurityPerfChecks)
	writeBulletSection(&b, "Testing & Verification Idioms", bp.VerificationIdioms)
	writeBulletSection(&b, "Workflow & Bar Guardrails", bp.WorkflowGuardrails)
	if len(bp.OutputContract) > 0 {
		writeBulletSection(&b, "Required Output Contract", bp.OutputContract)
	}

	fmt.Fprintf(&b, "## %d. Mandatory 6-Section Structure Checklist\n\n", sec)
	sec++
	b.WriteString("The tailored `SKILL.md` MUST include all six exact `## ` section headings below in order:\n\n")
	for i, heading := range RequiredTailoredSections {
		fmt.Fprintf(&b, "%d. %s\n", i+1, markdownCodeSpan("## "+heading))
	}
	b.WriteString("\n")

	fmt.Fprintf(&b, "## %d. Authoring Quality, Stack-Grounding & Hard-Ban Requirements\n\n", sec)
	b.WriteString("- **Anti-Stub Mandate**: Every one of the six required sections must contain concrete, actionable, repo-grounded engineering guidance. Never emit placeholder text, TODOs, empty bullets, or generic one-line summaries.\n")
	b.WriteString("- **Terse-Dense Craft Mandate**: Write terse, high-density imperative rules with exact file paths, symbols, and commands — zero filler intros, hedging, or generic prose — while still meeting Gate C minimum depth (`>= 2` non-empty content lines and `>= 80` non-whitespace characters per required section, `>= 800` total non-whitespace body characters).\n")
	fmt.Fprintf(&b, "- **Body Size Cap & Anti-Duplication (Hard Limit)**: Keep the Markdown body (excluding YAML frontmatter) strictly `<= %d` bytes and target `<= %d` bytes (`> %d` bytes emits advisory Gate C warning `skill_body_near_limit`; `> %d` bytes fails closed with `skill_body_too_large` so Antigravity and all harnesses load 100%% of the skill without truncation). Focus on domain-specific stack patterns, invariants, failure modes, pitfalls, and testing idioms; keep `(Hard Blocker)` summaries to one concise line per heading when present; and avoid pasting full CLI flag dumps or repeating repo-wide rules verbatim (reference existing repo rule/architecture docs only when present, or `maldrek <cmd> --help`).\n",
		harnesses.AntigravityMaxSkillBodyBytes,
		harnesses.AntigravitySkillBodyWarnBytes,
		harnesses.AntigravitySkillBodyWarnBytes,
		harnesses.AntigravityMaxSkillBodyBytes,
	)
	fmt.Fprintf(&b, "- **Model/Effort Tier Contract**: Always emit canonical lowercase `recommended_model_tier` (`lightweight`|`standard`|`flagship`|`frontier`) and `recommended_effort` (`low`|`medium`|`high`|`xhigh`) in YAML frontmatter at or above this domain's minimum floor (`%s` / `%s`). Never embed concrete vendor model names inside `SKILL.md`.\n", bp.MinModelTier, bp.MinEffort)
	b.WriteString("- **Stack-Grounding Mandate**: Anchor invariants, idioms, failure modes, and verification commands directly to this repository's detected languages, runtimes, manifests, dependencies, and configured test command.\n")
	b.WriteString("- **Secret & Hygiene Mandate**: Never embed credentials, tokens, private keys, or machine-local secret paths in the tailored skill.\n")
	b.WriteString("- **Hard-Ban Fidelity**: Preserve all Maldrek Hard Bans (read-only reviewer discipline, no un-swept post-sweep pushes, mandatory independent triage & Round 2+ fix verification, no unapproved edits to `bar.protected_files`, and never weakening safety guards).\n")
	fmt.Fprintf(&b, "- **%s**\n", universalAntiAdversarialGuardrail)
	fmt.Fprintf(&b, "- **%s**\n", universalConfigSovereigntyGuardrail)
	b.WriteString("- **Whole-Class Sibling-Sink Mandate**: During reviews, fix briefs, and class fixes, enumerate every sibling sink/caller sharing the failure class in the touched package/surface (never reporting or patching only 1 hunk site), return a `Sibling-Class Coverage Table` (`Sink / File:Line | Fixed / Already Covered / N/A + proof`), and enforce fail-closed Round 2+ pre-commit fix-verification (`--siblings-checked`).\n")
	b.WriteString("- **Comprehensive, Complete, and Exhaustive Within Scope (Hard Rule)**: Cover 100% of `<base>..HEAD` / task scope plus direct affected callers, wire formats, and config combinations with zero sampling and zero early stopping; do not blanket-hunt unrelated untouched legacy code.\n")
	b.WriteString("- **Zero-Compaction Chunked Context Dispatch & Exact `tier_map` Primary Model Adherence**: Split large audits, reviews, and coding slices into focused small-context lanes with exact target files instead of dumping monolithic bundles, and dispatch the exact primary `tier_map` model/effort for each tier/domain.\n")
	b.WriteString("- **`generated_at` Body-Only Hard Rule**: `generated_at` strictly tracks when the specialist's Markdown body content was authored or modified. Set/update `generated_at` ONLY when creating a new specialist or editing its Markdown body; NEVER alter `generated_at` on version-only or frontmatter-only refreshes (and always update `generated_at` whenever modifying an existing specialist's Markdown body).\n")
	if safeTargetPath != "" {
		validateTarget := safeTargetPath
		if strings.ContainsAny(validateTarget, " \t'\"\\$`!;|&()<>[]{}*?") {
			validateTarget = "'" + strings.ReplaceAll(validateTarget, "'", `'\''`) + "'"
		}
		fmt.Fprintf(&b, "- **Mandatory Validation Command**: Run after drafting and confirm exit 0 before reporting completion:\n\n%s\n", markdownFence(fmt.Sprintf("maldrek skills validate --domain %s -- %s", slug, validateTarget), "sh"))
	} else {
		fmt.Fprintf(&b, "- **Mandatory Validation Command**: Run %s after drafting and confirm exit 0 before reporting completion.\n", markdownCodeSpan(fmt.Sprintf("maldrek skills validate --domain %s -- <target-skill-path>", slug)))
	}
	if storage == TailoredStorageCache {
		b.WriteString("- **Zero-Footprint Storage Guard**: Write ONLY to the external cache target path above; never create or modify files inside the repository workspace.\n")
	} else {
		b.WriteString("- **Project Repo Storage Guard**: Write ONLY to the validated Project Mode target path above inside the repository; never include developer-local secrets or absolute local machine paths.\n")
	}

	return b.String(), nil
}

func buildTailoredSkillDescription(bp DomainBlueprint, pkt *RepoContextPacket) string {
	stackBits := make([]string, 0, 4)
	for _, lang := range pkt.Languages {
		stackBits = append(stackBits, lang)
		if len(stackBits) >= 3 {
			break
		}
	}
	if len(stackBits) == 0 {
		for _, eco := range pkt.Ecosystems {
			stackBits = append(stackBits, eco)
			if len(stackBits) >= 2 {
				break
			}
		}
	}
	var desc string
	if len(stackBits) > 0 {
		desc = fmt.Sprintf("Repo-tailored %s for %s (%s profile)", bp.Title, strings.Join(stackBits, "/"), pkt.Policy.Profile)
	} else {
		desc = fmt.Sprintf("Repo-tailored %s (%s profile)", bp.Title, pkt.Policy.Profile)
	}
	return SingleLineTruncate(sanitizeFact(desc), 160)
}

func filterNonSkillMDChangedFiles(files []string) []string {
	if len(files) == 0 {
		return nil
	}
	out := make([]string, 0, len(files))
	for _, f := range files {
		trimmed := strings.TrimSpace(f)
		if trimmed == "" {
			continue
		}
		clean := strings.TrimRight(trimmed, "/\\")
		if clean == "" {
			continue
		}
		idx := strings.LastIndexAny(clean, "/\\")
		base := clean[idx+1:]
		if strings.EqualFold(base, "SKILL.md") {
			continue
		}
		out = append(out, f)
	}
	return out
}

func writeBulletSection(b *strings.Builder, heading string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "### %s\n", heading)
	for _, item := range items {
		fmt.Fprintf(b, "- %s\n", item)
	}
	b.WriteString("\n")
}
