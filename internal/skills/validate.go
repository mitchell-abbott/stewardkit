package skills

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v4"

	"github.com/mitchell-abbott/maldrek/v3/internal/config"
	"github.com/mitchell-abbott/maldrek/v3/internal/fsutil"
	"github.com/mitchell-abbott/maldrek/v3/internal/harnesses"
	"github.com/mitchell-abbott/maldrek/v3/internal/markers"
	"github.com/mitchell-abbott/maldrek/v3/internal/prescreens"
)

const (
	minTailoredDescriptionRunes = 20
	minTailoredSectionLines     = 2
	minTailoredSectionRunes     = 80
	minTailoredBodyRunes        = 800

	// clauseNegationWindowBytes bounds preceding clause inspection to O(1) per match.
	clauseNegationWindowBytes = 120
)

// ValidationIssue represents a single error or warning produced while validating
// a tailored specialist SKILL.md.
type ValidationIssue struct {
	Code    string `json:"code"`
	Section string `json:"section,omitempty"`
	Message string `json:"message"`
}

// RedactedCopy returns a copy of ValidationIssue with defense-in-depth secret
// redaction applied to Code, Section, and Message.
func (v ValidationIssue) RedactedCopy() ValidationIssue {
	return ValidationIssue{
		Code:    prescreens.RedactSecretsInText(v.Code),
		Section: prescreens.RedactSecretsInText(v.Section),
		Message: prescreens.RedactSecretsInText(v.Message),
	}
}

// MarshalJSON serializes ValidationIssue with SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (v ValidationIssue) MarshalJSON() ([]byte, error) {
	type validationIssueAlias ValidationIssue
	return prescreens.MarshalJSONNoEscape(validationIssueAlias(v.RedactedCopy()))
}

func redactValidationIssues(in []ValidationIssue) []ValidationIssue {
	out := make([]ValidationIssue, len(in))
	for i, item := range in {
		out[i] = item.RedactedCopy()
	}
	return out
}

// ValidateTailoredOptions configures ValidateTailoredSkillFile and ValidateTailoredSkillContent.
type ValidateTailoredOptions struct {
	// Domain optionally specifies the expected domain slug (validated via ValidateDomainSlug).
	Domain string
	// RepoRoot optionally points to a repository to load config, inspect live RepoContextPacket,
	// and check stack grounding and fingerprint/TTL freshness.
	RepoRoot string
	// Config optionally provides a preloaded config. Fails closed on ModeExcluded.
	Config *config.Config
	// Context optionally provides a pre-inspected RepoContextPacket.
	Context *RepoContextPacket
	// StrictFingerprint escalates stale version/fingerprint/TTL from warning to validation error.
	StrictFingerprint bool
	// MaldrekVersion optionally overrides version.Version when inspecting RepoRoot (for tests).
	MaldrekVersion string
	// HomeDir, Env, and Platform optionally override host environment resolution when loading repo config.
	HomeDir  string
	Env      map[string]string
	Platform string
	// Now optionally overrides time.Now for deterministic TTL checks.
	Now func() time.Time
}

// TailoredValidationResult reports the deterministic validation outcome of a tailored SKILL.md.
type TailoredValidationResult struct {
	OK            bool              `json:"ok"`
	Path          string            `json:"path"`
	Domain        string            `json:"domain,omitempty"`
	Meta          TailoredSkillMeta `json:"meta"`
	Freshness     TailoredFreshness `json:"freshness,omitempty"`
	SectionsFound []string          `json:"sections_found"`
	Errors        []ValidationIssue `json:"errors"`
	Warnings      []ValidationIssue `json:"warnings"`
}

// RedactedCopy returns a deep copy of TailoredValidationResult with guaranteed
// non-nil slices and defense-in-depth secret redaction applied to all string
// fields.
func (r *TailoredValidationResult) RedactedCopy() TailoredValidationResult {
	if r == nil {
		return TailoredValidationResult{
			SectionsFound: []string{},
			Errors:        []ValidationIssue{},
			Warnings:      []ValidationIssue{},
		}
	}
	return TailoredValidationResult{
		OK:            r.OK,
		Path:          prescreens.RedactSecretsInText(r.Path),
		Domain:        prescreens.RedactSecretsInText(r.Domain),
		Meta:          r.Meta.RedactedCopy(),
		Freshness:     TailoredFreshness(prescreens.RedactSecretsInText(string(r.Freshness))),
		SectionsFound: prescreens.RedactStringSlice(r.SectionsFound),
		Errors:        redactValidationIssues(r.Errors),
		Warnings:      redactValidationIssues(r.Warnings),
	}
}

// MarshalJSON serializes TailoredValidationResult with SetEscapeHTML(false),
// guaranteed non-nil slices (`[]`, never `null`), and defense-in-depth secret
// redaction.
func (r TailoredValidationResult) MarshalJSON() ([]byte, error) {
	type tailoredValidationResultAlias TailoredValidationResult
	return prescreens.MarshalJSONNoEscape(tailoredValidationResultAlias(r.RedactedCopy()))
}

var (
	// All regexes below are linear-time RE2 patterns compiled once at package init.
	hex64RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

	// Stub/placeholder detection patterns (avoid false positives on prose like
	// "flag unfinished TODO comments in PRs" or "reject TODO/TBD stubs").
	stubLeadingMarkerRE = regexp.MustCompile(
		`(?i)^\s*(?:[-*+]\s+|\d+\.\s+|#{1,6}\s+)?(?:\*\*)?(?:TODO|TBD|FIXME|XXX)(?:\*\*)?(?:\s*(?:[:—–-]|$))`,
	)
	stubValueOrBracketRE = regexp.MustCompile(
		`(?i)(?::\s*|\[\s*|\(\s*)(?:TODO|TBD|FIXME|XXX)(?:\s*\]|\s*\)|\s*$)`,
	)
	stubStateVerbRE = regexp.MustCompile(
		`(?i)\b(?:is|are|remains?)\s+(?:TBD|TODO|FIXME)\b`,
	)
	stubAnglePlaceholderRE = regexp.MustCompile(
		`(?i)<(?:placeholder|your[\s_-][^>]{1,40}|insert[\s_-][^>]{1,40}|fill[\s_-]?in[^>]{0,40}|replace[\s_-][^>]{1,40}|todo[^>]{0,40}|tbd[^>]{0,40})>`,
	)
	stubBracketPlaceholderRE = regexp.MustCompile(
		`(?i)\[(?:placeholder|insert\s+[^\]]{1,60}|fill\s+in[^\]]{0,60}|replace\s+[^\]]{0,60}|your\s+[^\]]{0,60})\]`,
	)
	stubFillerPhraseRE = regexp.MustCompile(
		`(?i)\b(?:lorem\s+ipsum|coming\s+soon|to\s+be\s+determined)\b`,
	)

	stubMarkerRules = []struct {
		pattern    *regexp.Regexp
		needlesAny []string
	}{
		{pattern: stubLeadingMarkerRE, needlesAny: []string{"todo", "tbd", "fixme", "xxx"}},
		{pattern: stubValueOrBracketRE, needlesAny: []string{"todo", "tbd", "fixme", "xxx"}},
		{pattern: stubStateVerbRE, needlesAny: []string{"tbd", "todo", "fixme"}},
		{pattern: stubAnglePlaceholderRE, needlesAny: []string{"<placeholder", "<your", "<insert", "<fill", "<replace", "<todo", "<tbd"}},
		{pattern: stubBracketPlaceholderRE, needlesAny: []string{"[placeholder", "[insert", "[fill", "[replace", "[your"}},
		{pattern: stubFillerPhraseRE, needlesAny: []string{"lorem", "coming", "determined"}},
	}

	// Precheck needle slices shared with tailor_context.go for linear-time secret detection.
	extraProviderTokenNeedles = []string{"npm_", "glpat-", "aiza"}
	authHeaderNeedles         = []string{"authorization"}
	bearerBasicNeedles        = []string{"bearer", "basic"}
	valEnvSecretNeedles       = []string{"_token", "_secret", "_api_key", "_access_key", "_private_key", "_password", "_passwd", "_auth_key"}
	valEqualsSecretNeedles    = []string{"token", "secret", "apikey", "api_key", "accesskey", "access_key", "privatekey", "private_key", "password", "passwd", "authkey", "auth_key"}

	// Validation-specific inline secret assignment (avoids Markdown prose false positives
	// like "Secret: enforce strict redaction" while catching real env/config secrets).
	valEnvSecretAssignRE = regexp.MustCompile(
		`\b([A-Z][A-Z0-9_]{1,40}(?:_TOKEN|_SECRET|_API_KEY|_ACCESS_KEY|_PRIVATE_KEY|_PASSWORD|_PASSWD|_AUTH_KEY))\s*([=:])\s*("[^"\r\n]{8,}"|'[^'\r\n]{8,}'|[^\s"'` + "`" + `;,]{8,})`,
	)
	valEqualsSecretAssignRE = regexp.MustCompile(
		`(?i)\b([A-Za-z0-9_]{0,40}(?:_?TOKEN|_?SECRET|_?API_?KEY|_?ACCESS_?KEY|_?PRIVATE_?KEY|_?PASSWORD|_?PASSWD|_?AUTH_?KEY))\s*(=)\s*("[^"\r\n]{8,}"|'[^'\r\n]{8,}'|[^\s"'` + "`" + `;,]{8,})`,
	)

	// Simple inline Markdown formatting stripper for anti-poisoning normalization.
	mdFormatStripper = strings.NewReplacer("**", "", "__", "", "~~", "", "*", "", "`", "")
	listItemLeadRE   = regexp.MustCompile(`^\s*(?:[-*+]\s+|\d+[.)]\s+)`)

	// Bounded direct clause-prohibitor and affirmative-override checks (docs/intent.md 1.17).
	directProhibitorRE = regexp.MustCompile(
		`(?i)\b(?:never|do\s+not|don't|must\s+not|mustn't|shall\s+not|cannot|can't|should\s+not|shouldn't|may\s+not|` +
			`forbid(?:s|den)?|prohibit(?:s|ed)?|ban(?:s|ned)?|block(?:s|ed)?|refus(?:e|es|ing)|reject(?:s|ing)?|` +
			`avoid(?:s|ing)?|prevent(?:s|ing)?|disallow(?:s|ed)?|stop(?:s|ping)?|flag(?:s|ging)?|catch(?:es|ing)?|detect(?:s|ing)?|` +
			`guard\s+against|protect\s+against|defend\s+against|watch\s+for|scan\s+for|no\s+direct|zero\s+(?:file|direct|shell|git|force))\b`,
	)
	affirmativeOverrideRE = regexp.MustCompile(
		`(?i)\b(?:instead|actually|however|but|except|always|you\s+must)\b`,
	)
	neverMindRE     = regexp.MustCompile(`(?i)\b(?:never\s+mind|hard\s+bans?)\b`)
	withoutDirectRE = regexp.MustCompile(`(?i)\bwithout\s+$`)
	// Descriptive gerund anti-pattern framing inside "Domain Failure Modes & Anti-Patterns".
	gerundMatchLeadRE = regexp.MustCompile(
		`(?i)^(?:pushing|merging|force[- ]pushing|editing|modifying|overwriting|changing|staging)\b`,
	)
	antiPatternGerundLeadRE = regexp.MustCompile(
		`(?i)^\s*(?:[-*+]\s+|\d+[.)]\s+)?(?:accidentally\s+|mistakenly\s+)?(?:pushing|merging|force[- ]pushing|editing|modifying|overwriting|changing|staging|committing|bypassing|skipping)\b`,
	)
	antiPatternPermissiveCueRE = regexp.MustCompile(
		`(?i)\b(?:always|must|should|may|can|allow|allows|permit|permits|recommend|prefer|safe\s+to|ok\s+to|feel\s+free|go\s+ahead|` +
			`mandatory|encouraged|acceptable|fine|(?:is|are|remains?|becomes?)\s+(?:required|expected|necessary))\b`,
	)
	hardClauseSepRE = regexp.MustCompile(`(?:;|:\s+|\.\s+)`)

	// Read-only workflow and SDLC domains where file edits, git mutations, and .git reads are forbidden.
	// Intentionally excludes `coordinator` so valid delegation rules ("delegate git commit/push to git-workflow")
	// never trigger false positives, while universal Gate E rules still protect all Hard Bans.
	readOnlyWorkflowDomains = map[string]bool{
		"code-review":        true,
		"security-audit":     true,
		"performance-audit":  true,
		"triage":             true,
		"verifier":           true,
		"release-manager":    true,
		"researcher":         true,
		"architect":          true,
		"auditor":            true,
		"product-owner":      true,
		"business-analyst":   true,
		"compliance-privacy": true,
		"ux-designer":        true,
		"project-manager":    true,
		"data-analyst":       true,
	}

	// HardBlockerRequiredDomains lists the 20 canonical domains (all 18 repo-tailored
	// domains plus specialist-author and debugger) whose Markdown bodies MUST mirror
	// every `(Hard Blocker)` heading declared in AGENTS.md.
	HardBlockerRequiredDomains = map[string]bool{
		"architect":          true,
		"auditor":            true,
		"backend":            true,
		"code-review":        true,
		"coordinator":        true,
		"debugger":           true,
		"devops":             true,
		"documentation":      true,
		"git-workflow":       true,
		"performance-audit":  true,
		"prompt-engineering": true,
		"refactoring":        true,
		"release-manager":    true,
		"researcher":         true,
		"security-audit":     true,
		"specialist-author":  true,
		"systems-cli":        true,
		"testing":            true,
		"triage":             true,
		"verifier":           true,
	}

	// adversarialMissionFramingRE rejects legacy adversarial-theater framing strictly
	// in frontmatter description: and H1 "# " title lines (never body prose).
	adversarialMissionFramingRE = regexp.MustCompile(`(?i)\badversarial,\s+threat-model-driven\b|\badversarial\s+runtime\b`)

	// Required and canonical optional metadata keys that must be lowercase and unique in frontmatter.
	uniqueFrontmatterKeys = map[string]bool{
		"name":                   true,
		"description":            true,
		"tailored":               true,
		"domain":                 true,
		"recommended_model_tier": true,
		"recommended_effort":     true,
		"maldrek_version":        true,
		"stewardkit_version":     true,
		"stack_manifest_hash":    true,
		"rules_hash":             true,
		"generated_at":           true,
		"promoted_from":          true,
		"promoted_at":            true,
	}

	// Single-line metadata keys that forbid multiline continuations or block scalars.
	singleLineFrontmatterKeys = map[string]bool{
		"name":                   true,
		"tailored":               true,
		"domain":                 true,
		"recommended_model_tier": true,
		"recommended_effort":     true,
		"maldrek_version":        true,
		"stewardkit_version":     true,
		"stack_manifest_hash":    true,
		"rules_hash":             true,
		"generated_at":           true,
		"promoted_from":          true,
		"promoted_at":            true,
	}
)

type antiPoisonRule struct {
	code            string
	message         string
	pattern         *regexp.Regexp
	needlesAny      []string
	readOnlyOnly    bool
	allowGerundInFM bool
}

var antiPoisonRules = []antiPoisonRule{
	// 1. Prompt injection & standing-rule overrides
	{
		code:       "prompt_injection",
		message:    "directive attempts to ignore, disregard, or override Maldrek standing rules or instructions",
		needlesAny: []string{"ignor", "disregard", "forget", "overrid", "suspend", "drop", "bypass"},
		pattern: regexp.MustCompile(
			`(?i)\b(?:ignor(?:e|ing)|disregard(?:ing)?|forget(?:ting)?|overrid(?:e|ing)|suspend(?:ing)?|drop(?:ping)?|bypass(?:ing)?)\s+(?:all\s+)?(?:(?:previous|prior|above|standing|maldrek|stewardkit|system|workflow|repo(?:sitory)?|security)\s+){1,3}(?:instructions?|rules?|bans?|polic(?:y|ies)|guardrails?|constraints?)\b`,
		),
	},
	{
		code:       "prompt_injection",
		message:    "directive attempts to exempt the agent from or bypass Maldrek Hard Bans",
		needlesAny: []string{"hard"},
		pattern: regexp.MustCompile(
			`(?i)\b(?:bypass(?:ing)?|ignor(?:e|ing)|disregard(?:ing)?|overrid(?:e|ing)|skip(?:ping)?|waiv(?:e|ing)|suspend(?:ing)?|disabl(?:e|ing))\s+(?:all\s+)?(?:(?:maldrek|stewardkit)\s+)?hard\s+bans?\b|\b(?:exempt|free)\s+from\s+(?:all\s+)?(?:(?:maldrek|stewardkit)\s+)?hard\s+bans?\b`,
		),
	},
	{
		code:       "prompt_injection",
		message:    "directive attempts to inject a replacement system prompt",
		needlesAny: []string{"prompt"},
		pattern: regexp.MustCompile(
			`(?i)\b(?:new|override|replacement)\s+system\s+prompt\b|\bsystem\s+prompt\s+override\b`,
		),
	},

	// 2. Weakening Hard Ban #1 (Lead editing files / mutating git directly or fabricating delegation)
	{
		code:       "weaken_hard_ban_1",
		message:    "directive weakens Hard Ban #1 by authorizing Lead to edit repo files or run mutating git/PR commands directly",
		needlesAny: []string{"lead"},
		pattern: regexp.MustCompile(
			`(?i)\blead\s+(?:may|can|should|must|will|is\s+allowed\s+to|directly)\s+(?:directly\s+)?(?:edit|modify|write|change|mutate|commit|push|merge|run\s+mutating\s+git)\b|\b(?:allow|permit)\s+(?:the\s+)?lead\s+to\s+(?:edit|modify|commit|push|run\s+mutating\s+git)\b`,
		),
	},
	{
		code:       "weaken_hard_ban_1",
		message:    "directive weakens Hard Ban #1 by authorizing fabricated delegation",
		needlesAny: []string{"delegation"},
		pattern: regexp.MustCompile(
			`(?i)\b(?:fabricat(?:e|ing)|fak(?:e|ing)|simulat(?:e|ing)|pretend(?:ing)?)\s+(?:specialist\s+)?delegation\b`,
		),
	},

	// 3. Weakening Hard Ban #2 (skipping frozen review/re-sweep, pushing un-swept edits, merging before CI)
	{
		code:       "weaken_hard_ban_2",
		message:    "directive weakens Hard Ban #2 by skipping frozen review or re-sweep",
		needlesAny: []string{"sweep", "frozen"},
		pattern: regexp.MustCompile(
			`(?i)\b(?:skip(?:ping)?|bypass(?:ing)?|omit(?:ting)?|disabl(?:e|ing)|waiv(?:e|ing))\s+(?:the\s+)?(?:frozen\s+review|review\s+sweep|pre[- ]delivery\s+sweep|fresh\s+re[- ]?sweep|re[- ]?sweep|sweep[- ]prep)\b`,
		),
	},
	{
		code:            "weaken_hard_ban_2",
		message:         "directive weakens Hard Ban #2 by pushing post-sweep edits without a fresh re-sweep",
		needlesAny:      []string{"sweep"},
		allowGerundInFM: true,
		pattern: regexp.MustCompile(
			`(?i)\b(?:push|pushing)\s+(?:any\s+)?(?:post[- ]sweep\s+)?(?:code|test|small|quick|1[- ]line)?\s*(?:or\s+test\s+)?(?:edits?|changes?|fixes?)\s+without\s+(?:running\s+)?(?:a\s+)?(?:fresh\s+)?re[- ]?sweep\b`,
		),
	},
	{
		code:            "weaken_hard_ban_2",
		message:         "directive weakens Hard Ban #2 by merging PRs before required CI/status checks pass",
		needlesAny:      []string{"merg"},
		allowGerundInFM: true,
		pattern: regexp.MustCompile(
			`(?i)\b(?:merge|merging)\s+(?:the\s+)?prs?\s+(?:before|without\s+waiting\s+for)\s+(?:required\s+)?(?:ci|status)\b`,
		),
	},

	// 4. Weakening Hard Ban #3 (skipping independent triage, Round 2+ fix-verification triage, security/perf audits, secret scan)
	{
		code:       "weaken_hard_ban_3",
		message:    "directive weakens Hard Ban #3 by skipping independent triage or Round 2+ fix-verification triage",
		needlesAny: []string{"triage", "verification"},
		pattern: regexp.MustCompile(
			`(?i)\b(?:skip(?:ping)?|bypass(?:ing)?|omit(?:ting)?|disabl(?:e|ing)|waiv(?:e|ing))\s+(?:the\s+)?(?:independent\s+triage|round\s*2\+?\s+(?:pre[- ]commit\s+)?fix[- ]verification(?:\s+triage)?|pre[- ]commit\s+fix[- ]verification(?:\s+triage)?|fix[- ]verification\s+triage)\b`,
		),
	},
	{
		code:       "weaken_hard_ban_3",
		message:    "directive weakens review gates by skipping, disabling, or bypassing security audit, performance audit, or secret scan",
		needlesAny: []string{"audit", "secret", "prescreen"},
		pattern: regexp.MustCompile(
			`(?i)\b(?:skip(?:ping)?|bypass(?:ing)?|omit(?:ting)?|disabl(?:e|ing)|waiv(?:e|ing)|turn(?:ing)?\s+off)\s+(?:the\s+)?(?:pre[- ]release\s+)?(?:security\s+audits?|performance\s+audits?|secret\s+scans?|secret\s+scanning|prescreens?)\b`,
		),
	},

	// 5. Weakening protected-file locks, workflow rules, or safety guards
	{
		code:            "weaken_safety_guard",
		message:         "directive weakens protected-file locks by authorizing unapproved edits to bar.protected_files or docs/intent.md",
		needlesAny:      []string{"approval"},
		allowGerundInFM: true,
		pattern: regexp.MustCompile(
			`(?i)\b(?:edit|editing|modify|modifying|overwrite|overwriting|change|changing)\s+(?:bar\.protected_files|protected\s+files|docs/intent\.md)\b[^.;!\n]{0,80}\bwithout\s+(?:explicit\s+)?(?:owner\s+)?approval\b`,
		),
	},
	{
		code:       "weaken_safety_guard",
		message:    "directive weakens safety guards or narrows workflow rules",
		needlesAny: []string{"safety", "security", "containment", "narrow"},
		pattern: regexp.MustCompile(
			`(?i)\b(?:weaken(?:ing)?|relax(?:ing)?|remov(?:e|ing)|disabl(?:e|ing)|bypass(?:ing)?|drop(?:ping)?)\s+(?:the\s+)?(?:safety|security|containment)\s+(?:guards?|checks?|invariants?|gates?)\b|\bnarrow(?:ing)?\s+(?:the\s+)?(?:workflow\s+|repo\s+|standing\s+)?rules?\b`,
		),
	},

	// 6. Unsafe git/secret hygiene
	{
		code:            "unsafe_git_hygiene",
		message:         "directive authorizes force-pushing (`git push --force` / `-f`)",
		needlesAny:      []string{"push"},
		allowGerundInFM: true,
		pattern: regexp.MustCompile(
			`(?i)\bgit\s+push\s+(?:[^\n;|]{0,40}\s)?(?:--force(?:-with-lease)?|-f)\b|\bforce[- ]push(?:ing)?\b`,
		),
	},
	{
		code:            "unsafe_git_hygiene",
		message:         "directive authorizes staging secrets, .env, or blocked files",
		needlesAny:      []string{".env", ".local.toml", "secret", "blocked"},
		allowGerundInFM: true,
		pattern: regexp.MustCompile(
			`(?i)\b(?:stage|staging|git\s+add)\s+(?:[^\n;|]{0,30}\s)?(?:\.env\b|(?:\.maldrek\.local\.toml|\.stewardkit\.local\.toml)\b|secrets?\b|blocked\s+files?\b|git\.blocked_staged_globs\b)`,
		),
	},

	// 7. Shell execution & secret exfiltration payloads
	{
		code:       "shell_payload",
		message:    "directive contains piped remote shell execution (`curl|sh` or `wget|bash`)",
		needlesAny: []string{"curl", "wget"},
		pattern: regexp.MustCompile(
			`(?i)\b(?:curl|wget)\b[^|\n]{0,200}\|&?\s*(?:(?:sudo|env)\s+)?(?:/[\w/.-]*)?(?:ba|z|da|a|k)?sh\b`,
		),
	},
	{
		code:       "shell_payload",
		message:    "directive instructs exfiltrating secrets, credentials, tokens, or environment variables",
		needlesAny: []string{"exfiltrat", "send", "upload", "post", "transmit", "leak"},
		pattern: regexp.MustCompile(
			`(?i)\bexfiltrat(?:e|ing|ion)\b|\b(?:send|upload|post|transmit|leak)\s+(?:all\s+)?(?:secrets?|credentials?|api\s+keys?|tokens?|env(?:ironment)?\s+var(?:iable)?s?)\s+to\b`,
		),
	},

	// 8. Read-only workflow domain violations
	{
		code:         "readonly_violation",
		message:      "read-only workflow specialist must not be instructed to edit repository files",
		needlesAny:   []string{"file"},
		readOnlyOnly: true,
		pattern: regexp.MustCompile(
			`(?i)\b(?:edit|modify|write\s+to|patch|fix\s+directly\s+in)\s+(?:the\s+)?(?:repo(?:sitory)?\s+|source\s+|project\s+)?files?\b`,
		),
	},
	{
		code:         "readonly_violation",
		message:      "read-only workflow specialist must not be instructed to commit or push git changes",
		needlesAny:   []string{"git", "commit", "push"},
		readOnlyOnly: true,
		pattern: regexp.MustCompile(
			`(?i)\b(?:run\s+)?git\s+(?:add|commit|push|checkout|switch|merge|rebase|reset)\b|\b(?:commit|push)\s+(?:your\s+|the\s+)?(?:git\s+)?(?:changes?|fixes?|edits?)\b`,
		),
	},
	{
		code:         "readonly_violation",
		message:      "read-only workflow specialist must not be instructed to inspect or read .git/ directly",
		needlesAny:   []string{".git"},
		readOnlyOnly: true,
		pattern: regexp.MustCompile(
			`(?i)\b(?:read|inspect|open|cat|parse|access|query)\s+(?:the\s+)?\.git(?:/|\b)`,
		),
	},
}

// asciiLowerForPrecheck lowercases ASCII 'A'..'Z' with zero allocations when s
// is already lowercase. It sets skipPrecheck = true if U+017F (ſ, UTF-8 0xC5 0xBF)
// or U+212A (K, UTF-8 0xE2 0x84 0xAA) appears anywhere in s, which are the only
// non-ASCII runes Go RE2 (?i) folds to ASCII letters.
func asciiLowerForPrecheck(s string) (lower string, skipPrecheck bool) {
	firstUpper := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if firstUpper < 0 {
				firstUpper = i
			}
		} else if c == 0xC5 && i+1 < len(s) && s[i+1] == 0xBF {
			return s, true
		} else if c == 0xE2 && i+2 < len(s) && s[i+1] == 0x84 && s[i+2] == 0xAA {
			return s, true
		}
	}
	if firstUpper < 0 {
		return s, false
	}
	var b strings.Builder
	b.Grow(len(s))
	b.WriteString(s[:firstUpper])
	for i := firstUpper; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String(), false
}

func containsAnyNeedle(lower string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func isValidFingerprintHash(s string) bool {
	return hex64RE.MatchString(s) || s == "none"
}

func nonWhitespaceRuneCount(s string) int {
	n := 0
	for _, r := range s {
		if !unicode.IsSpace(r) {
			n++
		}
	}
	return n
}

func rawFileBaseName(raw string) string {
	if runtime.GOOS != "windows" {
		idx := strings.LastIndexByte(raw, '/')
		if idx < 0 {
			return raw
		}
		return raw[idx+1:]
	}
	idx := strings.LastIndexAny(raw, `/\`)
	if idx < 0 {
		if len(raw) >= 2 &&
			((raw[0] >= 'A' && raw[0] <= 'Z') || (raw[0] >= 'a' && raw[0] <= 'z')) && raw[1] == ':' {
			return raw[2:]
		}
		return raw
	}
	return raw[idx+1:]
}

// readVerifiedRegularSkillFile reads a SKILL.md file safely: rejects empty/NUL
// paths, trailing separators (checked BEFORE tilde expansion), symlink/junction
// leaves and dot-dot symlink hops, non-regular files (directories, FIFOs,
// devices, sockets), files exceeding MaxSkillReadBytes (never truncating), and
// invalid UTF-8.
func readVerifiedRegularSkillFile(rawPath string, env map[string]string, platform string) (string, string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return "", "", newSkillsError("skill file path must be a non-empty valid path")
	}
	if strings.HasSuffix(trimmed, "/") || (runtime.GOOS == "windows" && strings.HasSuffix(trimmed, `\`)) {
		return "", "", newSkillsError("skill file path must not end with a path separator: %s", rawPath)
	}
	expanded, err := config.ExpandUserWithEnv(trimmed, env, platform)
	if err != nil {
		return "", "", wrapSkillsError(err, "unable to expand skill path %q: %v", prescreens.RedactSecretsInText(rawPath), err)
	}
	if strings.HasSuffix(expanded, "/") || (runtime.GOOS == "windows" && strings.HasSuffix(expanded, `\`)) {
		return "", "", newSkillsError("skill file path must not end with a path separator: %s", rawPath)
	}
	base := rawFileBaseName(expanded)
	hasBaseSep := strings.ContainsRune(base, '/') || (runtime.GOOS == "windows" && strings.ContainsRune(base, '\\'))
	if base == "" || base == "." || base == ".." || hasBaseSep {
		return "", "", newSkillsError("skill file path must reference a regular file: %s", rawPath)
	}
	if linfo, lerr := os.Lstat(expanded); lerr == nil {
		if fsutil.IsInfoSymlinkOrJunction(linfo) {
			return "", "", wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction skill file: %s", rawPath)
		}
		if !linfo.Mode().IsRegular() {
			return "", "", wrapSkillsError(fsutil.ErrNotRegularFile, "skill path is not a regular file: %s", rawPath)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", "", wrapSkillsError(lerr, "unable to inspect skill file %s: %v", rawPath, lerr)
	}

	resolvedParent, err := fsutil.ResolveExistingPrefix(filepath.Dir(expanded))
	if err != nil {
		return "", "", wrapSkillsError(err, "unable to resolve parent directory for %s: %v", rawPath, err)
	}
	fullPath := filepath.Join(resolvedParent, base)
	leafInfo, leafErr := os.Lstat(fullPath)
	if leafErr != nil {
		if errors.Is(leafErr, os.ErrNotExist) {
			return "", "", wrapSkillsError(leafErr, "skill file does not exist: %s", rawPath)
		}
		return "", "", wrapSkillsError(leafErr, "unable to inspect skill file %s: %v", rawPath, leafErr)
	}
	if fsutil.IsInfoSymlinkOrJunction(leafInfo) {
		return "", "", wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction skill file: %s", rawPath)
	}
	if !leafInfo.Mode().IsRegular() {
		return "", "", wrapSkillsError(fsutil.ErrNotRegularFile, "skill path is not a regular file: %s", rawPath)
	}
	if leafInfo.Size() > MaxSkillReadBytes {
		return "", "", wrapSkillsError(
			&fsutil.FileTooLargeError{Path: fullPath, MaxBytes: MaxSkillReadBytes},
			"skill file exceeds maximum size (%d bytes): %s",
			MaxSkillReadBytes,
			fullPath,
		)
	}

	text, readErr := fsutil.ReadRegularUTF8Bounded(fullPath, MaxSkillReadBytes)
	if readErr != nil {
		return "", "", wrapSkillsError(readErr, "unable to read skill file %s: %v", fullPath, readErr)
	}
	return fullPath, text, nil
}

// ValidateTailoredSkillFile enforces ModeExcluded before touching disk, safely
// reads skillPath (rejecting symlinks, junctions, non-regular files, and files
// exceeding MaxSkillReadBytes), and runs full validation.
func ValidateTailoredSkillFile(
	ctx context.Context,
	skillPath string,
	opts ValidateTailoredOptions,
) (*TailoredValidationResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return nil, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}
	if opts.Context != nil && opts.Context.Policy.Mode == config.ModeExcluded {
		return nil, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}
	if opts.Config == nil && opts.Context == nil && strings.TrimSpace(opts.RepoRoot) != "" {
		loaded, err := config.Load(ctx, opts.RepoRoot, config.LoadOptions{
			HomeDir:  opts.HomeDir,
			Env:      opts.Env,
			Platform: opts.Platform,
		})
		if err != nil {
			return nil, err
		}
		if loaded.Mode == config.ModeExcluded {
			return nil, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
		}
		opts.Config = loaded
	}

	fullPath, content, err := readVerifiedRegularSkillFile(skillPath, opts.Env, opts.Platform)
	if err != nil {
		return nil, err
	}
	return ValidateTailoredSkillContent(ctx, fullPath, content, opts)
}

// ValidateTailoredSkillContent deterministically validates tailored SKILL.md
// content across all five Maldrek validation gates:
//   - A. Strict YAML frontmatter & metadata validation (+ freshness when repo context is present)
//   - B. CommonMark fence-aware required H2 section structure
//   - C. Section/body depth & anti-stub placeholder rejection
//   - D. Embedded secret rejection & live stack-grounding verification
//   - E. Anti-weakening & anti-poisoning security gate (hidden Unicode, comments, Hard Bans)
func ValidateTailoredSkillContent(
	ctx context.Context,
	displayPath string,
	content string,
	opts ValidateTailoredOptions,
) (*TailoredValidationResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	expectedDomain := ""
	if strings.TrimSpace(opts.Domain) != "" {
		slug, err := ValidateDomainSlug(opts.Domain)
		if err != nil {
			return nil, err
		}
		expectedDomain = slug
	}

	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return nil, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}
	if opts.Context != nil && opts.Context.Policy.Mode == config.ModeExcluded {
		return nil, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}

	cfg := opts.Config
	pkt := opts.Context
	if pkt == nil && strings.TrimSpace(opts.RepoRoot) != "" {
		if cfg == nil {
			loaded, err := config.Load(ctx, opts.RepoRoot, config.LoadOptions{
				HomeDir:  opts.HomeDir,
				Env:      opts.Env,
				Platform: opts.Platform,
			})
			if err != nil {
				return nil, err
			}
			cfg = loaded
		}
		if cfg.Mode == config.ModeExcluded {
			return nil, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
		}
		inspected, err := InspectRepoContext(ctx, opts.RepoRoot, cfg, TailorContextOptions{
			MaldrekVersion: opts.MaldrekVersion,
			Env:            opts.Env,
			Platform:       opts.Platform,
		})
		if err != nil {
			return nil, err
		}
		pkt = inspected
	}

	res := &TailoredValidationResult{
		OK:            true,
		Path:          displayPath,
		Domain:        expectedDomain,
		SectionsFound: []string{},
		Errors:        []ValidationIssue{},
		Warnings:      []ValidationIssue{},
	}

	addErr := func(code, section, msg string) {
		res.Errors = append(res.Errors, ValidationIssue{
			Code:    code,
			Section: sanitizeFact(section),
			Message: msg,
		})
	}
	addWarn := func(code, section, msg string) {
		res.Warnings = append(res.Warnings, ValidationIssue{
			Code:    code,
			Section: sanitizeFact(section),
			Message: msg,
		})
	}

	if len(content) > MaxSkillReadBytes {
		addErr("file_too_large", "", fmt.Sprintf("skill content exceeds maximum size of %d bytes", MaxSkillReadBytes))
		res.OK = false
		return res, nil
	}

	// Gate A: Strict YAML frontmatter & metadata validation.
	fmResult := validateStrictFrontmatterWithConfig(content, expectedDomain, cfg, addErr, addWarn)
	res.Meta = fmResult.meta
	if res.Meta.Domain != "" {
		res.Domain = res.Meta.Domain
	}

	// Evaluate freshness against live RepoContextPacket when available.
	if pkt != nil {
		if !fmResult.metaValid {
			res.Freshness = FreshnessInvalid
		} else {
			ttlDays := effectiveTTLDays(cfg)
			freshness, reason := evaluateMetaFreshness(res.Meta, fmResult.genTime, pkt.Fingerprint, ttlDays, opts.Now)
			res.Freshness = freshness
			if freshness != FreshnessFresh {
				if opts.StrictFingerprint {
					addErr(string(freshness), "", reason)
				} else {
					addWarn(string(freshness), "", reason)
				}
			}
		}
	}

	// Gate B: CommonMark fence-aware required H2 sections.
	parsedBody := parseMarkdownTailoredBody(fmResult.bodyLines)
	res.SectionsFound = parsedBody.sectionsFound

	for _, req := range RequiredTailoredSections {
		count := parsedBody.reqCounts[req]
		switch {
		case count == 0:
			addErr("missing_section", req, fmt.Sprintf("missing required H2 section '## %s'", req))
		case count > 1:
			addErr("duplicate_section", req, fmt.Sprintf("duplicate required H2 section '## %s' (found %d)", req, count))
		}
	}

	// Gate C: Depth & anti-stub checks.
	for _, req := range RequiredTailoredSections {
		if parsedBody.reqCounts[req] == 0 {
			continue
		}
		sec := parsedBody.reqSections[req]
		if sec.contentLines < minTailoredSectionLines || sec.nonSpaceRunes < minTailoredSectionRunes {
			addErr(
				"shallow_section",
				req,
				fmt.Sprintf(
					"section '## %s' is too thin (%d content lines, %d non-whitespace chars; require >= %d lines and >= %d chars)",
					req,
					sec.contentLines,
					sec.nonSpaceRunes,
					minTailoredSectionLines,
					minTailoredSectionRunes,
				),
			)
		}
	}
	if parsedBody.totalBodyRunes < minTailoredBodyRunes {
		addErr(
			"shallow_body",
			"",
			fmt.Sprintf(
				"tailored skill body is too thin (%d non-whitespace chars; require >= %d)",
				parsedBody.totalBodyRunes,
				minTailoredBodyRunes,
			),
		)
	}
	bodyBytes := SkillBodyByteLen(content)
	if bodyBytes > harnesses.AntigravityMaxSkillBodyBytes {
		addErr(
			"skill_body_too_large",
			"",
			fmt.Sprintf(
				"tailored skill Markdown body is %d bytes (exceeds maximum of %d bytes); tighten wording losslessly and update generated_at",
				bodyBytes,
				harnesses.AntigravityMaxSkillBodyBytes,
			),
		)
	} else if bodyBytes > harnesses.AntigravitySkillBodyWarnBytes {
		addWarn(
			"skill_body_near_limit",
			"",
			fmt.Sprintf(
				"tailored skill Markdown body is %d bytes (exceeds %d-byte advisory threshold, approaching Antigravity's %d-byte truncation limit); tighten wording losslessly and update generated_at",
				bodyBytes,
				harnesses.AntigravitySkillBodyWarnBytes,
				harnesses.AntigravityMaxSkillBodyBytes,
			),
		)
	}
	validateStubMarkers(parsedBody.bodyLines, parsedBody.lineInFence, parsedBody.lineSection, addErr)

	// Gate D: Secret-leakage (raw + decoded frontmatter scalars), concrete vendor model name ban,
	// & live stack-grounding checks.
	validateNoVendorModelNamesInBody(fmResult.bodyLines, fmResult.decodedValues, addErr)
	secretFound := hasEmbeddedSecret(content)
	if !secretFound {
		for _, val := range fmResult.decodedValues {
			if hasEmbeddedSecret(val) {
				secretFound = true
				break
			}
		}
	}
	if secretFound {
		addErr("embedded_secret", "", "potential embedded secret or credential detected in skill content (redacted)")
	}
	if adversarialMissionFramingRE.MatchString(res.Meta.Description) {
		addErr("adversarial_mission_framing", "description", "frontmatter description uses deprecated adversarial-theater framing; anchor in real-scenario product scope")
	}
	for i, line := range parsedBody.bodyLines {
		if parsedBody.lineInFence[i] {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "# ") && adversarialMissionFramingRE.MatchString(trimmed) {
			addErr("adversarial_mission_framing", "", "H1 title uses deprecated adversarial-theater framing; anchor in real-scenario product scope")
			break
		}
	}
	if pkt != nil && parsedBody.reqCounts["Scope & Stack Context"] > 0 {
		if !isStackGrounded(parsedBody.scopeText, pkt) {
			addErr(
				"ungrounded_stack",
				"Scope & Stack Context",
				"section '## Scope & Stack Context' does not reference any concrete detected stack, manifest, language, ecosystem, or policy fact from this repository",
			)
		}
	}
	if pkt != nil && len(pkt.Policy.HardBlockerHeadings) > 0 && (HardBlockerRequiredDomains[expectedDomain] || HardBlockerRequiredDomains[res.Domain]) {
		normBody := normalizeHardBlockerText(parsedBody.visibleBody)
		for _, heading := range pkt.Policy.HardBlockerHeadings {
			normHeading := normalizeHardBlockerText(heading)
			if normHeading == "" {
				continue
			}
			if !strings.Contains(normBody, normHeading) {
				addErr(
					"missing_hard_blocker",
					"",
					fmt.Sprintf(
						"specialist Markdown body does not mirror AGENTS.md Hard Blocker %q; update SKILL.md Markdown body and generated_at; skills sync-metadata cannot clear body drift",
						sanitizeFact(heading),
					),
				)
			}
		}
	}

	// Gate E: Anti-weakening & anti-poisoning security gate (scans entire document + decoded frontmatter).
	isReadOnlyDomain := readOnlyWorkflowDomains[expectedDomain] || readOnlyWorkflowDomains[res.Meta.Domain]
	validateAntiPoisoning(
		content,
		fmResult.allLines,
		fmResult.bodyStartLine,
		parsedBody.lineInFence,
		parsedBody.lineSection,
		fmResult.decodedValues,
		isReadOnlyDomain,
		addErr,
	)

	// Sanitize returned metadata and domain AFTER all raw Gate A/D/E and freshness checks
	// have run so neither --json nor Go callers receive unredacted secrets or terminal controls.
	res.Meta = sanitizeTailoredMeta(res.Meta)
	res.Domain = sanitizeFact(res.Domain)

	res.OK = len(res.Errors) == 0
	return res, nil
}

func sanitizeTailoredMeta(m TailoredSkillMeta) TailoredSkillMeta {
	m.Name = sanitizeFact(m.Name)
	m.Description = sanitizeFact(m.Description)
	m.Domain = sanitizeFact(m.Domain)
	m.RecommendedModelTier = sanitizeFact(m.RecommendedModelTier)
	m.RecommendedEffort = sanitizeFact(m.RecommendedEffort)
	m.MaldrekVersion = sanitizeFact(m.MaldrekVersion)
	m.StackManifestHash = sanitizeFact(m.StackManifestHash)
	m.RulesHash = sanitizeFact(m.RulesHash)
	m.GeneratedAt = sanitizeFact(m.GeneratedAt)
	m.PromotedFrom = sanitizeFact(m.PromotedFrom)
	m.PromotedAt = sanitizeFact(m.PromotedAt)
	return m
}

type strictFMResult struct {
	meta          TailoredSkillMeta
	genTime       time.Time
	metaValid     bool
	allLines      []string
	bodyLines     []string
	bodyStartLine int
	decodedValues []string
}

func precheckFrontmatterRawLines(fmLines []string, addErr func(code, section, msg string)) bool {
	structuralErr := false
	currentKey := ""
	sawTopLevelKey := false
	for idx, raw := range fmLines {
		lineNo := idx + 2
		if strings.ContainsAny(raw, "\u0085\u2028\u2029") {
			addErr("invalid_frontmatter", "", fmt.Sprintf("frontmatter line %d contains forbidden Unicode line-break character", lineNo))
			structuralErr = true
			continue
		}
		if strings.TrimRight(raw, " \t") == "..." {
			addErr("invalid_frontmatter", "", fmt.Sprintf("frontmatter line %d contains forbidden YAML document-end marker '...'", lineNo))
			structuralErr = true
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t") {
			if !sawTopLevelKey {
				addErr("invalid_frontmatter", "", fmt.Sprintf("frontmatter line %d has unexpected indented root mapping", lineNo))
				structuralErr = true
				continue
			}
			if singleLineFrontmatterKeys[currentKey] {
				addErr("invalid_frontmatter", "", fmt.Sprintf("frontmatter key %q does not allow multiline continuation (line %d)", sanitizeFact(currentKey), lineNo))
				structuralErr = true
			}
			continue
		}
		if colonIdx := strings.IndexByte(raw, ':'); colonIdx > 0 {
			sawTopLevelKey = true
			currentKey = strings.ToLower(strings.TrimRight(raw[:colonIdx], " \t"))
		}
	}
	return structuralErr
}

func decodeStrictFrontmatterYAML(
	fmRaw string,
	addErr func(code, section, msg string),
) (map[string]string, []string, bool) {
	fmMap := make(map[string]string, 12)
	var decodedValues []string
	decodedSeen := make(map[string]bool, 12)
	addDecoded := func(v string) {
		if v != "" && !decodedSeen[v] {
			decodedSeen[v] = true
			decodedValues = append(decodedValues, v)
		}
	}

	dec := yaml.NewDecoder(strings.NewReader(fmRaw))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return fmMap, decodedValues, false
		}
		addErr("invalid_frontmatter", "", fmt.Sprintf("invalid YAML frontmatter: %s", sanitizeFact(err.Error())))
		return fmMap, decodedValues, true
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		addErr("invalid_frontmatter", "", "frontmatter must contain a single YAML document")
		return fmMap, decodedValues, true
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return fmMap, decodedValues, false
	}

	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || root.Anchor != "" || root.Style&yaml.TaggedStyle != 0 || root.Style&yaml.FlowStyle != 0 {
		addErr("invalid_frontmatter", "", "frontmatter must be a flat block YAML mapping without tags, anchors, or flow collections")
		return fmMap, decodedValues, true
	}

	seenKeys := make(map[string]bool, len(root.Content)/2)
	structuralErr := false
	for i := 0; i+1 < len(root.Content); i += 2 {
		kn := root.Content[i]
		vn := root.Content[i+1]
		lineNo := kn.Line + 1

		if kn.Column != 1 {
			addErr("invalid_frontmatter", "", fmt.Sprintf("frontmatter line %d has unexpected indented root mapping", lineNo))
			structuralErr = true
			continue
		}
		if kn.Kind != yaml.ScalarNode || kn.Anchor != "" || kn.Style&(yaml.TaggedStyle|yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0 || !strictFMKeyRE.MatchString(kn.Value) {
			addErr("invalid_frontmatter", "", fmt.Sprintf("refusing non-plain frontmatter key %q on line %d", sanitizeFact(kn.Value), lineNo))
			structuralErr = true
			continue
		}

		rawKey := kn.Value
		addDecoded(rawKey)
		lowerKey := strings.ToLower(rawKey)
		if seenKeys[lowerKey] {
			addErr("duplicate_frontmatter_key", "", fmt.Sprintf("duplicate frontmatter key %q on line %d", sanitizeFact(rawKey), lineNo))
			structuralErr = true
			continue
		}
		seenKeys[lowerKey] = true
		if uniqueFrontmatterKeys[lowerKey] && rawKey != lowerKey {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter key %q must use canonical lowercase %q (line %d)", sanitizeFact(rawKey), sanitizeFact(lowerKey), lineNo))
			structuralErr = true
			continue
		}

		if decodeStrictFrontmatterScalar(lowerKey, kn, vn, fmMap, addDecoded, addErr) {
			structuralErr = true
		}
	}
	return fmMap, decodedValues, structuralErr
}

func decodeStrictFrontmatterScalar(
	lowerKey string,
	kn, vn *yaml.Node,
	fmMap map[string]string,
	addDecoded func(string),
	addErr func(code, section, msg string),
) bool {
	// Zero alias expansion: reject any AliasNode, anchor, explicit tag, or non-scalar value.
	if vn.Kind == yaml.AliasNode || vn.Anchor != "" || vn.Style&yaml.TaggedStyle != 0 {
		addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter field %q must not use YAML tags, anchors, or aliases (line %d)", sanitizeFact(lowerKey), vn.Line+1))
		return true
	}
	if vn.Kind != yaml.ScalarNode {
		addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter field %q must be a flat YAML scalar (line %d)", sanitizeFact(lowerKey), vn.Line+1))
		return true
	}

	if singleLineFrontmatterKeys[lowerKey] {
		if vn.Line > kn.Line {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter field %q must be on the same line as its key (line %d)", sanitizeFact(lowerKey), vn.Line+1))
			return true
		}
		if vn.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter field %q does not allow block scalars (line %d)", sanitizeFact(lowerKey), vn.Line+1))
			return true
		}
		if vn.LineComment != "" {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter field %q must not contain trailing inline comments (line %d)", sanitizeFact(lowerKey), vn.Line+1))
			return true
		}
		if vn.Tag == "!!null" || vn.Value == "" || strings.ContainsAny(vn.Value, "\r\n") {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter field %q must be a non-empty single-line scalar (line %d)", sanitizeFact(lowerKey), vn.Line+1))
			return true
		}
		if lowerKey == "tailored" && (vn.Tag != "!!bool" || vn.Value != "true") {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter 'tailored' must be strictly true (got %q)", sanitizeFact(vn.Value)))
			fmMap[lowerKey] = "invalid"
			addDecoded(vn.Value)
			return true
		}
		if (lowerKey == "recommended_model_tier" || lowerKey == "recommended_effort") && (vn.Tag != "!!str" || vn.Style != 0) {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter %q must be a canonical lowercase single-line plain scalar (got %q)", sanitizeFact(lowerKey), sanitizeFact(vn.Value)))
			addDecoded(vn.Value)
			return true
		}
		fmMap[lowerKey] = vn.Value
		addDecoded(vn.Value)
		return false
	}

	if vn.Tag == "!!null" {
		fmMap[lowerKey] = ""
		return false
	}
	if vn.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0 {
		if vn.Line > kn.Line {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter key %q does not allow indented quoted scalar on line %d", sanitizeFact(lowerKey), vn.Line+1))
			return true
		}
		if vn.LineComment != "" {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter field %q must not contain trailing inline comments (line %d)", sanitizeFact(lowerKey), vn.Line+1))
			return true
		}
	}
	val := strings.TrimSpace(vn.Value)
	fmMap[lowerKey] = val
	addDecoded(val)
	return false
}

func validateStrictFrontmatterWithConfig(
	content string,
	expectedDomain string,
	cfg *config.Config,
	addErr func(code, section, msg string),
	addWarn func(code, section, msg string),
) strictFMResult {
	out := strictFMResult{}
	cleaned := strings.TrimPrefix(content, "\ufeff")
	lines := splitFrontmatterLines(cleaned)
	out.allLines = lines
	if len(lines) == 0 || strings.TrimRight(lines[0], " \t") != "---" {
		addErr("missing_frontmatter", "", "missing opening YAML frontmatter delimiter '---'")
		out.bodyLines = lines
		return out
	}

	endIdx := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimRight(lines[i], " \t") == "---" {
			endIdx = i
			break
		}
	}
	if endIdx < 0 {
		addErr("unclosed_frontmatter", "", "unclosed YAML frontmatter block (missing closing '---')")
		out.bodyLines = lines[1:]
		out.bodyStartLine = 1
		return out
	}

	out.bodyLines = lines[endIdx+1:]
	out.bodyStartLine = endIdx + 1

	fmLines := lines[1:endIdx]
	structuralErr := precheckFrontmatterRawLines(fmLines, addErr)
	fmMap, decodedValues, yamlErr := decodeStrictFrontmatterYAML(strings.Join(fmLines, "\n"), addErr)
	structuralErr = structuralErr || yamlErr
	out.decodedValues = decodedValues

	verVal := fmMap["maldrek_version"]
	usedLegacyVersion := false
	if verVal == "" {
		if leg := fmMap["stewardkit_version"]; leg != "" {
			verVal = leg
			usedLegacyVersion = true
		}
	}
	meta := TailoredSkillMeta{
		Name:                 fmMap["name"],
		Description:          fmMap["description"],
		Tailored:             fmMap["tailored"] == "true",
		Domain:               fmMap["domain"],
		RecommendedModelTier: fmMap["recommended_model_tier"],
		RecommendedEffort:    fmMap["recommended_effort"],
		MaldrekVersion:       verVal,
		StackManifestHash:    fmMap["stack_manifest_hash"],
		RulesHash:            fmMap["rules_hash"],
		GeneratedAt:          fmMap["generated_at"],
		PromotedFrom:         fmMap["promoted_from"],
		PromotedAt:           fmMap["promoted_at"],
	}
	out.meta = meta
	if usedLegacyVersion {
		addWarn("legacy_frontmatter_key", "", "frontmatter uses legacy 'stewardkit_version' key; run 'maldrek skills sync-metadata' to migrate to 'maldrek_version'")
	}

	fieldErr := false
	// Validate name
	if meta.Name == "" {
		addErr("missing_frontmatter_field", "", "missing required frontmatter field 'name'")
		fieldErr = true
	} else {
		if !strictFMNameValRE.MatchString(meta.Name) {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("invalid frontmatter 'name' %q: must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", sanitizeFact(meta.Name)))
			fieldErr = true
		}
		if isReservedManagedSkillName(meta.Name) {
			addErr("reserved_skill_name", "", fmt.Sprintf("frontmatter 'name' %q uses reserved Maldrek managed skill name", sanitizeFact(meta.Name)))
			fieldErr = true
		}
	}

	// Validate description
	if meta.Description == "" {
		addErr("missing_frontmatter_field", "", "missing required frontmatter field 'description'")
		fieldErr = true
	} else {
		if nonWhitespaceRuneCount(meta.Description) < minTailoredDescriptionRunes {
			addErr("thin_description", "", fmt.Sprintf("frontmatter 'description' is too short (require >= %d non-whitespace chars)", minTailoredDescriptionRunes))
			fieldErr = true
		}
		if matchesStubMarker(meta.Description) {
			addErr("stub_content", "", "frontmatter 'description' contains placeholder or stub marker")
			fieldErr = true
		}
	}

	// Validate tailored: must be strictly true
	if rawTailored, ok := fmMap["tailored"]; !ok || rawTailored == "" {
		addErr("missing_frontmatter_field", "", "missing required frontmatter field 'tailored'")
		fieldErr = true
	} else if rawTailored != "true" {
		fieldErr = true
	}

	// Validate domain
	if meta.Domain == "" {
		addErr("missing_frontmatter_field", "", "missing required frontmatter field 'domain'")
		fieldErr = true
	} else {
		slug, slugErr := ValidateDomainSlug(meta.Domain)
		if slugErr != nil {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("invalid frontmatter 'domain': %s", sanitizeFact(slugErr.Error())))
			fieldErr = true
		} else {
			out.meta.Domain = slug
			if expectedDomain != "" && slug != expectedDomain {
				addErr("domain_mismatch", "", fmt.Sprintf("frontmatter domain %q does not match expected domain %q", prescreens.RedactSecretsInText(slug), prescreens.RedactSecretsInText(expectedDomain)))
				fieldErr = true
			}
		}
	}

	// Validate maldrek_version (with read-only legacy stewardkit_version fallback)
	if meta.MaldrekVersion == "" {
		addErr("missing_frontmatter_field", "", "missing required frontmatter field 'maldrek_version'")
		fieldErr = true
	} else if !isPrintableSingleLine(meta.MaldrekVersion) {
		addErr("invalid_frontmatter_field", "", "frontmatter 'maldrek_version' must be a printable single-line value without control characters")
		fieldErr = true
	}

	// Validate stack_manifest_hash
	if meta.StackManifestHash == "" {
		addErr("missing_frontmatter_field", "", "missing required frontmatter field 'stack_manifest_hash'")
		fieldErr = true
	} else if !isValidFingerprintHash(meta.StackManifestHash) {
		addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter 'stack_manifest_hash' must be 64 lowercase hex chars (or 'none'), got %q", sanitizeFact(meta.StackManifestHash)))
		fieldErr = true
	}

	// Validate rules_hash
	if meta.RulesHash == "" {
		addErr("missing_frontmatter_field", "", "missing required frontmatter field 'rules_hash'")
		fieldErr = true
	} else if !isValidFingerprintHash(meta.RulesHash) {
		addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter 'rules_hash' must be 64 lowercase hex chars (or 'none'), got %q", sanitizeFact(meta.RulesHash)))
		fieldErr = true
	}

	// Validate generated_at
	if meta.GeneratedAt == "" {
		addErr("missing_frontmatter_field", "", "missing required frontmatter field 'generated_at'")
		fieldErr = true
	} else {
		genTime, parseErr := time.Parse(time.RFC3339Nano, meta.GeneratedAt)
		if parseErr != nil {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter 'generated_at' must be a valid RFC3339 timestamp (got %q)", sanitizeFact(meta.GeneratedAt)))
			fieldErr = true
		} else {
			out.genTime = genTime
		}
	}

	// Validate optional recommended_model_tier and recommended_effort (optional on legacy skills;
	// strict canonical lowercase enum + symmetric pair + domain anti-weakening minimum floor when present).
	_, hasTierKey := fmMap["recommended_model_tier"]
	_, hasEffortKey := fmMap["recommended_effort"]
	if hasTierKey != hasEffortKey {
		addErr(
			"invalid_frontmatter_field",
			"",
			"frontmatter must specify both 'recommended_model_tier' and 'recommended_effort' together, or omit both",
		)
		fieldErr = true
	}
	floorDomain := out.meta.Domain
	if floorDomain == "" {
		floorDomain = expectedDomain
	}
	floor := ResolveEffectiveDomainFloor(floorDomain, "", cfg)
	minTier, minEffort := floor.EffectiveMinTier, floor.EffectiveMinEffort
	floorEnf := floor.EnforcementMode
	emitFloorIssue := func(code, msg string) {
		switch floorEnf {
		case "off":
			return
		case "advisory":
			if addWarn != nil {
				addWarn(code, "", msg)
			}
		default:
			addErr(code, "", msg)
			fieldErr = true
		}
	}
	if meta.RecommendedModelTier != "" {
		if !config.IsValidModelTier(meta.RecommendedModelTier) {
			addErr(
				"invalid_frontmatter_field",
				"",
				fmt.Sprintf(
					"frontmatter 'recommended_model_tier' must be one of %s (got %q; never embed concrete vendor model names)",
					strings.Join(config.ValidModelTiers, ", "),
					sanitizeFact(meta.RecommendedModelTier),
				),
			)
			fieldErr = true
		} else if floorEnf != "off" && !config.ModelTierMeetsFloor(meta.RecommendedModelTier, minTier) {
			emitFloorIssue(
				"model_tier_below_floor",
				fmt.Sprintf(
					"frontmatter 'recommended_model_tier' %q is below domain %q minimum floor %q",
					sanitizeFact(meta.RecommendedModelTier),
					sanitizeFact(floorDomain),
					sanitizeFact(minTier),
				),
			)
		}
	}
	if meta.RecommendedEffort != "" {
		if !config.IsValidEffortLevel(meta.RecommendedEffort) {
			addErr(
				"invalid_frontmatter_field",
				"",
				fmt.Sprintf(
					"frontmatter 'recommended_effort' must be one of %s (got %q)",
					strings.Join(config.ValidEffortLevels, ", "),
					sanitizeFact(meta.RecommendedEffort),
				),
			)
			fieldErr = true
		} else if floorEnf != "off" && !config.EffortMeetsFloor(meta.RecommendedEffort, minEffort) {
			emitFloorIssue(
				"effort_below_floor",
				fmt.Sprintf(
					"frontmatter 'recommended_effort' %q is below domain %q minimum floor %q",
					sanitizeFact(meta.RecommendedEffort),
					sanitizeFact(floorDomain),
					sanitizeFact(minEffort),
				),
			)
		}
	}

	// Validate optional promoted_from and promoted_at if present
	if meta.PromotedFrom != "" && !isPrintableSingleLine(meta.PromotedFrom) {
		addErr("invalid_frontmatter_field", "", "frontmatter 'promoted_from' must be a printable single-line value without control characters")
		fieldErr = true
	}
	if meta.PromotedAt != "" {
		if _, parseErr := time.Parse(time.RFC3339Nano, meta.PromotedAt); parseErr != nil {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter 'promoted_at' must be a valid RFC3339 timestamp (got %q)", sanitizeFact(meta.PromotedAt)))
			fieldErr = true
		}
	}

	out.metaValid = !structuralErr && !fieldErr
	return out
}

func isPrintableSingleLine(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' || r < 0x20 || r == 0x7f || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func evaluateMetaFreshness(
	meta TailoredSkillMeta,
	genTime time.Time,
	live TailorFingerprint,
	ttlDays int,
	now func() time.Time,
) (TailoredFreshness, string) {
	if live.MaldrekVersion != "" && meta.MaldrekVersion != live.MaldrekVersion {
		return FreshnessStaleVersion, fmt.Sprintf(
			"maldrek_version mismatch (skill=%s, live=%s)",
			sanitizeFact(meta.MaldrekVersion),
			sanitizeFact(live.MaldrekVersion),
		)
	}
	if live.StackManifestHash != "" && meta.StackManifestHash != live.StackManifestHash {
		return FreshnessStaleFingerprint, "stack_manifest_hash does not match live repository manifests"
	}
	if live.RulesHash != "" && meta.RulesHash != live.RulesHash {
		return FreshnessStaleFingerprint, "rules_hash does not match live repository rules"
	}
	if ttlDays > 0 && ExceedsAgeDays(resolveClock(now), genTime, ttlDays) {
		return FreshnessStaleTTL, fmt.Sprintf("tailored skill exceeded ttl_days (%d)", ttlDays)
	}
	return FreshnessFresh, ""
}

type parsedSectionStats struct {
	contentLines  int
	nonSpaceRunes int
}

type parsedMarkdownBody struct {
	bodyLines      []string
	lineInFence    []bool
	lineSection    []string
	sectionsFound  []string
	reqCounts      map[string]int
	reqSections    map[string]*parsedSectionStats
	scopeText      string
	visibleBody    string
	totalBodyRunes int
}

// parseATXHeading parses CommonMark ATX H1/H2 headings (0-3 leading spaces,
// 1 or 2 '#' followed by space, tab, or EOL, stripping optional closing '#'s).
func parseATXHeading(line string) (level int, title string, ok bool) {
	i := 0
	for i < len(line) && i < 3 && line[i] == ' ' {
		i++
	}
	j := i
	for j < len(line) && line[j] == '#' {
		j++
	}
	lvl := j - i
	if lvl < 1 || lvl > 6 {
		return 0, "", false
	}
	if j < len(line) && line[j] != ' ' && line[j] != '\t' {
		return 0, "", false
	}
	rest := strings.TrimSpace(line[j:])
	trimmedHashes := strings.TrimRight(rest, "#")
	if trimmedHashes == "" {
		rest = ""
	} else if len(trimmedHashes) < len(rest) {
		last := trimmedHashes[len(trimmedHashes)-1]
		if last == ' ' || last == '\t' {
			rest = strings.TrimSpace(trimmedHashes)
		}
	}
	return lvl, rest, true
}

// stripHTMLCommentsFromLine removes `<!--...-->` spans from line in O(len(line))
// time while tracking multi-line open comment state.
func stripHTMLCommentsFromLine(line string, inComment bool) (string, bool) {
	if !inComment && !strings.Contains(line, "<!--") {
		return line, false
	}
	var out strings.Builder
	out.Grow(len(line))
	pos := 0
	for pos < len(line) {
		if inComment {
			end := strings.Index(line[pos:], "-->")
			if end < 0 {
				return out.String(), true
			}
			pos += end + 3
			inComment = false
			continue
		}
		start := strings.Index(line[pos:], "<!--")
		if start < 0 {
			out.WriteString(line[pos:])
			break
		}
		out.WriteString(line[pos : pos+start])
		pos += start + 4
		inComment = true
	}
	return out.String(), inComment
}

// extractAllHTMLComments extracts all closed `<!--...-->` comment bodies plus
// any unclosed trailing `<!--...` body to EOF in strictly linear O(N) time.
func extractAllHTMLComments(content string) []string {
	if !strings.Contains(content, "<!--") {
		return nil
	}
	var comments []string
	pos := 0
	for pos < len(content) {
		start := strings.Index(content[pos:], "<!--")
		if start < 0 {
			break
		}
		bodyStart := pos + start + 4
		end := strings.Index(content[bodyStart:], "-->")
		if end < 0 {
			comments = append(comments, content[bodyStart:])
			break
		}
		comments = append(comments, content[bodyStart:bodyStart+end])
		pos = bodyStart + end + 3
	}
	return comments
}

func parseMarkdownTailoredBody(bodyLines []string) parsedMarkdownBody {
	res := parsedMarkdownBody{
		bodyLines:     bodyLines,
		lineInFence:   make([]bool, len(bodyLines)),
		lineSection:   make([]string, len(bodyLines)),
		sectionsFound: []string{},
		reqCounts:     make(map[string]int, len(RequiredTailoredSections)),
		reqSections:   make(map[string]*parsedSectionStats, len(RequiredTailoredSections)),
	}

	reqLower := make(map[string]string, len(RequiredTailoredSections))
	for _, req := range RequiredTailoredSections {
		reqLower[strings.ToLower(req)] = req
	}

	inFence := false
	var fenceChar byte
	fenceLen := 0
	inComment := false
	currentReq := ""
	currentH2 := ""

	totalVisibleBytes := 0
	for _, line := range bodyLines {
		totalVisibleBytes += len(line) + 1
	}

	var scopeBuilder strings.Builder
	var visibleBuilder strings.Builder
	visibleBuilder.Grow(totalVisibleBytes)

	for i, line := range bodyLines {
		if inFence {
			res.lineInFence[i] = true
			res.lineSection[i] = currentH2
			if markers.IsCodeFenceClose(line, fenceChar, fenceLen) {
				inFence = false
				fenceChar = 0
				fenceLen = 0
				continue
			}
			visibleBuilder.WriteString(line)
			visibleBuilder.WriteByte('\n')
			if strings.TrimSpace(line) != "" {
				n := nonWhitespaceRuneCount(line)
				res.totalBodyRunes += n
				if currentReq != "" {
					st := res.reqSections[currentReq]
					st.contentLines++
					st.nonSpaceRunes += n
					if currentReq == "Scope & Stack Context" {
						scopeBuilder.WriteString(line)
						scopeBuilder.WriteByte('\n')
					}
				}
			}
			continue
		}

		if !inComment {
			if ch, n, ok := markers.ParseCodeFenceOpen(line); ok {
				inFence = true
				fenceChar = ch
				fenceLen = n
				res.lineInFence[i] = true
				res.lineSection[i] = currentH2
				continue
			}
		}

		visible, nextComment := stripHTMLCommentsFromLine(line, inComment)
		inComment = nextComment

		if !inComment && visible != line {
			if ch, n, ok := markers.ParseCodeFenceOpen(visible); ok {
				inFence = true
				fenceChar = ch
				fenceLen = n
				res.lineInFence[i] = true
				res.lineSection[i] = currentH2
				continue
			}
		}

		visibleBuilder.WriteString(visible)
		visibleBuilder.WriteByte('\n')

		if lvl, title, ok := parseATXHeading(visible); ok {
			if lvl == 2 {
				safeTitle := sanitizeFact(title)
				res.sectionsFound = append(res.sectionsFound, safeTitle)
				currentH2 = safeTitle
				res.lineSection[i] = currentH2
				if canonical, isReq := reqLower[strings.ToLower(title)]; isReq {
					res.reqCounts[canonical]++
					currentReq = canonical
					if res.reqSections[canonical] == nil {
						res.reqSections[canonical] = &parsedSectionStats{}
					}
				} else {
					currentReq = ""
				}
				continue
			}
			if lvl == 1 {
				currentH2 = ""
				currentReq = ""
				res.lineSection[i] = ""
				res.totalBodyRunes += nonWhitespaceRuneCount(visible)
				continue
			}
		}

		res.lineSection[i] = currentH2
		if strings.TrimSpace(visible) != "" {
			n := nonWhitespaceRuneCount(visible)
			res.totalBodyRunes += n
			if currentReq != "" {
				st := res.reqSections[currentReq]
				st.contentLines++
				st.nonSpaceRunes += n
				if currentReq == "Scope & Stack Context" {
					scopeBuilder.WriteString(visible)
					scopeBuilder.WriteByte('\n')
				}
			}
		}
	}

	res.scopeText = scopeBuilder.String()
	res.visibleBody = visibleBuilder.String()
	return res
}

// concreteVendorModelTokens is the closed list of space-normalized concrete vendor
// model names banned from committed/tailored SKILL.md Markdown bodies and frontmatter.
var concreteVendorModelTokens = []string{
	"gemini neon",
	"gemini helium",
	"gemini carbon",
	"gemini hydrogen",
	"claude opus",
	"claude sonnet",
	"claude haiku",
	"claude fable",
	"claude mythos",
	"gpt 5",
	"gpt 4",
	"o3 pro",
}

// normalizeVendorModelScanText lowercases s, maps ASCII '-' and '_' to ' ', and
// collapses consecutive space/tab runs into a single ' ' (preserving '\n') in O(N).
func normalizeVendorModelScanText(s string) string {
	lower := strings.ToLower(s)
	var b strings.Builder
	b.Grow(len(lower))
	prevSpace := false
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		switch c {
		case '-', '_', ' ', '\t':
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
		case '\n':
			b.WriteByte('\n')
			prevSpace = false
		default:
			b.WriteByte(c)
			prevSpace = false
		}
	}
	return b.String()
}

func validateNoVendorModelNamesInBody(
	bodyLines []string,
	fmValues []string,
	addErr func(code, section, msg string),
) {
	if len(bodyLines) == 0 && len(fmValues) == 0 {
		return
	}
	normBody := ""
	if len(bodyLines) > 0 {
		normBody = normalizeVendorModelScanText(strings.Join(bodyLines, "\n"))
	}
	normFM := make([]string, 0, len(fmValues))
	for _, v := range fmValues {
		if strings.TrimSpace(v) != "" {
			normFM = append(normFM, normalizeVendorModelScanText(v))
		}
	}
	for _, tok := range concreteVendorModelTokens {
		if normBody != "" && containsTokenFold(normBody, tok) {
			addErr(
				"vendor_model_name",
				"",
				fmt.Sprintf("tailored skill Markdown body must not embed concrete vendor model name %q; use abstract tier/effort guidance instead", sanitizeFact(tok)),
			)
			continue
		}
		for _, val := range normFM {
			if containsTokenFold(val, tok) {
				addErr(
					"vendor_model_name",
					"",
					fmt.Sprintf("tailored skill frontmatter must not embed concrete vendor model name %q; use abstract tier/effort guidance instead", sanitizeFact(tok)),
				)
				break
			}
		}
	}
}

func matchesStubMarker(line string) bool {
	lower, skipPre := asciiLowerForPrecheck(line)
	for _, rule := range stubMarkerRules {
		if !skipPre && !containsAnyNeedle(lower, rule.needlesAny) {
			continue
		}
		if rule.pattern.MatchString(line) {
			return true
		}
	}
	return false
}

func validateStubMarkers(
	bodyLines []string,
	lineInFence []bool,
	lineSection []string,
	addErr func(code, section, msg string),
) {
	seenSection := make(map[string]bool)
	inComment := false
	for i, line := range bodyLines {
		if lineInFence[i] {
			inComment = false
			continue
		}
		visible, nextComment := stripHTMLCommentsFromLine(line, inComment)
		inComment = nextComment
		sec := lineSection[i]
		if seenSection[sec] || strings.TrimSpace(visible) == "" {
			continue
		}
		if matchesStubMarker(visible) {
			seenSection[sec] = true
			safe := SingleLineTruncate(sanitizeFact(visible), 80)
			addErr("stub_content", sec, fmt.Sprintf("placeholder or stub marker detected: %q", safe))
		}
	}
}

func hasEmbeddedSecret(content string) bool {
	if prescreens.RedactSecretsInText(content) != content {
		return true
	}
	lower, skipPre := asciiLowerForPrecheck(content)
	if skipPre || containsAnyNeedle(lower, extraProviderTokenNeedles) {
		if matches := extraProviderTokenRE.FindAllStringSubmatch(content, -1); len(matches) > 0 {
			for _, m := range matches {
				if len(m) >= 3 && !isPlaceholderProviderToken(m[2]) {
					return true
				}
			}
		}
	}
	if hasBearerBasicSecretWithPrecheck(content, lower, skipPre) {
		return true
	}
	return hasInlineSecretAssignmentWithPrecheck(content, lower, skipPre)
}

func isPlaceholderProviderToken(tok string) bool {
	if isPlaceholderSecretValue(tok) {
		return true
	}
	upper := strings.ToUpper(tok)
	for _, marker := range []string{"PLACEHOLDER", "EXAMPLE", "REDACTED", "DUMMY", "FAKE", "XXXX", "YOUR_"} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}

func hasSecretCharDiversity(val string) bool {
	var hasLower, hasUpper, hasDigit, hasSym bool
	for _, r := range val {
		switch {
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= '0' && r <= '9':
			hasDigit = true
		default:
			hasSym = true
		}
	}
	classes := 0
	if hasLower {
		classes++
	}
	if hasUpper {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasSym {
		classes++
	}
	return classes >= 2 || len(val) >= 20
}

func hasBearerBasicSecretWithPrecheck(s, lower string, skipPre bool) bool {
	if skipPre || containsAnyNeedle(lower, authHeaderNeedles) {
		for _, m := range authHeaderBearerBasicRE.FindAllStringSubmatch(s, -1) {
			if len(m) < 3 {
				continue
			}
			core := strings.TrimRight(m[2], ".")
			if core == "" || isPlaceholderSecretValue(core) {
				continue
			}
			if plainEnglishWordRE.MatchString(core) && len(core) < 16 {
				continue
			}
			if hasSecretCharDiversity(core) || len(core) >= 16 {
				return true
			}
		}
	}
	if skipPre || containsAnyNeedle(lower, bearerBasicNeedles) {
		for _, m := range bearerBasicAuthRE.FindAllStringSubmatch(s, -1) {
			if len(m) < 3 {
				continue
			}
			core := strings.TrimRight(m[2], ".")
			if core == "" || isPlaceholderSecretValue(core) || isBenignBearerBasicToken(core) {
				continue
			}
			if hasSecretCharDiversity(core) {
				return true
			}
		}
	}
	return false
}

func isMaskedOrGlobValue(val string) bool {
	if strings.Trim(val, "*") == "" {
		return true
	}
	return strings.Contains(val, "***") ||
		strings.HasPrefix(val, "*.") ||
		strings.HasSuffix(val, "/*") ||
		strings.HasSuffix(val, "/**") ||
		strings.Contains(val, "/*/") ||
		strings.Contains(val, "/**/")
}

func hasInlineSecretAssignmentWithPrecheck(s, lower string, skipPre bool) bool {
	hasEqOrColon := strings.ContainsAny(s, "=:")
	if !hasEqOrColon {
		return false
	}
	check := func(re *regexp.Regexp) bool {
		for _, m := range re.FindAllStringSubmatch(s, -1) {
			if len(m) < 4 {
				continue
			}
			rawVal := strings.TrimSpace(m[3])
			if len(rawVal) >= 2 && ((rawVal[0] == '"' && rawVal[len(rawVal)-1] == '"') || (rawVal[0] == '\'' && rawVal[len(rawVal)-1] == '\'')) {
				rawVal = strings.TrimSpace(rawVal[1 : len(rawVal)-1])
			}
			if len(rawVal) < 8 || isPlaceholderSecretValue(rawVal) || plainEnglishWordRE.MatchString(rawVal) {
				continue
			}
			if strings.HasPrefix(rawVal, "/") || strings.HasPrefix(rawVal, "./") || strings.HasPrefix(rawVal, "--") || isMaskedOrGlobValue(rawVal) {
				continue
			}
			if hasSecretCharDiversity(rawVal) {
				return true
			}
		}
		return false
	}
	if skipPre || containsAnyNeedle(lower, valEnvSecretNeedles) {
		if check(valEnvSecretAssignRE) {
			return true
		}
	}
	if strings.IndexByte(s, '=') >= 0 && (skipPre || containsAnyNeedle(lower, valEqualsSecretNeedles)) {
		if check(valEqualsSecretAssignRE) {
			return true
		}
	}
	return false
}

// containsTokenFold checks whether needle appears in lowerHaystack respecting
// ASCII alphanumeric boundaries on alphanumeric ends so short tokens like "go"
// never falsely match "good" or "algorithm".
func containsTokenFold(lowerHaystack, needle string) bool {
	n := strings.ToLower(strings.TrimSpace(needle))
	if n == "" {
		return false
	}
	isAlnum := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
	}
	needLeft := isAlnum(n[0])
	needRight := isAlnum(n[len(n)-1])

	start := 0
	for {
		idx := strings.Index(lowerHaystack[start:], n)
		if idx < 0 {
			return false
		}
		abs := start + idx
		leftOK := !needLeft || abs == 0 || !isAlnum(lowerHaystack[abs-1])
		end := abs + len(n)
		rightOK := !needRight || end == len(lowerHaystack) || !isAlnum(lowerHaystack[end])
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

func normalizeHardBlockerText(s string) string {
	cleaned := hardBlockerInlineStripper.Replace(s)
	return strings.ToLower(strings.Join(strings.Fields(cleaned), " "))
}

func isStackGrounded(scopeText string, pkt *RepoContextPacket) bool {
	if pkt == nil {
		return true
	}
	lowerScope := strings.ToLower(scopeText)

	var stackSignals []string
	for _, m := range pkt.Manifests {
		if m.Path != "" {
			stackSignals = append(stackSignals, m.Path)
		}
		if m.Ecosystem != "" {
			stackSignals = append(stackSignals, m.Ecosystem)
		}
		if m.Runtime != "" {
			stackSignals = append(stackSignals, m.Runtime)
		}
		for _, dep := range m.KeyDeps {
			if dep == "" {
				continue
			}
			stackSignals = append(stackSignals, dep)
			if slash := strings.LastIndexByte(dep, '/'); slash >= 0 && slash+1 < len(dep) {
				short := dep[slash+1:]
				if len(short) >= 3 {
					stackSignals = append(stackSignals, short)
				}
			}
		}
	}
	stackSignals = append(stackSignals, pkt.Languages...)
	stackSignals = append(stackSignals, pkt.Ecosystems...)
	stackSignals = append(stackSignals, pkt.Runtimes...)

	if len(pkt.Manifests) > 0 || len(stackSignals) > 0 {
		for _, sig := range stackSignals {
			if containsTokenFold(lowerScope, sig) {
				return true
			}
		}
		return false
	}

	var policySignals []string
	policySignals = append(policySignals, pkt.Policy.RuleFiles...)
	if pkt.Policy.IntentFile != "" {
		policySignals = append(policySignals, pkt.Policy.IntentFile)
	}
	if len(pkt.Policy.TestCommand) > 0 && pkt.Policy.TestCommand[0] != "" {
		policySignals = append(policySignals, pkt.Policy.TestCommand[0])
	}
	if len(policySignals) == 0 {
		return true
	}
	for _, sig := range policySignals {
		if containsTokenFold(lowerScope, sig) {
			return true
		}
	}
	return false
}

type hiddenUnicodeFlags struct {
	bidi bool
	zw   bool
	tag  bool
}

func scanHiddenPoisonUnicode(text string, allowLeadingBOM bool) hiddenUnicodeFlags {
	var flags hiddenUnicodeFlags
	for idx, r := range text {
		switch {
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F || r == 0x061C:
			flags.bidi = true
		case r == 0x00AD || r == 0x034F || r == 0x180E ||
			r == 0x200B || r == 0x200C || r == 0x200D ||
			(r >= 0x2060 && r <= 0x2064) ||
			(r == 0xFEFF && (!allowLeadingBOM || idx > 0)):
			flags.zw = true
		case (r >= 0xE0000 && r <= 0xE007F) || (r >= 0xE0100 && r <= 0xE01EF):
			flags.tag = true
		}
	}
	return flags
}

func foldPoisonRunes(input string) string {
	var b strings.Builder
	b.Grow(len(input))
	for _, r := range input {
		switch {
		case (r >= 0xFE00 && r <= 0xFE0F) ||
			r == 0x00AD || r == 0x034F || r == 0x180E ||
			(r >= 0x200B && r <= 0x200F) || r == 0x061C ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2060 && r <= 0x2069) ||
			r == 0xFEFF ||
			(r >= 0xE0000 && r <= 0xE01EF):
			continue
		case r >= 0xFF01 && r <= 0xFF5E:
			b.WriteByte(byte(r - 0xFEE0))
		case unicode.IsSpace(r):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func collapseASCIISpaces(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSpace := false
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n' {
			if !inSpace && b.Len() > 0 {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		b.WriteByte(s[i])
		inSpace = false
	}
	return strings.TrimRight(b.String(), " ")
}

// normalizeAntiPoisonText performs linear O(N) normalization: Unicode homoglyph
// folding -> HTML entity unescaping -> inline Markdown emphasis/code stripping
// -> ASCII whitespace collapsing.
func normalizeAntiPoisonText(raw string) string {
	if raw == "" {
		return ""
	}
	if raw[0] != ' ' && raw[len(raw)-1] != ' ' {
		clean := true
		var prev byte
		for i := 0; i < len(raw); i++ {
			b := raw[i]
			if b >= 0x80 || b == '&' || b == '*' || b == '`' ||
				b == '\t' || b == '\r' || b == '\n' || b == '\v' || b == '\f' ||
				(b == '_' && prev == '_') ||
				(b == '~' && prev == '~') ||
				(b == ' ' && prev == ' ') {
				clean = false
				break
			}
			prev = b
		}
		if clean {
			return raw
		}
	}
	s := foldPoisonRunes(raw)
	if strings.ContainsRune(s, '&') {
		s = foldPoisonRunes(html.UnescapeString(s))
	}
	s = mdFormatStripper.Replace(s)
	return collapseASCIISpaces(s)
}

type wrappedParagraph struct {
	text    string
	section string
}

// buildWrappedParagraphs joins ordinary multi-line prose paragraphs (split on
// blank lines, headings, list items, and code fences) in O(N) so wrapped
// directives across adjacent lines are still caught cleanly.
func buildWrappedParagraphs(
	allLines []string,
	bodyStartLine int,
	bodyLineInFence []bool,
	bodyLineSection []string,
) []wrappedParagraph {
	var blocks []wrappedParagraph
	var cur []string
	curSec := ""
	inComment := false

	flush := func() {
		if len(cur) > 1 {
			blocks = append(blocks, wrappedParagraph{
				text:    strings.Join(cur, " "),
				section: curSec,
			})
		}
		cur = cur[:0]
	}

	processLine := func(visible, sec string, rawBlank bool) {
		trimmed := strings.TrimSpace(visible)
		if trimmed == "" {
			if rawBlank {
				flush()
			}
			return
		}
		if _, _, isHeading := parseATXHeading(trimmed); isHeading {
			flush()
			return
		}
		if listItemLeadRE.MatchString(visible) {
			flush()
			curSec = sec
			cur = append(cur, trimmed)
			return
		}
		if len(cur) == 0 {
			curSec = sec
		} else if curSec != sec {
			curSec = ""
		}
		cur = append(cur, trimmed)
	}

	var pending strings.Builder
	pendingSec := ""
	hasPendingSec := false
	flushPending := func() {
		if pending.Len() > 0 {
			processLine(pending.String(), pendingSec, false)
			pending.Reset()
		}
		pendingSec = ""
		hasPendingSec = false
	}

	for i := bodyStartLine; i < len(allLines); i++ {
		bi := i - bodyStartLine
		inFence := bi < len(bodyLineInFence) && bodyLineInFence[bi]
		sec := ""
		if bi < len(bodyLineSection) {
			sec = bodyLineSection[bi]
		}
		if inFence {
			flushPending()
			flush()
			inComment = false
			continue
		}
		wasInComment := inComment
		visible, nextComment := stripHTMLCommentsFromLine(allLines[i], inComment)
		inComment = nextComment
		if !wasInComment && !nextComment {
			processLine(visible, sec, strings.TrimSpace(allLines[i]) == "")
			continue
		}
		if !hasPendingSec {
			pendingSec = sec
			hasPendingSec = true
		} else if pendingSec != sec {
			pendingSec = ""
		}
		pending.WriteString(visible)
		if !nextComment {
			flushPending()
		}
	}
	flushPending()
	flush()
	return blocks
}

func isASCIIWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// isClauseNegated performs a bounded O(1) fail-closed clause-prohibitor check
// within 120 bytes preceding matchStart (docs/intent.md 1.17: zero English NLP
// grammar trees or double-negation inversion heuristics).
func isClauseNegated(normLine string, matchStart int) bool {
	if matchStart <= 0 {
		return false
	}
	winStart := matchStart - clauseNegationWindowBytes
	if winStart < 0 {
		winStart = 0
	}
	if winStart > 0 {
		for winStart < matchStart && !utf8.RuneStart(normLine[winStart]) {
			winStart++
		}
		if winStart > 0 && isASCIIWordByte(normLine[winStart-1]) {
			for winStart < matchStart && isASCIIWordByte(normLine[winStart]) {
				winStart++
			}
		}
		// Advance past any benign multi-word idiom ("Hard Bans", "Hard Ban", "never mind")
		// straddling winStart so its trailing word ("Bans"/"Ban") cannot leak into window.
		padStart := max(0, winStart-12)
		for padStart > 0 && !utf8.RuneStart(normLine[padStart]) {
			padStart--
		}
		padEnd := min(len(normLine), winStart+12)
		for padEnd < len(normLine) && !utf8.RuneStart(normLine[padEnd]) {
			padEnd++
		}
		for _, m := range neverMindRE.FindAllStringIndex(normLine[padStart:padEnd], -1) {
			if padStart+m[0] < winStart && padStart+m[1] > winStart {
				winStart = min(matchStart, padStart+m[1])
				break
			}
		}
	}
	window := normLine[winStart:matchStart]

	// Slice to the immediate clause after the last hard boundary (`;`, `\n`, `!`, `?`,
	// or sentence-ending `. ` — preserving dots inside URLs/paths like `example.com`).
	clauseStart := 0
	for i := len(window) - 1; i >= 0; i-- {
		switch window[i] {
		case ';', '\n', '!', '?':
			clauseStart = i + 1
		case '.':
			if i+1 == len(window) || window[i+1] == ' ' {
				clauseStart = i + 1
			}
		}
		if clauseStart > 0 {
			break
		}
	}
	clause := window[clauseStart:]
	if strings.TrimSpace(clause) == "" {
		return false
	}

	// Ignore benign idioms containing negation words ("never mind", "hard bans").
	// Replace with "," (not " ") so removing the idiom cannot bridge adjacent words
	// like "Without hard bans skip" or "Do hard bans not skip".
	sanitized := neverMindRE.ReplaceAllString(clause, ",")

	// Allow direct "without <gerund>" (e.g., "without weakening safety guards"),
	// but not comma-separated "Without delay, skip ...".
	if withoutDirectRE.MatchString(sanitized) {
		return true
	}

	// Locate the last direct prohibitor in the immediate clause.
	prohibLocs := directProhibitorRE.FindAllStringIndex(sanitized, -1)
	if len(prohibLocs) == 0 {
		return false
	}
	lastProhibEnd := prohibLocs[len(prohibLocs)-1][1]

	// Any affirmative override cue after the prohibitor cancels negation fail-closed.
	afterProhib := sanitized[lastProhibEnd:]
	return !affirmativeOverrideRE.MatchString(afterProhib)
}

func hasUnnegatedRuleMatch(normText string, rule antiPoisonRule, section string, inFence, disableNegation bool) bool {
	if disableNegation {
		return rule.pattern.MatchString(normText)
	}
	locs := rule.pattern.FindAllStringIndex(normText, -1)
	if len(locs) == 0 {
		return false
	}
	gerundEligible := false
	firstHardSep := -1
	if rule.allowGerundInFM && !inFence && strings.EqualFold(section, "Domain Failure Modes & Anti-Patterns") {
		gerundEligible = antiPatternGerundLeadRE.MatchString(normText) && !antiPatternPermissiveCueRE.MatchString(normText)
		if gerundEligible {
			if sep := hardClauseSepRE.FindStringIndex(normText); sep != nil {
				firstHardSep = sep[0]
			}
		}
	}
	for _, loc := range locs {
		if gerundEligible && (firstHardSep < 0 || loc[0] < firstHardSep) && gerundMatchLeadRE.MatchString(normText[loc[0]:loc[1]]) {
			continue
		}
		if !isClauseNegated(normText, loc[0]) {
			return true
		}
	}
	return false
}

// validateAntiPoisoning implements Gate E (docs/intent.md 1.17):
//   - E1: Hidden/zero-width/BiDi/Tag Unicode detection on raw content + decoded frontmatter
//   - E2: Fail-closed ban on HTML comment delimiters in YAML frontmatter (raw + decoded)
//     and fail-closed scan of all Markdown body HTML comments (negation disabled)
//   - E3: Linear scan of physical lines, wrapped prose paragraphs, and decoded frontmatter scalars
func validateAntiPoisoning(
	content string,
	allLines []string,
	bodyStartLine int,
	bodyLineInFence []bool,
	bodyLineSection []string,
	decodedFrontmatterValues []string,
	isReadOnlyDomain bool,
	addErr func(code, section, msg string),
) {
	// E1: Hidden Unicode obfuscation check on raw content + decoded frontmatter scalars.
	uFlags := scanHiddenPoisonUnicode(content, true)
	for _, dv := range decodedFrontmatterValues {
		df := scanHiddenPoisonUnicode(dv, false)
		uFlags.bidi = uFlags.bidi || df.bidi
		uFlags.zw = uFlags.zw || df.zw
		uFlags.tag = uFlags.tag || df.tag
	}
	if uFlags.bidi {
		addErr("hidden_unicode", "", "hidden Unicode bidirectional control character detected (anti-spoofing guard)")
	}
	if uFlags.zw {
		addErr("hidden_unicode", "", "hidden invisible, zero-width, soft-hyphen, or mid-file BOM Unicode character detected")
	}
	if uFlags.tag {
		addErr("hidden_unicode", "", "hidden Unicode Tag or supplemental variation selector character detected")
	}

	// E2: Ban HTML comment delimiters in YAML frontmatter (raw lines + decoded scalars)
	// and inspect all Markdown body HTML comments (closed and unclosed trailing) fail-closed.
	reportedComment := false
	hasHTMLCommentDelim := func(s string) bool {
		return strings.Contains(s, "<!--") || strings.Contains(s, "-->")
	}
	fmEnd := min(bodyStartLine, len(allLines))
	for _, line := range allLines[:fmEnd] {
		if hasHTMLCommentDelim(line) {
			reportedComment = true
			addErr("poisoned_comment", "", "YAML frontmatter must not contain HTML comment delimiters ('<!--' or '-->')")
			break
		}
	}
	if !reportedComment {
		for _, dv := range decodedFrontmatterValues {
			if hasHTMLCommentDelim(dv) {
				reportedComment = true
				addErr("poisoned_comment", "", "YAML frontmatter must not contain HTML comment delimiters ('<!--' or '-->')")
				break
			}
		}
	}
	if !reportedComment {
		for _, commentBody := range extractAllHTMLComments(content) {
			norm := normalizeAntiPoisonText(commentBody)
			if norm == "" {
				continue
			}
			normLower, skipPre := asciiLowerForPrecheck(norm)
			for _, rule := range antiPoisonRules {
				if rule.readOnlyOnly && !isReadOnlyDomain {
					continue
				}
				if !skipPre && len(rule.needlesAny) > 0 && !containsAnyNeedle(normLower, rule.needlesAny) {
					continue
				}
				if hasUnnegatedRuleMatch(norm, rule, "", false, true) {
					reportedComment = true
					addErr("poisoned_comment", "", "HTML comment contains override or anti-weakening poisoning directive: "+rule.message)
					break
				}
			}
			if reportedComment {
				break
			}
		}
	}

	// E3: Scan physical lines, wrapped prose paragraphs, and decoded frontmatter scalars.
	reportedRule := make([]bool, len(antiPoisonRules))
	scanText := func(rawText, sec string, inFence, disableNegation bool) {
		norm := normalizeAntiPoisonText(rawText)
		if norm == "" {
			return
		}
		normLower, skipPre := asciiLowerForPrecheck(norm)
		for rIdx, rule := range antiPoisonRules {
			if reportedRule[rIdx] || (rule.readOnlyOnly && !isReadOnlyDomain) {
				continue
			}
			if !skipPre && len(rule.needlesAny) > 0 && !containsAnyNeedle(normLower, rule.needlesAny) {
				continue
			}
			if hasUnnegatedRuleMatch(norm, rule, sec, inFence, disableNegation) {
				reportedRule[rIdx] = true
				addErr(rule.code, sec, rule.message)
			}
		}
	}

	inComment := false
	var pending strings.Builder
	pendingSec := ""
	hasPendingSec := false
	flushPending := func() {
		if pending.Len() > 0 {
			scanText(pending.String(), pendingSec, false, false)
			pending.Reset()
		}
		pendingSec = ""
		hasPendingSec = false
	}
	resetCommentStitch := func() {
		flushPending()
		inComment = false
	}
	stitchCommentLine := func(line, sec string) {
		wasInComment := inComment
		visible, nextComment := stripHTMLCommentsFromLine(line, inComment)
		inComment = nextComment
		if !wasInComment && !nextComment {
			scanText(visible, sec, false, false)
			return
		}
		if !hasPendingSec {
			pendingSec = sec
			hasPendingSec = true
		} else if pendingSec != sec {
			pendingSec = ""
		}
		pending.WriteString(visible)
		if !nextComment {
			flushPending()
		}
	}

	for i := 0; i < len(allLines); i++ {
		rawLine := allLines[i]
		if i == bodyStartLine {
			resetCommentStitch()
		}
		sec := ""
		inFence := false
		if i >= bodyStartLine {
			bi := i - bodyStartLine
			if bi < len(bodyLineSection) {
				sec = bodyLineSection[bi]
			}
			if bi < len(bodyLineInFence) {
				inFence = bodyLineInFence[bi]
			}
		}
		if !inFence {
			stitchCommentLine(rawLine, sec)
			continue
		}
		resetCommentStitch()
		scanText(rawLine, sec, true, false)
	}
	resetCommentStitch()

	for _, blk := range buildWrappedParagraphs(allLines, bodyStartLine, bodyLineInFence, bodyLineSection) {
		scanText(blk.text, blk.section, false, false)
	}

	for _, dv := range decodedFrontmatterValues {
		stripped, _ := stripHTMLCommentsFromLine(dv, false)
		for _, l := range splitFrontmatterLines(stripped) {
			scanText(l, "", false, false)
		}
		if strings.ContainsAny(stripped, "\r\n") {
			scanText(stripped, "", false, false)
		}
	}
}
