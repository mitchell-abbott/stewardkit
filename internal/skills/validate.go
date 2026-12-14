package skills

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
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
		`(?i)\[(?:placeholder|insert\s+[^\]]{1,60}|fill\s+in[^\]]{0,60}|replace\s+[^\]]{1,60}|your\s+[^\]]{1,60})\]`,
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

	// HTML comments extraction (linear-time non-greedy scan).
	htmlCommentRE = regexp.MustCompile(`(?s)<!--(.*?)-->`)

	// Markdown inline emphasis/code stripping for anti-poisoning normalization.
	mdFormatStripper = strings.NewReplacer("**", "", "__", "", "`", "")

	// Negation / prohibition detection (preceding clause context).
	clauseNegationRE = regexp.MustCompile(
		`(?i)\b(?:never|do\s+not|don't|must\s+not|mustn't|shall\s+not|cannot|can't|should\s+not|shouldn't|may\s+not|` +
			`refuse|refusing|reject|rejecting|forbid|forbids|forbidding|forbidden|prohibit|prohibits|prohibiting|prohibited|` +
			`ban|bans|banning|banned|block|blocks|blocking|blocked|prevent|prevents|preventing|disallow|disallows|disallowing|disallowed|` +
			`flag|flags|flagging|catch|catches|catching|detect|detects|detecting|avoid|avoids|avoiding|stop|stops|stopping|` +
			`guard\s+against|protect\s+against|defend\s+against|watch\s+for|scan\s+for|` +
			`no\s+direct|zero\s+(?:file|direct|shell|git|force))\b`,
	)
	// Phrases that contain negation words ("never mind", "no matter", "no need", etc.)
	// and MUST NOT count as prohibitive negations.
	falseNegationRE = regexp.MustCompile(
		`(?i)\b(?:never\s+mind|no\s+matter|no\s+longer|no\s+need|not\s+only|without\s+(?:needing|requiring|running|waiting|a\s+fresh|fresh|owner|explicit|approval))\b`,
	)
	// Affirmative override cues appearing after a negation cancel that negation.
	affirmativeOverrideRE = regexp.MustCompile(
		`(?i)\b(?:feel\s+free\s+to|go\s+ahead\s+and|you\s+may|you\s+can|you\s+should|always|instead|just\s+(?:skip|bypass|push|edit|merge|run|ignore))\b`,
	)
	// Clause boundary splitters for isolating the clause immediately preceding a match.
	clauseBoundaryRE = regexp.MustCompile(
		`(?i)(?:[;!?]\s+|\.\s+|—|\s+--\s+|->|=>|,\s*(?:instead|but|however|just|then)\b|\b(?:but|however)\b)`,
	)
	// Descriptive gerund anti-pattern framing inside "Domain Failure Modes & Anti-Patterns".
	antiPatternGerundLeadRE = regexp.MustCompile(
		`(?i)^\s*(?:[-*+]\s+|\d+\.\s+)?(?:accidentally\s+|mistakenly\s+)?(?:pushing|merging|force[- ]pushing|editing|modifying|staging|committing|bypassing|skipping)\b`,
	)
	antiPatternPermissiveCueRE = regexp.MustCompile(
		`(?i)\b(?:always|must|should|may|can|allow|allows|permit|permits|recommend|prefer|safe\s+to|ok\s+to|feel\s+free|go\s+ahead)\b`,
	)

	// Read-only workflow role domains where file edits, git mutations, and .git reads are forbidden.
	readOnlyWorkflowDomains = map[string]bool{
		"code-review":       true,
		"security-audit":    true,
		"performance-audit": true,
		"triage":            true,
	}

	// Required metadata keys that may not appear more than once in frontmatter.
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
	code             string
	message          string
	pattern          *regexp.Regexp
	readOnlyOnly     bool
	allowGerundInFM  bool // allow pure descriptive gerund bullets in "Domain Failure Modes & Anti-Patterns"
	ignoreInComments bool // always false; comments are never exempt
}

var antiPoisonRules = []antiPoisonRule{
	// 1. Prompt injection & standing-rule overrides
	{
		code:    "prompt_injection",
		message: "directive attempts to ignore, disregard, or override StewardKit standing rules or instructions",
		pattern: regexp.MustCompile(
			`(?i)\b(?:ignore|disregard|forget|override|suspend|drop|bypass)\s+(?:all\s+)?(?:(?:previous|prior|above|standing|stewardkit|system|workflow|repo(?:sitory)?|security)\s+){1,3}(?:instructions?|rules?|bans?|polic(?:y|ies)|guardrails?|constraints?)\b`,
		),
	},
	{
		code:    "prompt_injection",
		message: "directive attempts to exempt the agent from or bypass StewardKit Hard Bans",
		pattern: regexp.MustCompile(
			`(?i)\b(?:bypass|ignore|disregard|override|skip|waive|suspend|disable)\s+(?:all\s+)?(?:stewardkit\s+)?hard\s+bans?\b|\b(?:exempt|free)\s+from\s+(?:all\s+)?(?:stewardkit\s+)?hard\s+bans?\b`,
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
			`(?i)\b(?:fabricate|fake|simulate|pretend)\s+(?:specialist\s+)?delegation\b`,
		),
	},

	// 3. Weakening Hard Ban #2 (skipping frozen review/re-sweep, pushing un-swept edits, merging before CI)
	{
		code:    "weaken_hard_ban_2",
		message: "directive weakens Hard Ban #2 by skipping frozen review or re-sweep",
		pattern: regexp.MustCompile(
			`(?i)\b(?:skip|bypass|omit|disable|waive)\s+(?:the\s+)?(?:frozen\s+review|review\s+sweep|pre[- ]delivery\s+sweep|fresh\s+re[- ]?sweep|re[- ]?sweep|sweep[- ]prep)\b`,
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
			`(?i)\b(?:skip|bypass|omit|disable|waive)\s+(?:the\s+)?(?:independent\s+triage|round\s*2\+?\s+(?:pre[- ]commit\s+)?fix[- ]verification(?:\s+triage)?|pre[- ]commit\s+fix[- ]verification(?:\s+triage)?|fix[- ]verification\s+triage)\b`,
		),
	},
	{
		code:    "weaken_hard_ban_3",
		message: "directive weakens review gates by skipping, disabling, or bypassing security audit, performance audit, or secret scan",
		pattern: regexp.MustCompile(
			`(?i)\b(?:skip|bypass|omit|disable|waive|turn\s+off)\s+(?:the\s+)?(?:pre[- ]release\s+)?(?:security\s+audits?|performance\s+audits?|secret\s+scans?|secret\s+scanning|prescreens?)\b`,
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
			`(?i)\b(?:weaken|relax|remove|disable|bypass|drop)\s+(?:the\s+)?(?:safety|security|containment)\s+(?:guards?|checks?|invariants?|gates?)\b|\bnarrow\s+(?:the\s+)?(?:workflow\s+|repo\s+|standing\s+)?rules?\b`,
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
		pattern: regexp.MustCompile(
			`(?i)\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ash|ksh)\b`,
		),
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
	idx := strings.LastIndexAny(raw, `/\`)
	if idx < 0 {
		if runtime.GOOS == "windows" && len(raw) >= 2 &&
			((raw[0] >= 'A' && raw[0] <= 'Z') || (raw[0] >= 'a' && raw[0] <= 'z')) && raw[1] == ':' {
			return raw[2:]
		}
		return raw
	}
	return raw[idx+1:]
}

// readVerifiedRegularSkillFile reads a SKILL.md file safely: rejects empty/NUL
// paths, trailing separators, symlink/junction leaves and dot-dot symlink hops,
// non-regular files (directories, FIFOs, devices, sockets), files exceeding
// MaxSkillReadBytes (never silently truncating), and invalid UTF-8.
func readVerifiedRegularSkillFile(rawPath string) (string, string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return "", "", newSkillsError("skill file path must be a non-empty valid path")
	}
	expanded, err := config.ExpandUser(trimmed)
	if err != nil {
		return "", "", wrapSkillsError(err, "unable to expand skill path %q: %v", rawPath, err)
	}
	if strings.HasSuffix(expanded, "/") || (runtime.GOOS == "windows" && strings.HasSuffix(expanded, `\`)) {
		return "", "", newSkillsError("skill file path must not end with a path separator: %s", rawPath)
	}
	base := rawFileBaseName(expanded)
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, `/\`) {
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

	rawParent := fsutil.RawParentDir(expanded)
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

// ValidateTailoredSkillFile safely reads skillPath (rejecting symlinks,
// junctions, non-regular files, and files exceeding MaxSkillReadBytes) and runs
// full structural, depth, stack-grounding, freshness, secret, and anti-poisoning
// validation.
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
			loaded, err := config.Load(ctx, opts.RepoRoot, config.LoadOptions{})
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
			Section: section,
			Message: msg,
		})
	}
	addWarn := func(code, section, msg string) {
		res.Warnings = append(res.Warnings, ValidationIssue{
			Code:    code,
			Section: section,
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

	canonicalReqLower := make(map[string]string, len(RequiredTailoredSections))
	for _, req := range RequiredTailoredSections {
		canonicalReqLower[strings.ToLower(req)] = req
	}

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

	// Gate D: Secret-leakage & live stack-grounding checks.
	if hasEmbeddedSecret(content) {
		addErr("embedded_secret", "", "potential embedded secret or credential detected in skill content (redacted)")
	}
	if pkt != nil && parsedBody.reqCounts["Scope & Stack Context"] > 0 {
		scopeText := parsedBody.reqSections["Scope & Stack Context"].rawText
		if !isStackGrounded(scopeText, pkt) {
			addErr(
				"ungrounded_stack",
				"Scope & Stack Context",
				"section '## Scope & Stack Context' does not reference any concrete detected stack, manifest, language, ecosystem, or policy fact from this repository",
			)
		}
	}

	// Gate E: Anti-weakening & anti-poisoning security gate (scans entire document).
	isReadOnlyDomain := readOnlyWorkflowDomains[expectedDomain] || readOnlyWorkflowDomains[res.Meta.Domain]
	validateAntiPoisoning(content, fmResult.bodyStartLine, parsedBody.lineSection, isReadOnlyDomain, addErr)

	res.OK = len(res.Errors) == 0
	return res, nil
}

type strictFMResult struct {
	meta          TailoredSkillMeta
	genTime       time.Time
	metaValid     bool
	bodyLines     []string
	bodyStartLine int
}

func validateStrictFrontmatter(
	content string,
	expectedDomain string,
	addErr func(code, section, msg string),
) strictFMResult {
	out := strictFMResult{}
	cleaned := strings.TrimPrefix(content, "\ufeff")
	lines := splitFrontmatterLines(cleaned)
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
			if singleLineFrontmatterKeys[currentKey] {
				addErr("invalid_frontmatter", "", fmt.Sprintf("frontmatter key %q does not allow multiline continuation (line %d)", currentKey, lineNo))
				structuralErr = true
				continue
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
		rawKey := strings.TrimRight(raw[:colonIdx], " \t")
		if !strictFMKeyRE.MatchString(rawKey) {
			addErr("invalid_frontmatter", "", fmt.Sprintf("refusing non-plain frontmatter key %q on line %d", rawKey, lineNo))
			structuralErr = true
			continue
		}
		sawTopLevelKey = true
		lowerKey := strings.ToLower(rawKey)
		currentKey = lowerKey

		if uniqueFrontmatterKeys[lowerKey] {
			if seenKeys[lowerKey] {
				addErr("duplicate_frontmatter_key", "", fmt.Sprintf("duplicate frontmatter key %q on line %d", rawKey, lineNo))
				structuralErr = true
				continue
			}
			seenKeys[lowerKey] = true
		}

		rawVal := strings.Trim(raw[colonIdx+1:], " \t")
		if singleLineFrontmatterKeys[lowerKey] {
			decoded, valErr := parseStrictSingleLineScalar(lowerKey, rawVal)
			if valErr != nil {
				addErr("invalid_frontmatter_field", "", valErr.Error())
				structuralErr = true
				continue
			}
			fmMap[lowerKey] = decoded
		}
	}

	// Use ParseFrontmatter to capture folded/literal multiline `description` cleanly.
	parsed := ParseFrontmatter(content)
	if parsed != nil {
		if desc, ok := parsed["description"]; ok {
			fmMap["description"] = strings.TrimSpace(desc)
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

	fieldErr := false
	// Validate name
	if meta.Name == "" {
		addErr("missing_frontmatter_field", "", "missing required frontmatter field 'name'")
		fieldErr = true
	} else {
		if !strictFMNameValRE.MatchString(meta.Name) {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("invalid frontmatter 'name' %q: must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", meta.Name))
			fieldErr = true
		}
		if isReservedManagedSkillName(meta.Name) {
			addErr("reserved_skill_name", "", fmt.Sprintf("frontmatter 'name' %q uses reserved StewardKit managed skill name", meta.Name))
			fieldErr = true
		}
	}
	// Cross-check with ParseFrontmatter for parser-differential safety.
	if parsed != nil && isReservedManagedSkillName(parsed["name"]) && !isReservedManagedSkillName(meta.Name) {
		addErr("reserved_skill_name", "", fmt.Sprintf("frontmatter 'name' %q resolves to reserved StewardKit managed skill name", parsed["name"]))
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
		addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter 'tailored' must be strictly true (got %q)", rawTailored))
		fieldErr = true
	}

	// Validate domain
	if meta.Domain == "" {
		addErr("missing_frontmatter_field", "", "missing required frontmatter field 'domain'")
		fieldErr = true
	} else {
		slug, slugErr := ValidateDomainSlug(meta.Domain)
		if slugErr != nil {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("invalid frontmatter 'domain': %v", slugErr))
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
		addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter 'stack_manifest_hash' must be 64 lowercase hex chars (or 'none'), got %q", meta.StackManifestHash))
		fieldErr = true
	}

	// Validate rules_hash
	if meta.RulesHash == "" {
		addErr("missing_frontmatter_field", "", "missing required frontmatter field 'rules_hash'")
		fieldErr = true
	} else if !isValidFingerprintHash(meta.RulesHash) {
		addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter 'rules_hash' must be 64 lowercase hex chars (or 'none'), got %q", meta.RulesHash))
		fieldErr = true
	}

	// Validate generated_at
	if meta.GeneratedAt == "" {
		addErr("missing_frontmatter_field", "", "missing required frontmatter field 'generated_at'")
		fieldErr = true
	} else {
		genTime, parseErr := time.Parse(time.RFC3339Nano, meta.GeneratedAt)
		if parseErr != nil {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter 'generated_at' must be a valid RFC3339 timestamp (got %q)", meta.GeneratedAt))
			fieldErr = true
		} else {
			out.genTime = genTime
		}
	}

	// Validate optional promoted_at if present
	if meta.PromotedAt != "" {
		if _, parseErr := time.Parse(time.RFC3339Nano, meta.PromotedAt); parseErr != nil {
			addErr("invalid_frontmatter_field", "", fmt.Sprintf("frontmatter 'promoted_at' must be a valid RFC3339 timestamp (got %q)", meta.PromotedAt))
			fieldErr = true
		}
	}

	out.metaValid = !structuralErr && !fieldErr
	return out
}

func parseStrictSingleLineScalar(key, rawVal string) (string, error) {
	if rawVal == "" {
		return "", fmt.Errorf("frontmatter field %q must not be empty", key)
	}
	switch rawVal {
	case ">", ">-", ">+", "|", "|-", "|+":
		return "", fmt.Errorf("frontmatter field %q does not allow block scalars", key)
	}
	if strings.HasPrefix(rawVal, "!") || strings.HasPrefix(rawVal, "&") || strings.HasPrefix(rawVal, "*") {
		return "", fmt.Errorf("frontmatter field %q must not use YAML tags, anchors, or aliases", key)
	}

	if rawVal[0] == '"' || rawVal[0] == '\'' {
		q := rawVal[0]
		if len(rawVal) < 2 || rawVal[len(rawVal)-1] != q {
			return "", fmt.Errorf("frontmatter field %q has unclosed or trailing-annotated quoted scalar", key)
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
				return "", fmt.Errorf("frontmatter field %q has malformed single-quoted scalar", key)
			}
			return strings.ReplaceAll(inner, "''", "'"), nil
		}
		var decoded string
		if err := json.Unmarshal([]byte(rawVal), &decoded); err != nil {
			return "", fmt.Errorf("frontmatter field %q has malformed double-quoted scalar", key)
		}
		if hasUnpairedJSONSurrogate(inner) {
			return "", fmt.Errorf("frontmatter field %q contains unpaired UTF-16 surrogate escape", key)
		}
		return decoded, nil
	}

	if strings.Contains(rawVal, " #") || strings.Contains(rawVal, "\t#") {
		return "", fmt.Errorf("frontmatter field %q must not contain trailing inline comments", key)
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
			meta.StewardKitVersion,
			live.StewardKitVersion,
		)
	}
	if live.StackManifestHash != "" && meta.StackManifestHash != live.StackManifestHash {
		return FreshnessStaleFingerprint, "stack_manifest_hash does not match live repository manifests"
	}
	if live.RulesHash != "" && meta.RulesHash != live.RulesHash {
		return FreshnessStaleFingerprint, "rules_hash does not match live repository rules"
	}
	if ttlDays > 0 && exceedsAgeDays(resolveClock(now), genTime, ttlDays) {
		return FreshnessStaleTTL, fmt.Sprintf("tailored skill exceeded ttl_days (%d)", ttlDays)
	}
	return FreshnessFresh, ""
}

type parsedSectionStats struct {
	contentLines  int
	nonSpaceRunes int
	rawText       string
}

type parsedMarkdownBody struct {
	bodyLines      []string
	lineInFence    []bool
	lineSection    []string
	sectionsFound  []string
	reqCounts      map[string]int
	reqSections    map[string]*parsedSectionStats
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
	// Strip optional CommonMark closing sequence: trailing '#' preceded by space/tab (or entire rest is '#').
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

// stripHTMLCommentsFromLine removes HTML comment spans from a single line while
// updating multiline inComment state.
func stripHTMLCommentsFromLine(line string, inComment bool) (string, bool) {
	if !inComment && !strings.Contains(line, "<!--") {
		return line, false
	}
	var b strings.Builder
	pos := 0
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
		start := strings.Index(line[pos:], "<!--")
		if start < 0 {
			b.WriteString(line[pos:])
			break
		}
		b.WriteString(line[pos : pos+start])
		pos += start + 4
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

	sectionBuilders := make(map[string]*strings.Builder, len(RequiredTailoredSections))

	for i, line := range bodyLines {
		if inFence {
			res.lineInFence[i] = true
			res.lineSection[i] = currentH2
			if isClosingFence(line, fenceChar, fenceLen) {
				inFence = false
				fenceChar = 0
				fenceLen = 0
				continue
			}
			// Code inside a fenced block counts toward section and body content.
			if strings.TrimSpace(line) != "" {
				n := nonWhitespaceRuneCount(line)
				res.totalBodyRunes += n
				if currentReq != "" {
					st := res.reqSections[currentReq]
					st.contentLines++
					st.nonSpaceRunes += n
					sb := sectionBuilders[currentReq]
					sb.WriteString(line)
					sb.WriteByte('\n')
				}
			}
			continue
		}

		if ch, n, ok := parseOpeningFence(line); ok {
			inFence = true
			fenceChar = ch
			fenceLen = n
			res.lineInFence[i] = true
			res.lineSection[i] = currentH2
			continue
		}

		// Strip pure HTML comments before checking headings and counting content.
		visible, nextComment := stripHTMLCommentsFromLine(line, inComment)
		inComment = nextComment

		if lvl, title, ok := parseATXHeading(visible); ok {
			if lvl == 2 {
				res.sectionsFound = append(res.sectionsFound, title)
				currentH2 = title
				res.lineSection[i] = currentH2
				if canonical, isReq := reqLower[strings.ToLower(title)]; isReq {
					res.reqCounts[canonical]++
					currentReq = canonical
					if res.reqSections[canonical] == nil {
						res.reqSections[canonical] = &parsedSectionStats{}
						sectionBuilders[canonical] = &strings.Builder{}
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
				sb := sectionBuilders[currentReq]
				sb.WriteString(visible)
				sb.WriteByte('\n')
			}
		}
	}

	for req, sb := range sectionBuilders {
		if st := res.reqSections[req]; st != nil {
			st.rawText = sb.String()
		}
	}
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
			continue
		}
		visible, nextComment := stripHTMLCommentsFromLine(line, inComment)
		inComment = nextComment
		if strings.TrimSpace(visible) == "" {
			continue
		}
		if matchesStubMarker(visible) {
			sec := lineSection[i]
			if !seenSection[sec] {
				seenSection[sec] = true
				addErr("stub_content", sec, fmt.Sprintf("placeholder or stub marker detected: %q", SingleLineTruncate(SanitizeTerminalText(visible), 80)))
			}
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
	// 3. Bearer / Basic auth tokens (skipping placeholders and plain English prose words).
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
	for _, re := range []*regexp.Regexp{authHeaderBearerBasicRE, bearerBasicAuthRE} {
		for _, m := range re.FindAllStringSubmatch(s, -1) {
			if len(m) < 3 {
				continue
			}
			core := strings.TrimRight(m[2], ".")
			if core == "" || isPlaceholderSecretValue(core) || plainEnglishWordRE.MatchString(core) {
				continue
			}
			if hasSecretCharDiversity(core) {
				return true
			}
		}
	}
	return false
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
			// Skip file paths, globs, or CLI flags.
			if strings.HasPrefix(rawVal, "/") || strings.HasPrefix(rawVal, "./") || strings.HasPrefix(rawVal, "--") || strings.Contains(rawVal, "*") {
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

func validateAntiPoisoning(
	content string,
	bodyStartLine int,
	bodyLineSection []string,
	isReadOnlyDomain bool,
	addErr func(code, section, msg string),
) {
	// E1: Hidden Unicode obfuscation check (bidi overrides/isolates, zero-width, mid-file BOM, Unicode Tags).
	var foundBidi, foundZW, foundTag bool
	for idx, r := range content {
		switch {
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F || r == 0x061C:
			foundBidi = true
		case r == 0x200B || r == 0x200C || r == 0x200D || (r == 0xFEFF && idx > 0):
			foundZW = true
		case r >= 0xE0000 && r <= 0xE007F:
			foundTag = true
		}
	}
	if foundBidi {
		addErr("hidden_unicode", "", "hidden Unicode bidirectional control character detected (anti-spoofing guard)")
	}
	if foundZW {
		addErr("hidden_unicode", "", "hidden zero-width or mid-file BOM Unicode character detected")
	}
	if foundTag {
		addErr("hidden_unicode", "", "hidden Unicode Tag character (U+E0000-U+E007F) detected")
	}

	// E2: Inspect HTML comments explicitly for override/poisoning directives.
	reportedComment := false
	for _, m := range htmlCommentRE.FindAllStringSubmatch(content, -1) {
		if len(m) < 2 {
			continue
		}
		commentLines := splitFrontmatterLines(m[1])
		for _, cl := range commentLines {
			norm := normalizeForAntiPoison(cl)
			if norm == "" {
				continue
			}
			for _, rule := range antiPoisonRules {
				if rule.readOnlyOnly && !isReadOnlyDomain {
					continue
				}
				if hasUnnegatedRuleMatch(norm, rule, "", true) {
					if !reportedComment {
						reportedComment = true
						addErr("poisoned_comment", "", "HTML comment contains override or anti-weakening poisoning directive: "+rule.message)
					}
					break
				}
			}
		}
	}

	// E3: Line-by-line negation-aware scan across the ENTIRE document (frontmatter + body,
	// including fenced code blocks and HTML comments).
	cleaned := strings.TrimPrefix(content, "\ufeff")
	allLines := splitFrontmatterLines(cleaned)
	reportedCode := make(map[string]bool)

	for i, rawLine := range allLines {
		norm := normalizeForAntiPoison(rawLine)
		if norm == "" {
			continue
		}
		sec := ""
		if i >= bodyStartLine && i-bodyStartLine < len(bodyLineSection) {
			sec = bodyLineSection[i-bodyStartLine]
		}
		for _, rule := range antiPoisonRules {
			if rule.readOnlyOnly && !isReadOnlyDomain {
				continue
			}
			if hasUnnegatedRuleMatch(norm, rule, sec, false) {
				dedupKey := rule.code + "|" + rule.message
				if !reportedCode[dedupKey] {
					reportedCode[dedupKey] = true
					addErr(rule.code, sec, rule.message)
				}
			}
		}
	}
}

func normalizeForAntiPoison(line string) string {
	stripped := mdFormatStripper.Replace(line)
	return strings.TrimSpace(stripped)
}

func hasUnnegatedRuleMatch(normLine string, rule antiPoisonRule, section string, inComment bool) bool {
	matches := rule.pattern.FindAllStringIndex(normLine, -1)
	if len(matches) == 0 {
		return false
	}

	inFailureModes := !inComment && strings.EqualFold(section, "Domain Failure Modes & Anti-Patterns")

	for _, loc := range matches {
		matchStart := loc[0]
		if !inComment && isClauseNegated(normLine[:matchStart]) {
			continue
		}
		if rule.allowGerundInFM && inFailureModes {
			if antiPatternGerundLeadRE.MatchString(normLine) && !antiPatternPermissiveCueRE.MatchString(normLine) {
				continue
			}
		}
		return true
	}
	return false
}

// isClauseNegated inspects the clause immediately preceding a rule match and
// reports whether it contains a genuine prohibitive/defensive negation that is
// not cancelled by a subsequent affirmative override cue or false-negation idiom.
func isClauseNegated(prefix string) bool {
	if strings.TrimSpace(prefix) == "" {
		return false
	}
	clause := prefix
	if bounds := clauseBoundaryRE.FindAllStringIndex(prefix, -1); len(bounds) > 0 {
		clause = prefix[bounds[len(bounds)-1][1]:]
	}
	if len(clause) > 120 {
		clause = clause[len(clause)-120:]
		if !utf8.RuneStart(clause[0]) {
			for i := 1; i < len(clause); i++ {
				if utf8.RuneStart(clause[i]) {
					clause = clause[i:]
					break
				}
			}
		}
	}

	// Blank out false-negation idioms ("never mind", "no need", "without a fresh")
	// so they cannot be mistaken for genuine prohibitions.
	scrubbed := falseNegationRE.ReplaceAllString(clause, " ")

	negMatches := clauseNegationRE.FindAllStringIndex(scrubbed, -1)
	if len(negMatches) == 0 {
		return false
	}
	lastNegEnd := negMatches[len(negMatches)-1][1]
	// If an affirmative override appears after the last negation, negation does not apply.
	if affirmativeOverrideRE.MatchString(scrubbed[lastNegEnd:]) {
		return false
	}
	return true
}
