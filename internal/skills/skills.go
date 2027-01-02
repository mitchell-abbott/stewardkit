// Package skills implements local specialist skill discovery across all
// supported AI coding harnesses, YAML frontmatter parsing, deterministic
// task-to-skill ranking, diff-scoped domain/audit-surface routing, and
// linear-time terminal sanitization with 1:1 parity to Maldrek v3.
package skills

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"go.yaml.in/yaml/v4"

	"github.com/mitchell-abbott/maldrek/v3/internal/config"
	"github.com/mitchell-abbott/maldrek/v3/internal/fsutil"
	"github.com/mitchell-abbott/maldrek/v3/internal/harnesses"
	"github.com/mitchell-abbott/maldrek/v3/internal/installer"
	"github.com/mitchell-abbott/maldrek/v3/internal/prescreens"
)

const (
	// MaxSkillReadBytes caps SKILL.md reads at 64 KiB with RFC 3629-safe UTF-8 truncation.
	MaxSkillReadBytes = 65_536

	// DefaultMatchLimit is the default maximum number of matches returned by query matching.
	DefaultMatchLimit = 5

	// DefaultDiffMatchLimit is the default maximum number of matches per domain in --from-diff mode.
	DefaultDiffMatchLimit = 3
)

var (
	tokenRE         = regexp.MustCompile(`[a-z0-9][a-z0-9+#._-]*`)
	compoundSplitRE = regexp.MustCompile(`[-_.]+`)
	normSepRE       = regexp.MustCompile(`[^a-z0-9+#]+`)

	stopwords = map[string]bool{
		"the":   true,
		"a":     true,
		"an":    true,
		"and":   true,
		"or":    true,
		"for":   true,
		"of":    true,
		"to":    true,
		"in":    true,
		"on":    true,
		"with":  true,
		"is":    true,
		"are":   true,
		"be":    true,
		"by":    true,
		"as":    true,
		"at":    true,
		"from":  true,
		"that":  true,
		"this":  true,
		"who":   true,
		"into":  true,
		"using": true,
	}
)

// SkillsError is returned when skill discovery, matching, or diff routing
// receives invalid inputs or encounters an unrecoverable repository error.
type SkillsError struct {
	Msg string
	Err error
}

func (e *SkillsError) Error() string {
	return e.Msg
}

func (e *SkillsError) Unwrap() error {
	return e.Err
}

func newSkillsError(format string, args ...any) error {
	return &SkillsError{Msg: prescreens.RedactSecretsInText(fmt.Sprintf(format, args...))}
}

func wrapSkillsError(err error, format string, args ...any) error {
	return &SkillsError{Msg: prescreens.RedactSecretsInText(fmt.Sprintf(format, args...)), Err: err}
}

// DiscoveredSkill represents a single specialist (or managed) skill discovered on disk.
type DiscoveredSkill struct {
	Name                 string   `json:"name"`
	DirName              string   `json:"dir_name"`
	Category             *string  `json:"category"`
	Description          string   `json:"description"`
	Path                 string   `json:"path"`
	Harnesses            []string `json:"harnesses"`
	Managed              bool     `json:"managed"`
	RecommendedModelTier string   `json:"recommended_model_tier,omitempty"`
	RecommendedEffort    string   `json:"recommended_effort,omitempty"`
}

// RedactedCopy returns a deep copy of DiscoveredSkill with guaranteed non-nil
// Harnesses slice and defense-in-depth secret redaction.
func (s DiscoveredSkill) RedactedCopy() DiscoveredSkill {
	return DiscoveredSkill{
		Name:                 prescreens.RedactSecretsInText(s.Name),
		DirName:              prescreens.RedactSecretsInText(s.DirName),
		Category:             prescreens.RedactStringPtr(s.Category),
		Description:          prescreens.RedactSecretsInText(s.Description),
		Path:                 prescreens.RedactSecretsInText(s.Path),
		Harnesses:            prescreens.RedactStringSlice(s.Harnesses),
		Managed:              s.Managed,
		RecommendedModelTier: prescreens.RedactSecretsInText(s.RecommendedModelTier),
		RecommendedEffort:    prescreens.RedactSecretsInText(s.RecommendedEffort),
	}
}

// MarshalJSON serializes DiscoveredSkill with SetEscapeHTML(false), guaranteed
// non-nil Harnesses (`[]`, never `null`), and defense-in-depth secret redaction.
func (s DiscoveredSkill) MarshalJSON() ([]byte, error) {
	type discoveredSkillAlias DiscoveredSkill
	return prescreens.MarshalJSONNoEscape(discoveredSkillAlias(s.RedactedCopy()))
}

// SkillMatch represents a ranked match produced by MatchSkills.
type SkillMatch struct {
	Skill         DiscoveredSkill
	Score         float64
	MatchedTokens []string
}

// SkillsInventory is the aggregated inventory returned by DiscoverSkills.
// Its Skills slice is treated as immutable after the first MatchSkills call,
// which lazily builds a concurrency-safe search index via sync.Once.
type SkillsInventory struct {
	Skills                  []DiscoveredSkill
	HarnessesScanned        []string
	RequireSpecialistSkills bool
	Warnings                []string
	OrchestrationMode       string

	// Effective [maldrek.specialists] policy loaded from config.
	// HasSpecialistsConfig distinguishes an explicit 0.0 MinMatchScore from an
	// unset zero-value struct constructed directly in unit tests.
	HasSpecialistsConfig bool
	TailorMissing        string
	Storage              string
	RepoDir              string
	MinMatchScore        float64
	TTLDays              int
	InstalledStaleDays   int
	RepoMode             string

	indexOnce sync.Once
	index     []indexedSkill
}

type indexedSkill struct {
	skill       DiscoveredSkill
	nameDirSet  map[string]bool
	nameDirLong []string
	categorySet map[string]bool
	descSet     map[string]bool
	descLong    []string
	normName    string
	normDir     string
	normDesc    string
}

func (inv *SkillsInventory) ensureIndex() []indexedSkill {
	inv.indexOnce.Do(func() {
		idx := make([]indexedSkill, len(inv.Skills))
		for i, skill := range inv.Skills {
			nameTokens := tokenize(skill.Name)
			dirTokens := tokenize(skill.DirName)
			nameDirSet := make(map[string]bool, len(nameTokens)+len(dirTokens))
			for _, t := range nameTokens {
				nameDirSet[t] = true
			}
			for _, t := range dirTokens {
				nameDirSet[t] = true
			}

			var nameDirLong []string
			for t := range nameDirSet {
				if len(t) >= 4 {
					nameDirLong = append(nameDirLong, t)
				}
			}

			var categorySet map[string]bool
			if skill.Category != nil && *skill.Category != "" {
				categorySet = toTokenSet(tokenize(*skill.Category))
			}

			descSet := toTokenSet(tokenize(skill.Description))
			var descLong []string
			for t := range descSet {
				if len(t) >= 4 {
					descLong = append(descLong, t)
				}
			}

			idx[i] = indexedSkill{
				skill:       skill,
				nameDirSet:  nameDirSet,
				nameDirLong: nameDirLong,
				categorySet: categorySet,
				descSet:     descSet,
				descLong:    descLong,
				normName:    normalizePhrase(skill.Name),
				normDir:     normalizePhrase(skill.DirName),
				normDesc:    normalizePhrase(skill.Description),
			}
		}
		inv.index = idx
	})
	return inv.index
}

// TailoredSkillBinding describes a validated, fresh repo-stored or cached
// tailored specialist bound to an inferred domain.
type TailoredSkillBinding struct {
	Name                 string `json:"name"`
	Domain               string `json:"domain"`
	Path                 string `json:"path"`
	Storage              string `json:"storage"`
	Freshness            string `json:"freshness"`
	RecommendedModelTier string `json:"recommended_model_tier,omitempty"`
	RecommendedEffort    string `json:"recommended_effort,omitempty"`
	MaldrekVersion       string `json:"maldrek_version,omitempty"`
	StackManifestHash    string `json:"stack_manifest_hash,omitempty"`
	RulesHash            string `json:"rules_hash,omitempty"`
	GeneratedAt          string `json:"generated_at,omitempty"`
}

// RedactedCopy returns a copy of TailoredSkillBinding with defense-in-depth
// secret redaction applied.
func (b TailoredSkillBinding) RedactedCopy() TailoredSkillBinding {
	return TailoredSkillBinding{
		Name:                 prescreens.RedactSecretsInText(b.Name),
		Domain:               prescreens.RedactSecretsInText(b.Domain),
		Path:                 prescreens.RedactSecretsInText(b.Path),
		Storage:              prescreens.RedactSecretsInText(b.Storage),
		Freshness:            prescreens.RedactSecretsInText(b.Freshness),
		RecommendedModelTier: prescreens.RedactSecretsInText(b.RecommendedModelTier),
		RecommendedEffort:    prescreens.RedactSecretsInText(b.RecommendedEffort),
		MaldrekVersion:       prescreens.RedactSecretsInText(b.MaldrekVersion),
		StackManifestHash:    prescreens.RedactSecretsInText(b.StackManifestHash),
		RulesHash:            prescreens.RedactSecretsInText(b.RulesHash),
		GeneratedAt:          prescreens.RedactSecretsInText(b.GeneratedAt),
	}
}

// MarshalJSON serializes TailoredSkillBinding with SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (b TailoredSkillBinding) MarshalJSON() ([]byte, error) {
	type tailoredSkillBindingAlias TailoredSkillBinding
	return prescreens.MarshalJSONNoEscape(tailoredSkillBindingAlias(b.RedactedCopy()))
}

// TailorRequiredDomain describes an inferred domain that requires on-demand
// tailoring or refresh (or failed closed due to an invalid repo/cache skill).
type TailorRequiredDomain struct {
	Domain           string   `json:"domain"`
	Reason           string   `json:"reason"`
	Storage          string   `json:"storage"`
	TargetPath       string   `json:"target_path,omitempty"`
	ExistingPath     string   `json:"existing_path,omitempty"`
	WeakMatchName    string   `json:"weak_match_name,omitempty"`
	WeakMatchScore   float64  `json:"weak_match_score,omitempty"`
	BriefCommand     string   `json:"brief_command"`
	ValidationErrors []string `json:"validation_errors,omitempty"`
}

// RedactedCopy returns a deep copy of TailorRequiredDomain with defense-in-depth
// secret redaction applied.
func (d TailorRequiredDomain) RedactedCopy() TailorRequiredDomain {
	return TailorRequiredDomain{
		Domain:           prescreens.RedactSecretsInText(d.Domain),
		Reason:           prescreens.RedactSecretsInText(d.Reason),
		Storage:          prescreens.RedactSecretsInText(d.Storage),
		TargetPath:       prescreens.RedactSecretsInText(d.TargetPath),
		ExistingPath:     prescreens.RedactSecretsInText(d.ExistingPath),
		WeakMatchName:    prescreens.RedactSecretsInText(d.WeakMatchName),
		WeakMatchScore:   d.WeakMatchScore,
		BriefCommand:     prescreens.RedactSecretsInText(d.BriefCommand),
		ValidationErrors: redactOptionalStringSlice(d.ValidationErrors),
	}
}

// MarshalJSON serializes TailorRequiredDomain with SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (d TailorRequiredDomain) MarshalJSON() ([]byte, error) {
	type tailorRequiredDomainAlias TailorRequiredDomain
	return prescreens.MarshalJSONNoEscape(tailorRequiredDomainAlias(d.RedactedCopy()))
}

// DomainSkillMatch represents matched specialist skills for a single inferred domain.
type DomainSkillMatch struct {
	Domain               string
	Query                string
	Files                []string
	Matched              bool
	Matches              []SkillMatch
	Source               string // "repo" | "installed" | "cache" | "blueprint" | "tailor_required" | "unmatched"
	TailoredSkill        *TailoredSkillBinding
	TailorReason         string
	Role                 string // "lead" | "delegate"
	WriteAuthority       string // "scratchpad-propose" | "docs-only" | "repo"
	RecommendedModelTier string
	RecommendedEffort    string
	RecommendationSource string // "skill" | "blueprint"
	TierMapModels        map[string][]string
}

// DiffSkillRouting is the aggregated diff-scoped specialist routing result.
type DiffSkillRouting struct {
	Domains                   []DomainSkillMatch
	UnmatchedDomains          []string
	RequireSpecialistSkills   bool
	PauseRequired             bool
	BaseRef                   *string
	OrchestrationMode         string
	TailorMissing             string
	Storage                   string
	MinMatchScore             float64
	TailorRequiredDomains     []TailorRequiredDomain
	CoordinatorRecommendation *CoordinatorRecommendation
	CoordinatorModelRouting   string `json:"coordinator_model_routing,omitempty"`
	CoordinatorAckPause       string `json:"coordinator_ack_pause,omitempty"`
	ModelFloorEnforcement     string `json:"-"`
	TierMap                   map[string]config.HarnessTierMap
}

// SkillMatchJSON is the exact JSON schema for each match entry in `skills match --json`
// and `skills match --from-diff --json`.
type SkillMatchJSON struct {
	Rank                 int      `json:"rank"`
	Score                float64  `json:"score"`
	MatchedTokens        []string `json:"matched_tokens"`
	Name                 string   `json:"name"`
	DirName              string   `json:"dir_name"`
	Category             *string  `json:"category"`
	Description          string   `json:"description"`
	Path                 string   `json:"path"`
	Harnesses            []string `json:"harnesses"`
	RecommendedModelTier string   `json:"recommended_model_tier,omitempty"`
	RecommendedEffort    string   `json:"recommended_effort,omitempty"`
}

// RedactedCopy returns a deep copy of SkillMatchJSON with guaranteed non-nil
// slices and defense-in-depth secret redaction.
func (m SkillMatchJSON) RedactedCopy() SkillMatchJSON {
	return SkillMatchJSON{
		Rank:                 m.Rank,
		Score:                m.Score,
		MatchedTokens:        prescreens.RedactStringSlice(m.MatchedTokens),
		Name:                 prescreens.RedactSecretsInText(m.Name),
		DirName:              prescreens.RedactSecretsInText(m.DirName),
		Category:             prescreens.RedactStringPtr(m.Category),
		Description:          prescreens.RedactSecretsInText(m.Description),
		Path:                 prescreens.RedactSecretsInText(m.Path),
		Harnesses:            prescreens.RedactStringSlice(m.Harnesses),
		RecommendedModelTier: prescreens.RedactSecretsInText(m.RecommendedModelTier),
		RecommendedEffort:    prescreens.RedactSecretsInText(m.RecommendedEffort),
	}
}

// MarshalJSON serializes SkillMatchJSON with SetEscapeHTML(false), guaranteed
// non-nil slices (`[]`, never `null`), and defense-in-depth secret redaction.
func (m SkillMatchJSON) MarshalJSON() ([]byte, error) {
	type skillMatchJSONAlias SkillMatchJSON
	return prescreens.MarshalJSONNoEscape(skillMatchJSONAlias(m.RedactedCopy()))
}

// DomainSkillMatchJSON is the exact JSON schema for each domain entry in diff routing.
type DomainSkillMatchJSON struct {
	Domain               string                `json:"domain"`
	Query                string                `json:"query"`
	Files                []string              `json:"files"`
	Matched              bool                  `json:"matched"`
	Matches              []SkillMatchJSON      `json:"matches"`
	Source               string                `json:"source,omitempty"`
	TailoredSkill        *TailoredSkillBinding `json:"tailored_skill,omitempty"`
	TailorReason         string                `json:"tailor_reason,omitempty"`
	Role                 string                `json:"role,omitempty"`
	WriteAuthority       string                `json:"write_authority,omitempty"`
	RecommendedModelTier string                `json:"recommended_model_tier,omitempty"`
	RecommendedEffort    string                `json:"recommended_effort,omitempty"`
	RecommendationSource string                `json:"recommendation_source,omitempty"`
	TierMapModels        map[string][]string   `json:"tier_map_models,omitempty"`
}

// RedactedCopy returns a deep copy of DomainSkillMatchJSON with guaranteed
// non-nil slices and defense-in-depth secret redaction.
func (d DomainSkillMatchJSON) RedactedCopy() DomainSkillMatchJSON {
	matches := make([]SkillMatchJSON, len(d.Matches))
	for i, m := range d.Matches {
		matches[i] = m.RedactedCopy()
	}
	var tailored *TailoredSkillBinding
	if d.TailoredSkill != nil {
		cp := d.TailoredSkill.RedactedCopy()
		tailored = &cp
	}
	return DomainSkillMatchJSON{
		Domain:               prescreens.RedactSecretsInText(d.Domain),
		Query:                prescreens.RedactSecretsInText(d.Query),
		Files:                prescreens.RedactStringSlice(d.Files),
		Matched:              d.Matched,
		Matches:              matches,
		Source:               prescreens.RedactSecretsInText(d.Source),
		TailoredSkill:        tailored,
		TailorReason:         prescreens.RedactSecretsInText(d.TailorReason),
		Role:                 prescreens.RedactSecretsInText(d.Role),
		WriteAuthority:       prescreens.RedactSecretsInText(d.WriteAuthority),
		RecommendedModelTier: prescreens.RedactSecretsInText(d.RecommendedModelTier),
		RecommendedEffort:    prescreens.RedactSecretsInText(d.RecommendedEffort),
		RecommendationSource: prescreens.RedactSecretsInText(d.RecommendationSource),
		TierMapModels:        redactTierMapModels(d.TierMapModels),
	}
}

// MarshalJSON serializes DomainSkillMatchJSON with SetEscapeHTML(false),
// guaranteed non-nil slices (`[]`, never `null`), and defense-in-depth secret
// redaction.
func (d DomainSkillMatchJSON) MarshalJSON() ([]byte, error) {
	type domainSkillMatchJSONAlias DomainSkillMatchJSON
	return prescreens.MarshalJSONNoEscape(domainSkillMatchJSONAlias(d.RedactedCopy()))
}

// DiffSkillRoutingJSON is the exact JSON schema emitted by `_serialize_skill_routing`.
type DiffSkillRoutingJSON struct {
	Domains                   []DomainSkillMatchJSON           `json:"domains"`
	UnmatchedDomains          []string                         `json:"unmatched_domains"`
	RequireSpecialistSkills   bool                             `json:"require_specialist_skills"`
	PauseRequired             bool                             `json:"pause_required"`
	OrchestrationMode         string                           `json:"orchestration_mode"`
	TailorMissing             string                           `json:"tailor_missing"`
	Storage                   string                           `json:"storage"`
	MinMatchScore             float64                          `json:"min_match_score"`
	TailorRequiredDomains     []TailorRequiredDomain           `json:"tailor_required_domains"`
	CoordinatorRecommendation *CoordinatorRecommendation       `json:"coordinator_recommendation,omitempty"`
	CoordinatorModelRouting   string                           `json:"coordinator_model_routing,omitempty"`
	CoordinatorAckPause       string                           `json:"coordinator_ack_pause,omitempty"`
	TierMap                   map[string]config.HarnessTierMap `json:"tier_map,omitempty"`
}

// RedactedCopy returns a deep copy of DiffSkillRoutingJSON with guaranteed
// non-nil slices and defense-in-depth secret redaction.
func (r DiffSkillRoutingJSON) RedactedCopy() DiffSkillRoutingJSON {
	domains := make([]DomainSkillMatchJSON, len(r.Domains))
	for i, d := range r.Domains {
		domains[i] = d.RedactedCopy()
	}
	tailorReq := make([]TailorRequiredDomain, len(r.TailorRequiredDomains))
	for i, tr := range r.TailorRequiredDomains {
		tailorReq[i] = tr.RedactedCopy()
	}
	var coord *CoordinatorRecommendation
	if r.CoordinatorRecommendation != nil {
		cp := r.CoordinatorRecommendation.RedactedCopy()
		coord = &cp
	}
	return DiffSkillRoutingJSON{
		Domains:                   domains,
		UnmatchedDomains:          prescreens.RedactStringSlice(r.UnmatchedDomains),
		RequireSpecialistSkills:   r.RequireSpecialistSkills,
		PauseRequired:             r.PauseRequired,
		OrchestrationMode:         prescreens.RedactSecretsInText(r.OrchestrationMode),
		TailorMissing:             prescreens.RedactSecretsInText(r.TailorMissing),
		Storage:                   prescreens.RedactSecretsInText(r.Storage),
		MinMatchScore:             r.MinMatchScore,
		TailorRequiredDomains:     tailorReq,
		CoordinatorRecommendation: coord,
		CoordinatorModelRouting:   prescreens.RedactSecretsInText(r.CoordinatorModelRouting),
		CoordinatorAckPause:       prescreens.RedactSecretsInText(r.CoordinatorAckPause),
		TierMap:                   config.RedactedTierMap(r.TierMap),
	}
}

// MarshalJSON serializes DiffSkillRoutingJSON with SetEscapeHTML(false),
// guaranteed non-nil slices (`[]`, never `null`), and defense-in-depth secret
// redaction.
func (r DiffSkillRoutingJSON) MarshalJSON() ([]byte, error) {
	type diffSkillRoutingJSONAlias DiffSkillRoutingJSON
	return prescreens.MarshalJSONNoEscape(diffSkillRoutingJSONAlias(r.RedactedCopy()))
}

// ListJSONPayload is the exact JSON payload for `maldrek skills list --json`.
type ListJSONPayload struct {
	OK                      bool              `json:"ok"`
	Count                   int               `json:"count"`
	HarnessesScanned        []string          `json:"harnesses_scanned"`
	OrchestrationMode       string            `json:"orchestration_mode"`
	RequireSpecialistSkills bool              `json:"require_specialist_skills"`
	Warnings                []string          `json:"warnings"`
	Skills                  []DiscoveredSkill `json:"skills"`
}

// MarshalJSON serializes ListJSONPayload with SetEscapeHTML(false), guaranteed
// non-nil slices (`[]`, never `null`), and defense-in-depth secret redaction.
func (p ListJSONPayload) MarshalJSON() ([]byte, error) {
	type listJSONPayloadAlias ListJSONPayload
	outSkills := make([]DiscoveredSkill, len(p.Skills))
	for i, s := range p.Skills {
		outSkills[i] = s.RedactedCopy()
	}
	return prescreens.MarshalJSONNoEscape(listJSONPayloadAlias{
		OK:                      p.OK,
		Count:                   p.Count,
		HarnessesScanned:        prescreens.RedactStringSlice(p.HarnessesScanned),
		OrchestrationMode:       prescreens.RedactSecretsInText(p.OrchestrationMode),
		RequireSpecialistSkills: p.RequireSpecialistSkills,
		Warnings:                prescreens.RedactStringSlice(p.Warnings),
		Skills:                  outSkills,
	})
}

// MatchJSONPayload is the exact JSON payload for `maldrek skills match <query> --json`.
type MatchJSONPayload struct {
	OK                      bool             `json:"ok"`
	Query                   string           `json:"query"`
	Matched                 bool             `json:"matched"`
	Count                   int              `json:"count"`
	Limit                   int              `json:"limit"`
	HarnessesScanned        []string         `json:"harnesses_scanned"`
	OrchestrationMode       string           `json:"orchestration_mode"`
	RequireSpecialistSkills bool             `json:"require_specialist_skills"`
	Warnings                []string         `json:"warnings"`
	Matches                 []SkillMatchJSON `json:"matches"`
}

// MarshalJSON serializes MatchJSONPayload with SetEscapeHTML(false), guaranteed
// non-nil slices (`[]`, never `null`), and defense-in-depth secret redaction.
func (p MatchJSONPayload) MarshalJSON() ([]byte, error) {
	type matchJSONPayloadAlias MatchJSONPayload
	outMatches := make([]SkillMatchJSON, len(p.Matches))
	for i, m := range p.Matches {
		outMatches[i] = m.RedactedCopy()
	}
	return prescreens.MarshalJSONNoEscape(matchJSONPayloadAlias{
		OK:                      p.OK,
		Query:                   prescreens.RedactSecretsInText(p.Query),
		Matched:                 p.Matched,
		Count:                   p.Count,
		Limit:                   p.Limit,
		HarnessesScanned:        prescreens.RedactStringSlice(p.HarnessesScanned),
		OrchestrationMode:       prescreens.RedactSecretsInText(p.OrchestrationMode),
		RequireSpecialistSkills: p.RequireSpecialistSkills,
		Warnings:                prescreens.RedactStringSlice(p.Warnings),
		Matches:                 outMatches,
	})
}

// DiffMatchJSONPayload is the exact JSON payload for `maldrek skills match --from-diff --json`.
type DiffMatchJSONPayload struct {
	OK                        bool                             `json:"ok"`
	Mode                      string                           `json:"mode"`
	BaseRef                   *string                          `json:"base_ref"`
	Limit                     int                              `json:"limit"`
	Files                     []string                         `json:"files"`
	HarnessesScanned          []string                         `json:"harnesses_scanned"`
	Warnings                  []string                         `json:"warnings"`
	Domains                   []DomainSkillMatchJSON           `json:"domains"`
	UnmatchedDomains          []string                         `json:"unmatched_domains"`
	RequireSpecialistSkills   bool                             `json:"require_specialist_skills"`
	PauseRequired             bool                             `json:"pause_required"`
	OrchestrationMode         string                           `json:"orchestration_mode"`
	TailorMissing             string                           `json:"tailor_missing"`
	Storage                   string                           `json:"storage"`
	MinMatchScore             float64                          `json:"min_match_score"`
	TailorRequiredDomains     []TailorRequiredDomain           `json:"tailor_required_domains"`
	CoordinatorRecommendation *CoordinatorRecommendation       `json:"coordinator_recommendation,omitempty"`
	CoordinatorModelRouting   string                           `json:"coordinator_model_routing,omitempty"`
	CoordinatorAckPause       string                           `json:"coordinator_ack_pause,omitempty"`
	TierMap                   map[string]config.HarnessTierMap `json:"tier_map,omitempty"`
}

// MarshalJSON serializes DiffMatchJSONPayload with SetEscapeHTML(false),
// guaranteed non-nil slices (`[]`, never `null`), and defense-in-depth secret
// redaction.
func (p DiffMatchJSONPayload) MarshalJSON() ([]byte, error) {
	type diffMatchJSONPayloadAlias DiffMatchJSONPayload
	domains := make([]DomainSkillMatchJSON, len(p.Domains))
	for i, d := range p.Domains {
		domains[i] = d.RedactedCopy()
	}
	tailorReq := make([]TailorRequiredDomain, len(p.TailorRequiredDomains))
	for i, tr := range p.TailorRequiredDomains {
		tailorReq[i] = tr.RedactedCopy()
	}
	var coord *CoordinatorRecommendation
	if p.CoordinatorRecommendation != nil {
		cp := p.CoordinatorRecommendation.RedactedCopy()
		coord = &cp
	}
	return prescreens.MarshalJSONNoEscape(diffMatchJSONPayloadAlias{
		OK:                        p.OK,
		Mode:                      prescreens.RedactSecretsInText(p.Mode),
		BaseRef:                   prescreens.RedactStringPtr(p.BaseRef),
		Limit:                     p.Limit,
		Files:                     prescreens.RedactStringSlice(p.Files),
		HarnessesScanned:          prescreens.RedactStringSlice(p.HarnessesScanned),
		Warnings:                  prescreens.RedactStringSlice(p.Warnings),
		Domains:                   domains,
		UnmatchedDomains:          prescreens.RedactStringSlice(p.UnmatchedDomains),
		RequireSpecialistSkills:   p.RequireSpecialistSkills,
		PauseRequired:             p.PauseRequired,
		OrchestrationMode:         prescreens.RedactSecretsInText(p.OrchestrationMode),
		TailorMissing:             prescreens.RedactSecretsInText(p.TailorMissing),
		Storage:                   prescreens.RedactSecretsInText(p.Storage),
		MinMatchScore:             p.MinMatchScore,
		TailorRequiredDomains:     tailorReq,
		CoordinatorRecommendation: coord,
		CoordinatorModelRouting:   prescreens.RedactSecretsInText(p.CoordinatorModelRouting),
		CoordinatorAckPause:       prescreens.RedactSecretsInText(p.CoordinatorAckPause),
		TierMap:                   config.RedactedTierMap(p.TierMap),
	})
}

func nonNilStrings(s []string) []string {
	if len(s) == 0 {
		return []string{}
	}
	return slices.Clone(s)
}

func redactRoutingText(s string) string {
	if s == "" {
		return ""
	}
	return prescreens.SanitizeSubprocessErrorText(s)
}

func redactRoutingStrings(items []string) []string {
	if len(items) == 0 {
		return []string{}
	}
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = redactRoutingText(item)
	}
	return out
}

func serializeMatches(matches []SkillMatch) []SkillMatchJSON {
	out := make([]SkillMatchJSON, 0, len(matches))
	for i, m := range matches {
		out = append(out, SkillMatchJSON{
			Rank:                 i + 1,
			Score:                m.Score,
			MatchedTokens:        nonNilStrings(m.MatchedTokens),
			Name:                 redactRoutingText(m.Skill.Name),
			DirName:              redactRoutingText(m.Skill.DirName),
			Category:             cloneStringPtr(m.Skill.Category),
			Description:          redactRoutingText(m.Skill.Description),
			Path:                 redactRoutingText(m.Skill.Path),
			Harnesses:            nonNilStrings(m.Skill.Harnesses),
			RecommendedModelTier: redactRoutingText(m.Skill.RecommendedModelTier),
			RecommendedEffort:    redactRoutingText(m.Skill.RecommendedEffort),
		})
	}
	return out
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// ToListJSONPayload builds the exact `maldrek skills list --json` payload.
func (inv *SkillsInventory) ToListJSONPayload() ListJSONPayload {
	skillsOut := make([]DiscoveredSkill, 0, len(inv.Skills))
	for _, s := range inv.Skills {
		skillsOut = append(skillsOut, DiscoveredSkill{
			Name:                 redactRoutingText(s.Name),
			DirName:              redactRoutingText(s.DirName),
			Category:             cloneStringPtr(s.Category),
			Description:          redactRoutingText(s.Description),
			Path:                 redactRoutingText(s.Path),
			Harnesses:            nonNilStrings(s.Harnesses),
			Managed:              s.Managed,
			RecommendedModelTier: redactRoutingText(s.RecommendedModelTier),
			RecommendedEffort:    redactRoutingText(s.RecommendedEffort),
		})
	}
	mode := inv.OrchestrationMode
	if mode == "" {
		mode = "auto"
	}
	return ListJSONPayload{
		OK:                      true,
		Count:                   len(skillsOut),
		HarnessesScanned:        nonNilStrings(inv.HarnessesScanned),
		OrchestrationMode:       mode,
		RequireSpecialistSkills: inv.RequireSpecialistSkills,
		Warnings:                redactRoutingStrings(inv.Warnings),
		Skills:                  skillsOut,
	}
}

// ToMatchJSONPayload builds the exact `maldrek skills match <query> --json` payload.
func (inv *SkillsInventory) ToMatchJSONPayload(query string, limit int, matches []SkillMatch) MatchJSONPayload {
	serialized := serializeMatches(matches)
	mode := inv.OrchestrationMode
	if mode == "" {
		mode = "auto"
	}
	return MatchJSONPayload{
		OK:                      true,
		Query:                   query,
		Matched:                 len(serialized) > 0,
		Count:                   len(serialized),
		Limit:                   limit,
		HarnessesScanned:        nonNilStrings(inv.HarnessesScanned),
		OrchestrationMode:       mode,
		RequireSpecialistSkills: inv.RequireSpecialistSkills,
		Warnings:                redactRoutingStrings(inv.Warnings),
		Matches:                 serialized,
	}
}

func cloneTailoredBinding(b *TailoredSkillBinding) *TailoredSkillBinding {
	if b == nil {
		return nil
	}
	cp := *b
	cp.Name = redactRoutingText(cp.Name)
	cp.Path = redactRoutingText(cp.Path)
	return &cp
}

func cloneTailorRequiredDomains(items []TailorRequiredDomain) []TailorRequiredDomain {
	if len(items) == 0 {
		return []TailorRequiredDomain{}
	}
	out := make([]TailorRequiredDomain, len(items))
	for i, item := range items {
		cp := item
		cp.TargetPath = redactRoutingText(cp.TargetPath)
		cp.ExistingPath = redactRoutingText(cp.ExistingPath)
		cp.WeakMatchName = redactRoutingText(cp.WeakMatchName)
		cp.BriefCommand = redactRoutingText(cp.BriefCommand)
		if len(item.ValidationErrors) > 0 {
			redactedErrs := make([]string, len(item.ValidationErrors))
			for j, e := range item.ValidationErrors {
				redactedErrs[j] = redactRoutingText(e)
			}
			cp.ValidationErrors = redactedErrs
		} else {
			cp.ValidationErrors = nil
		}
		out[i] = cp
	}
	return out
}

// ToRoutingJSON builds the exact routing payload embedded by sweep-prep and --from-diff.
func (r DiffSkillRouting) ToRoutingJSON() DiffSkillRoutingJSON {
	domainsOut := make([]DomainSkillMatchJSON, 0, len(r.Domains))
	for _, d := range r.Domains {
		domainsOut = append(domainsOut, domainSkillMatchToJSON(d))
	}
	mode := r.OrchestrationMode
	if mode == "" {
		mode = "auto"
	}
	tailorMissing := r.TailorMissing
	if tailorMissing == "" {
		tailorMissing = config.DefaultSpecialistsTailorMissing
	}
	storage := r.Storage
	if storage == "" {
		storage = config.DefaultSpecialistsStorage
	}
	var coord *CoordinatorRecommendation
	if r.CoordinatorRecommendation != nil {
		cp := r.CoordinatorRecommendation.RedactedCopy()
		coord = &cp
	}
	return DiffSkillRoutingJSON{
		Domains:                   domainsOut,
		UnmatchedDomains:          nonNilStrings(r.UnmatchedDomains),
		RequireSpecialistSkills:   r.RequireSpecialistSkills,
		PauseRequired:             r.PauseRequired,
		OrchestrationMode:         mode,
		TailorMissing:             tailorMissing,
		Storage:                   storage,
		MinMatchScore:             r.MinMatchScore,
		TailorRequiredDomains:     cloneTailorRequiredDomains(r.TailorRequiredDomains),
		CoordinatorRecommendation: coord,
		CoordinatorModelRouting:   redactRoutingText(r.CoordinatorModelRouting),
		CoordinatorAckPause:       redactRoutingText(r.CoordinatorAckPause),
		TierMap:                   config.RedactedTierMap(r.TierMap),
	}
}

func domainSkillMatchToJSON(d DomainSkillMatch) DomainSkillMatchJSON {
	return DomainSkillMatchJSON{
		Domain:               d.Domain,
		Query:                d.Query,
		Files:                redactRoutingStrings(d.Files),
		Matched:              d.Matched,
		Matches:              serializeMatches(d.Matches),
		Source:               d.Source,
		TailoredSkill:        cloneTailoredBinding(d.TailoredSkill),
		TailorReason:         d.TailorReason,
		Role:                 d.Role,
		WriteAuthority:       d.WriteAuthority,
		RecommendedModelTier: d.RecommendedModelTier,
		RecommendedEffort:    d.RecommendedEffort,
		RecommendationSource: d.RecommendationSource,
		TierMapModels:        redactTierMapModels(d.TierMapModels),
	}
}

// ToDiffMatchJSONPayload builds the exact `maldrek skills match --from-diff --json` payload.
func ToDiffMatchJSONPayload(
	limit int,
	files []string,
	routing DiffSkillRouting,
	inventory *SkillsInventory,
) DiffMatchJSONPayload {
	rj := routing.ToRoutingJSON()
	var harnessesScanned, warnings []string
	if inventory != nil {
		harnessesScanned = nonNilStrings(inventory.HarnessesScanned)
		warnings = redactRoutingStrings(inventory.Warnings)
	} else {
		harnessesScanned = []string{}
		warnings = []string{}
	}
	return DiffMatchJSONPayload{
		OK:                        true,
		Mode:                      "from-diff",
		BaseRef:                   cloneStringPtr(routing.BaseRef),
		Limit:                     limit,
		Files:                     redactRoutingStrings(files),
		HarnessesScanned:          harnessesScanned,
		Warnings:                  warnings,
		Domains:                   rj.Domains,
		UnmatchedDomains:          rj.UnmatchedDomains,
		RequireSpecialistSkills:   rj.RequireSpecialistSkills,
		PauseRequired:             rj.PauseRequired,
		OrchestrationMode:         rj.OrchestrationMode,
		TailorMissing:             rj.TailorMissing,
		Storage:                   rj.Storage,
		MinMatchScore:             rj.MinMatchScore,
		TailorRequiredDomains:     rj.TailorRequiredDomains,
		CoordinatorRecommendation: rj.CoordinatorRecommendation,
		CoordinatorModelRouting:   rj.CoordinatorModelRouting,
		CoordinatorAckPause:       rj.CoordinatorAckPause,
		TierMap:                   rj.TierMap,
	}
}

// splitFrontmatterLines mirrors Python's str.splitlines() for CRLF, LF, and CR
// line endings without adding a trailing empty element after a final newline.
func splitFrontmatterLines(text string) []string {
	if text == "" {
		return nil
	}
	norm := text
	if strings.IndexByte(norm, '\r') >= 0 {
		norm = strings.ReplaceAll(norm, "\r\n", "\n")
		if strings.IndexByte(norm, '\r') >= 0 {
			norm = strings.ReplaceAll(norm, "\r", "\n")
		}
	}
	norm = strings.TrimSuffix(norm, "\n")
	return strings.Split(norm, "\n")
}

// splitYAMLFrontmatterBlock splits a Markdown document on its opening and
// closing `---` delimiter lines (after BOM stripping and LF normalization),
// returning the raw LF-normalized frontmatter text and the verbatim remainder
// starting at the closing `---` delimiter line.
func splitYAMLFrontmatterBlock(text string) (hasBOM bool, lineEnding, openDelim, fmBody, restAfterFM string, ok bool) {
	hasBOM = strings.HasPrefix(text, "\ufeff")
	cleaned := strings.TrimPrefix(text, "\ufeff")
	lineEnding = "\n"
	if strings.Contains(cleaned, "\r\n") {
		lineEnding = "\r\n"
	}
	norm := cleaned
	if strings.IndexByte(norm, '\r') >= 0 {
		norm = strings.ReplaceAll(norm, "\r\n", "\n")
		if strings.IndexByte(norm, '\r') >= 0 {
			norm = strings.ReplaceAll(norm, "\r", "\n")
		}
	}

	firstNL := strings.IndexByte(norm, '\n')
	if firstNL < 0 {
		return false, "", "", "", "", false
	}
	openDelim = norm[:firstNL]
	if strings.TrimRight(openDelim, " \t") != "---" {
		return false, "", "", "", "", false
	}

	rest := norm[firstNL+1:]
	for pos := 0; pos <= len(rest); {
		var line string
		var nextPos int
		if nl := strings.IndexByte(rest[pos:], '\n'); nl >= 0 {
			line = rest[pos : pos+nl]
			nextPos = pos + nl + 1
		} else {
			line = rest[pos:]
			nextPos = len(rest) + 1
		}
		if strings.TrimRight(line, " \t") == "---" {
			return hasBOM, lineEnding, openDelim, rest[:pos], rest[pos:], true
		}
		if nextPos > len(rest) {
			break
		}
		pos = nextPos
	}
	return false, "", "", "", "", false
}

// ParseFrontmatter parses YAML frontmatter (`---\n...\n---`) via go.yaml.in/yaml/v4
// without expanding YAML aliases. Returns nil if frontmatter is missing, unclosed,
// or malformed, and a non-nil map[string]string when valid.
func ParseFrontmatter(text string) map[string]string {
	_, _, _, fmBody, _, ok := splitYAMLFrontmatterBlock(text)
	if !ok {
		return nil
	}
	if strings.TrimSpace(fmBody) == "" {
		return make(map[string]string)
	}

	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(fmBody), &doc); err != nil {
		return nil
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return make(map[string]string)
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil
	}

	data := make(map[string]string, len(root.Content)/2)
	for i := 0; i+1 < len(root.Content); i += 2 {
		kNode, vNode := root.Content[i], root.Content[i+1]
		if kNode.Kind != yaml.ScalarNode || kNode.Tag == "!!null" || strings.TrimSpace(kNode.Value) == "" {
			return nil
		}
		key := kNode.Value
		if vNode.Kind != yaml.ScalarNode {
			// Non-scalar values (sequences, nested maps, or aliases) are never expanded.
			data[key] = ""
			continue
		}
		if vNode.Tag == "!!null" {
			data[key] = ""
			continue
		}
		val := vNode.Value
		if vNode.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
			val = strings.TrimRight(val, "\n")
		}
		data[key] = val
	}
	return data
}

// IsTruncatedUTF8Tail reports whether tail (1..3 bytes) is a valid incomplete
// leading UTF-8 sequence per RFC 3629.
func IsTruncatedUTF8Tail(tail []byte) bool {
	n := len(tail)
	if n < 1 || n > 3 {
		return false
	}
	lead := tail[0]
	var expected int
	switch {
	case lead >= 0xC2 && lead <= 0xDF:
		expected = 2
	case lead >= 0xE0 && lead <= 0xEF:
		expected = 3
	case lead >= 0xF0 && lead <= 0xF4:
		expected = 4
	default:
		return false
	}
	if n >= expected {
		return false
	}
	for _, b := range tail[1:] {
		if b < 0x80 || b > 0xBF {
			return false
		}
	}
	if n >= 2 {
		b1 := tail[1]
		if lead == 0xE0 && b1 < 0xA0 {
			return false
		}
		if lead == 0xED && b1 > 0x9F {
			return false
		}
		if lead == 0xF0 && b1 < 0x90 {
			return false
		}
		if lead == 0xF4 && b1 > 0x8F {
			return false
		}
	}
	return true
}

func firstInvalidUTF8Index(data []byte) int {
	for i := 0; i < len(data); {
		if data[i] < utf8.RuneSelf {
			i++
			continue
		}
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size == 1 {
			return i
		}
		i += size
	}
	return -1
}

func decodeBoundedSkillUTF8(skillMD string, raw []byte) (string, string) {
	truncated := len(raw) > MaxSkillReadBytes
	data := raw
	if truncated {
		data = raw[:MaxSkillReadBytes]
	}
	if utf8.Valid(data) {
		return string(data), ""
	}
	if truncated {
		badIdx := firstInvalidUTF8Index(data)
		if badIdx >= 0 && len(data)-badIdx <= 3 && IsTruncatedUTF8Tail(data[badIdx:]) {
			return string(data[:badIdx]), ""
		}
	}
	return "", fmt.Sprintf("%s: invalid UTF-8", skillMD)
}

func normalizeSelectedHarnesses(selected []string) ([]string, error) {
	canonical := harnesses.CanonicalIDs()
	requested := make(map[string]bool, len(selected))
	for _, raw := range selected {
		cleaned := strings.ToLower(strings.TrimSpace(raw))
		if cleaned == "" {
			return nil, newSkillsError("harness ID must be non-empty")
		}
		canon, err := config.ValidateCLIHarnessID(raw)
		if err != nil {
			return nil, wrapSkillsError(err, "%s", err.Error())
		}
		requested[canon] = true
	}
	if len(requested) == 0 {
		return nil, newSkillsError("at least one harness must be specified")
	}
	out := make([]string, 0, len(requested))
	for _, id := range canonical {
		if requested[id] {
			out = append(out, id)
		}
	}
	return out, nil
}

func canonicalPathKey(p string) string {
	clean := filepath.Clean(p)
	if runtime.GOOS == "windows" {
		return strings.ToLower(clean)
	}
	return clean
}

// DiscoverOptions configures DiscoverSkills.
// A nil Harnesses slice selects config harnesses (if RepoRoot is set) or all 19 harnesses;
// a non-nil empty Harnesses slice returns a validation error.
type DiscoverOptions struct {
	RepoRoot       string
	Harnesses      []string
	HomeDir        string
	IncludeManaged bool
	Env            map[string]string
	Platform       string
}

type skillAccumulator struct {
	name                 string
	description          string
	dirName              string
	category             *string
	path                 string
	harnesses            map[string]bool
	managed              bool
	recommendedModelTier string
	recommendedEffort    string
}

// DiscoverSkills discovers installed specialist skills across configured coding harnesses.
func DiscoverSkills(ctx context.Context, opts DiscoverOptions) (*SkillsInventory, error) {
	return discoverSkillsWithConfig(ctx, opts, nil)
}

func resolveSkillsRepoDir(repoRoot string, defaultDot bool, env map[string]string, platform string) (string, error) {
	rawRepo := repoRoot
	if defaultDot {
		rawRepo = strings.TrimSpace(repoRoot)
		if rawRepo == "" {
			rawRepo = "."
		}
	}
	expanded, err := config.ExpandUserWithEnv(rawRepo, env, platform)
	if err != nil {
		return "", wrapSkillsError(
			err,
			"unable to resolve repository directory %s: %s",
			prescreens.RedactSecretsInText(rawRepo),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	resolved, err := fsutil.ResolveExistingPrefix(expanded)
	if err != nil {
		return "", wrapSkillsError(
			err,
			"unable to resolve repository directory %s: %s",
			prescreens.RedactSecretsInText(rawRepo),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	info, statErr := os.Stat(resolved)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return "", newSkillsError("repository directory does not exist: %s", prescreens.RedactSecretsInText(rawRepo))
		}
		return "", wrapSkillsError(
			statErr,
			"unable to inspect repository directory %s: %s",
			prescreens.RedactSecretsInText(rawRepo),
			prescreens.RedactSecretsInText(statErr.Error()),
		)
	}
	if !info.IsDir() {
		return "", newSkillsError("repository path is not a directory: %s", prescreens.RedactSecretsInText(resolved))
	}
	return resolved, nil
}

func resolveSkillsHomeDir(homeDir string, env map[string]string, platform string) (string, error) {
	if homeDir == "" {
		return "", nil
	}
	expanded, err := config.ExpandUserWithEnv(homeDir, env, platform)
	if err != nil {
		return "", wrapSkillsError(
			err,
			"unable to resolve home directory %s: %s",
			prescreens.RedactSecretsInText(homeDir),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	resolved, err := fsutil.ResolveExistingPrefix(expanded)
	if err != nil {
		return "", wrapSkillsError(
			err,
			"unable to resolve home directory %s: %s",
			prescreens.RedactSecretsInText(homeDir),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	return resolved, nil
}

func resolveSkillsRepoAndHomeDirs(repoRoot, homeDir string, defaultDot bool, env map[string]string, platform string) (string, string, error) {
	root, err := resolveSkillsRepoDir(repoRoot, defaultDot, env, platform)
	if err != nil {
		return "", "", err
	}
	resolvedHome, err := resolveSkillsHomeDir(homeDir, env, platform)
	if err != nil {
		return "", "", err
	}
	return root, resolvedHome, nil
}

// IsReservedManagedSkillName reports whether name matches a reserved Maldrek
// or legacy StewardKit bundled workflow skill prefix ("maldrek-" or "steward-"),
// excluding tailored specialist names ("maldrek-tailored-*").
func IsReservedManagedSkillName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" || strings.HasPrefix(lower, "maldrek-tailored-") {
		return false
	}
	return strings.HasPrefix(lower, "maldrek-") || strings.HasPrefix(lower, "steward-")
}

func discoverSkillsWithConfig(
	ctx context.Context,
	opts DiscoverOptions,
	preResolvedCfg *config.Config,
) (*SkillsInventory, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	requireSpecialistSkills := false
	orchestrationMode := "auto"
	specCfg := config.DefaultSpecialistsConfig()
	hasSpecialistsCfg := false
	repoMode := ""
	var cfgHarnesses []string
	var cfgWarnings []string
	var resolvedCfg *config.Config

	applyCfg := func(c *config.Config) {
		if c == nil {
			return
		}
		resolvedCfg = c
		requireSpecialistSkills = c.RequireSpecialistSkills
		orchestrationMode = c.OrchestrationMode
		cfgHarnesses = c.Harnesses
		cfgWarnings = slices.Clone(c.ConfigWarnings)
		specCfg = c.Specialists
		if specCfg.TailorMissing == "" {
			specCfg.TailorMissing = config.DefaultSpecialistsTailorMissing
		}
		if c.Mode != config.ModeProject || specCfg.Storage == "" {
			specCfg.Storage = config.DefaultSpecialistsStorage
		}
		if specCfg.RepoDir == "" {
			specCfg.RepoDir = config.DefaultSpecialistsRepoDir
		}
		repoMode = c.Mode
		hasSpecialistsCfg = true
	}

	resolvedHome, err := resolveSkillsHomeDir(opts.HomeDir, opts.Env, opts.Platform)
	if err != nil {
		return nil, err
	}

	if preResolvedCfg != nil {
		applyCfg(preResolvedCfg)
	} else if opts.RepoRoot != "" {
		resolvedRepo, rerr := resolveSkillsRepoDir(opts.RepoRoot, false, opts.Env, opts.Platform)
		if rerr != nil {
			return nil, rerr
		}
		resolved, err := config.ResolveWithSources(ctx, resolvedRepo, config.LoadOptions{
			HomeDir:  resolvedHome,
			Env:      opts.Env,
			Platform: opts.Platform,
		})
		if err != nil {
			return nil, err
		}
		applyCfg(resolved.Config)
	}
	if repoMode == config.ModeExcluded {
		return nil, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}

	canonicalIDs := harnesses.CanonicalIDs()
	var harnessesScanned []string
	switch {
	case opts.Harnesses != nil:
		var err error
		harnessesScanned, err = normalizeSelectedHarnesses(opts.Harnesses)
		if err != nil {
			return nil, err
		}
	case cfgHarnesses != nil:
		allowed := make(map[string]bool, len(cfgHarnesses))
		for _, h := range cfgHarnesses {
			allowed[h] = true
		}
		harnessesScanned = make([]string, 0, len(allowed))
		for _, id := range canonicalIDs {
			if allowed[id] {
				harnessesScanned = append(harnessesScanned, id)
			}
		}
	default:
		harnessesScanned = canonicalIDs
	}

	managedSet := make(map[string]bool, len(installer.ManagedSkillNames))
	for _, name := range installer.ManagedSkillNames {
		managedSet[name] = true
	}

	warnings := []string{}
	seenWarnings := make(map[string]bool)
	warn := func(msg string) {
		if !seenWarnings[msg] {
			seenWarnings[msg] = true
			warnings = append(warnings, msg)
		}
	}
	for _, cw := range cfgWarnings {
		if cw != "" {
			warn(cw)
		}
	}

	byCanonical := make(map[string]*skillAccumulator)

	validateDirEntry := func(entry string) bool {
		isLink, linkErr := fsutil.IsSymlinkOrJunction(entry)
		if linkErr != nil {
			warn(fmt.Sprintf("%s: unable to inspect entry (%v)", entry, linkErr))
			return false
		}
		if isLink {
			if _, resErr := filepath.EvalSymlinks(entry); resErr != nil {
				if errors.Is(resErr, os.ErrNotExist) {
					warn(fmt.Sprintf("%s: skipping broken symlink", entry))
				} else {
					warn(fmt.Sprintf("%s: skipping cyclic or unreadable symlink (%v)", entry, resErr))
				}
				return false
			}
			info, statErr := os.Stat(entry)
			if statErr != nil {
				if errors.Is(statErr, os.ErrNotExist) {
					warn(fmt.Sprintf("%s: skipping broken symlink", entry))
				} else {
					warn(fmt.Sprintf("%s: unable to inspect symlink target (%v)", entry, statErr))
				}
				return false
			}
			return info.IsDir()
		}
		info, statErr := os.Stat(entry)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				return false
			}
			warn(fmt.Sprintf("%s: unable to inspect directory (%v)", entry, statErr))
			return false
		}
		return info.IsDir()
	}

	probeSkillMD := func(parent string) string {
		candidate := filepath.Join(parent, "SKILL.md")
		_, err := os.Lstat(candidate)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || isNotDirErr(err) {
				return ""
			}
			warn(fmt.Sprintf("%s: unable to inspect file (%v)", candidate, err))
			return ""
		}
		return candidate
	}

	floorCfg := resolvedCfg
	if resolvedCfg != nil && len(opts.Harnesses) > 0 {
		floorCfg = effectiveFloorConfigForHarnesses(resolvedCfg, nil, harnessesScanned)
	}
	inspectSkillMD := func(skillMD, dirName string, category *string, harnessID string) {
		canonical, resErr := filepath.EvalSymlinks(skillMD)
		if resErr != nil {
			if errors.Is(resErr, os.ErrNotExist) {
				warn(fmt.Sprintf("%s: skipping broken symlink", skillMD))
			} else {
				warn(fmt.Sprintf("%s: skipping cyclic or unreadable symlink (%v)", skillMD, resErr))
			}
			return
		}
		_, statErr := os.Stat(canonical)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				warn(fmt.Sprintf("%s: skipping broken symlink", skillMD))
			} else {
				warn(fmt.Sprintf("%s: unable to inspect file (%v)", skillMD, statErr))
			}
			return
		}

		key := canonicalPathKey(canonical)
		if existing, ok := byCanonical[key]; ok {
			existing.harnesses[harnessID] = true
			if existing.category == nil && category != nil {
				existing.category = cloneStringPtr(category)
			}
			return
		}

		text, readWarn := ReadSkillTextBounded(canonical)
		if readWarn != "" {
			warn(readWarn)
			return
		}

		fm := ParseFrontmatter(text)
		var name, description, recTier, recEffort string
		if fm == nil {
			warn(fmt.Sprintf(
				"%s: missing or malformed YAML frontmatter; falling back to directory name %s",
				canonical,
				prescreens.PythonReprString(dirName),
			))
			name = dirName
			description = ""
		} else {
			rawName := strings.TrimSpace(fm["name"])
			if rawName != "" {
				name = rawName
			} else {
				name = dirName
			}
			description = strings.TrimSpace(fm["description"])
			floorDomain := strings.TrimSpace(fm["domain"])
			if floorDomain == "" {
				lowerName := strings.ToLower(name)
				cand := strings.TrimPrefix(lowerName, "maldrek-tailored-")
				if cand == lowerName {
					cand = strings.TrimPrefix(lowerName, "stewardkit-tailored-")
				}
				if IsCanonicalDomain(cand) {
					floorDomain = cand
				} else if dirCand := strings.ToLower(strings.TrimSpace(dirName)); IsCanonicalDomain(dirCand) {
					floorDomain = dirCand
				}
			}
			floor := ResolveEffectiveDomainFloor(floorDomain, "", floorCfg)
			minTier, minEffort := floor.EffectiveMinTier, floor.EffectiveMinEffort
			floorEnf := floor.EnforcementMode
			if rawTier := fm["recommended_model_tier"]; config.IsValidModelTier(rawTier) && (floorEnf != "enforce" || config.ModelTierMeetsFloor(rawTier, minTier)) {
				recTier = rawTier
			}
			if rawEffort := fm["recommended_effort"]; config.IsValidEffortLevel(rawEffort) && (floorEnf != "enforce" || config.EffortMeetsFloor(rawEffort, minEffort)) {
				recEffort = rawEffort
			}
		}

		isManaged := managedSet[dirName] || managedSet[name] || IsReservedManagedSkillName(dirName) || IsReservedManagedSkillName(name)
		if isManaged && !opts.IncludeManaged {
			return
		}

		byCanonical[key] = &skillAccumulator{
			name:                 name,
			description:          description,
			dirName:              dirName,
			category:             cloneStringPtr(category),
			path:                 canonical,
			harnesses:            map[string]bool{harnessID: true},
			managed:              isManaged,
			recommendedModelTier: recTier,
			recommendedEffort:    recEffort,
		}
	}

	resolveOpts := config.ResolveOptions{
		HomeDir:  resolvedHome,
		Env:      opts.Env,
		Platform: opts.Platform,
	}

	for _, harnessID := range harnessesScanned {
		paths, err := harnesses.ResolvePaths(harnessID, resolveOpts)
		if err != nil {
			warn(fmt.Sprintf("%s: unable to resolve harness paths (%v)", harnessID, err))
			continue
		}
		for _, sdir := range paths.SpecialistSkillDirs {
			sdirIsLink, linkErr := fsutil.IsSymlinkOrJunction(sdir)
			if linkErr != nil {
				warn(fmt.Sprintf("%s: unable to inspect skills directory (%v)", sdir, linkErr))
				continue
			}
			if sdirIsLink {
				if _, resErr := filepath.EvalSymlinks(sdir); resErr != nil {
					if errors.Is(resErr, os.ErrNotExist) {
						warn(fmt.Sprintf("%s: skipping broken symlink", sdir))
					} else {
						warn(fmt.Sprintf("%s: skipping cyclic or unreadable symlink (%v)", sdir, resErr))
					}
					continue
				}
				if _, statErr := os.Stat(sdir); statErr != nil {
					if errors.Is(statErr, os.ErrNotExist) {
						warn(fmt.Sprintf("%s: skipping broken symlink", sdir))
					} else {
						warn(fmt.Sprintf("%s: unable to inspect skills directory (%v)", sdir, statErr))
					}
					continue
				}
			}

			sdirInfo, statErr := os.Stat(sdir)
			if statErr != nil {
				if errors.Is(statErr, os.ErrNotExist) {
					continue
				}
				warn(fmt.Sprintf("%s: unable to list skills directory (%v)", sdir, statErr))
				continue
			}
			if !sdirInfo.IsDir() {
				continue
			}

			children, readErr := os.ReadDir(sdir)
			if readErr != nil {
				warn(fmt.Sprintf("%s: unable to list skills directory (%v)", sdir, readErr))
				continue
			}

			for _, child := range children {
				childName := child.Name()
				if strings.HasPrefix(childName, ".") {
					continue
				}
				if !opts.IncludeManaged && (managedSet[childName] || IsReservedManagedSkillName(childName)) {
					continue
				}
				childPath := filepath.Join(sdir, childName)
				if !validateDirEntry(childPath) {
					continue
				}

				if flatMD := probeSkillMD(childPath); flatMD != "" {
					inspectSkillMD(flatMD, childName, nil, harnessID)
					continue
				}

				// 2-level category layout (e.g. Hermes / categorized skills dirs).
				grandchildren, gcErr := os.ReadDir(childPath)
				if gcErr != nil {
					warn(fmt.Sprintf("%s: unable to list category directory (%v)", childPath, gcErr))
					continue
				}
				for _, gc := range grandchildren {
					gcName := gc.Name()
					if strings.HasPrefix(gcName, ".") {
						continue
					}
					if !opts.IncludeManaged && (managedSet[gcName] || IsReservedManagedSkillName(gcName)) {
						continue
					}
					gcPath := filepath.Join(childPath, gcName)
					if !validateDirEntry(gcPath) {
						continue
					}
					if nestedMD := probeSkillMD(gcPath); nestedMD != "" {
						cat := childName
						inspectSkillMD(nestedMD, gcName, &cat, harnessID)
					}
				}
			}
		}
	}

	discovered := make([]DiscoveredSkill, 0, len(byCanonical))
	for _, acc := range byCanonical {
		hList := make([]string, 0, len(acc.harnesses))
		for _, id := range canonicalIDs {
			if acc.harnesses[id] {
				hList = append(hList, id)
			}
		}
		discovered = append(discovered, DiscoveredSkill{
			Name:                 acc.name,
			DirName:              acc.dirName,
			Category:             acc.category,
			Description:          acc.description,
			Path:                 acc.path,
			Harnesses:            hList,
			Managed:              acc.managed,
			RecommendedModelTier: acc.recommendedModelTier,
			RecommendedEffort:    acc.recommendedEffort,
		})
	}

	sort.Slice(discovered, func(i, j int) bool {
		ni, nj := strings.ToLower(discovered[i].Name), strings.ToLower(discovered[j].Name)
		if ni != nj {
			return ni < nj
		}
		di, dj := strings.ToLower(discovered[i].DirName), strings.ToLower(discovered[j].DirName)
		if di != dj {
			return di < dj
		}
		return discovered[i].Path < discovered[j].Path
	})

	return &SkillsInventory{
		Skills:                  discovered,
		HarnessesScanned:        nonNilStrings(harnessesScanned),
		RequireSpecialistSkills: requireSpecialistSkills,
		Warnings:                warnings,
		OrchestrationMode:       orchestrationMode,
		HasSpecialistsConfig:    hasSpecialistsCfg,
		TailorMissing:           specCfg.TailorMissing,
		Storage:                 specCfg.Storage,
		RepoDir:                 specCfg.RepoDir,
		MinMatchScore:           specCfg.MinMatchScore,
		TTLDays:                 specCfg.TTLDays,
		InstalledStaleDays:      specCfg.InstalledStaleDays,
		RepoMode:                repoMode,
	}, nil
}

func isNotDirErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not a directory") || strings.Contains(msg, "cannot find the path")
}

func tokenize(text string) []string {
	if text == "" {
		return nil
	}
	lower := strings.ToLower(text)
	rawMatches := tokenRE.FindAllString(lower, -1)
	if len(rawMatches) == 0 {
		return nil
	}
	out := make([]string, 0, len(rawMatches))
	seen := make(map[string]bool, len(rawMatches))
	for _, raw := range rawMatches {
		cleaned := strings.TrimRight(raw, "._-")
		if cleaned == "" {
			continue
		}
		if !seen[cleaned] {
			seen[cleaned] = true
			out = append(out, cleaned)
		}
		parts := compoundSplitRE.Split(cleaned, -1)
		nonEmpty := 0
		for _, p := range parts {
			if p != "" {
				nonEmpty++
			}
		}
		if nonEmpty > 1 {
			for _, p := range parts {
				if p != "" && !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		}
	}
	return out
}

func normalizePhrase(text string) string {
	return strings.TrimSpace(normSepRE.ReplaceAllString(strings.ToLower(text), " "))
}

func isPhraseByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '#'
}

type phraseMatcher struct {
	phrase               string
	requireRightBoundary bool
	valid                bool
}

func preparePhraseMatcher(normQuery string) phraseMatcher {
	if len(normQuery) < 3 {
		return phraseMatcher{}
	}
	words := strings.Fields(normQuery)
	if len(words) == 0 {
		return phraseMatcher{}
	}
	return phraseMatcher{
		phrase:               normQuery,
		requireRightBoundary: len(words[len(words)-1]) < 4,
		valid:                true,
	}
}

func (pm phraseMatcher) matches(target string) bool {
	if !pm.valid || target == "" || len(target) < len(pm.phrase) {
		return false
	}
	pos := 0
	for pos <= len(target)-len(pm.phrase) {
		off := strings.Index(target[pos:], pm.phrase)
		if off < 0 {
			return false
		}
		start := pos + off
		end := start + len(pm.phrase)
		leftOK := start == 0 || !isPhraseByte(target[start-1])
		rightOK := !pm.requireRightBoundary || end == len(target) || !isPhraseByte(target[end])
		if leftOK && rightOK {
			return true
		}
		pos = start + 1
	}
	return false
}

func hasPrefixMatch(tok string, candidates []string) bool {
	if len(tok) < 4 {
		return false
	}
	for _, cand := range candidates {
		if strings.HasPrefix(cand, tok) || strings.HasPrefix(tok, cand) {
			return true
		}
	}
	return false
}

func toTokenSet(tokens []string) map[string]bool {
	if len(tokens) == 0 {
		return nil
	}
	set := make(map[string]bool, len(tokens))
	for _, t := range tokens {
		set[t] = true
	}
	return set
}

// MatchSkills deterministically ranks skills in inventory matching query.
func MatchSkills(query string, inventory *SkillsInventory, limit int) ([]SkillMatch, error) {
	if strings.TrimSpace(query) == "" {
		return nil, newSkillsError("query must be non-empty")
	}
	if limit < 1 {
		return nil, newSkillsError("limit must be >= 1")
	}
	if inventory == nil || len(inventory.Skills) == 0 {
		return []SkillMatch{}, nil
	}

	rawTokens := tokenize(query)
	if len(rawTokens) == 0 {
		return []SkillMatch{}, nil
	}

	filtered := make([]string, 0, len(rawTokens))
	for _, tok := range rawTokens {
		if !stopwords[tok] {
			filtered = append(filtered, tok)
		}
	}
	queryTokens := filtered
	if len(queryTokens) == 0 {
		queryTokens = rawTokens
	}

	normQuery := normalizePhrase(query)
	pm := preparePhraseMatcher(normQuery)

	indexed := inventory.ensureIndex()
	matches := make([]SkillMatch, 0)
	totalQueryTokens := float64(len(queryTokens))

	for i := range indexed {
		entry := &indexed[i]

		rawScore := 0.0
		matched := make([]string, 0, len(queryTokens))
		for _, tok := range queryTokens {
			tokScore := 0.0
			if entry.nameDirSet[tok] {
				tokScore += 6.0
			} else if hasPrefixMatch(tok, entry.nameDirLong) {
				tokScore += 4.0
			}

			if entry.categorySet[tok] {
				tokScore += 4.0
			}

			if entry.descSet[tok] {
				tokScore += 3.0
			} else if hasPrefixMatch(tok, entry.descLong) {
				tokScore += 1.5
			}

			if tokScore > 0.0 {
				matched = append(matched, tok)
				rawScore += tokScore
			}
		}

		if len(matched) == 0 {
			continue
		}

		if pm.valid {
			if pm.matches(entry.normName) || pm.matches(entry.normDir) {
				rawScore += 20.0
			} else if pm.matches(entry.normDesc) {
				rawScore += 10.0
			}
		}

		if rawScore <= 0.0 {
			continue
		}

		coverage := 0.5 + 0.5*(float64(len(matched))/totalQueryTokens)
		score := math.RoundToEven(rawScore*coverage*100) / 100
		if score <= 0.0 {
			continue
		}

		matches = append(matches, SkillMatch{
			Skill:         entry.skill,
			Score:         score,
			MatchedTokens: matched,
		})
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Score != matches[j].Score {
			return matches[i].Score > matches[j].Score
		}
		if len(matches[i].MatchedTokens) != len(matches[j].MatchedTokens) {
			return len(matches[i].MatchedTokens) > len(matches[j].MatchedTokens)
		}
		ni, nj := strings.ToLower(matches[i].Skill.Name), strings.ToLower(matches[j].Skill.Name)
		if ni != nj {
			return ni < nj
		}
		di, dj := strings.ToLower(matches[i].Skill.DirName), strings.ToLower(matches[j].Skill.DirName)
		if di != dj {
			return di < dj
		}
		return matches[i].Skill.Path < matches[j].Skill.Path
	})

	if len(matches) > limit {
		matches = matches[:limit]
	}
	return matches, nil
}

// ExtractSkillMarkdownBody returns the trimmed Markdown body of a SKILL.md
// document after stripping an optional UTF-8 BOM and its opening/closing YAML
// frontmatter block (`---` ... `---`). Interior line endings are preserved
// verbatim so CRLF files are measured conservatively without undercounting.
// If no valid frontmatter block is present, returns the trimmed BOM-stripped content.
func ExtractSkillMarkdownBody(content string) string {
	cleaned := strings.TrimPrefix(content, "\ufeff")
	openLine := scanRawLine(cleaned, 0)
	if strings.TrimRight(openLine.text, " \t") == "---" && openLine.eol != "" {
		pos := openLine.end
		for pos < len(cleaned) {
			ln := scanRawLine(cleaned, pos)
			if strings.TrimRight(ln.text, " \t") == "---" {
				return strings.TrimSpace(cleaned[ln.end:])
			}
			pos = ln.end
		}
	}
	return strings.TrimSpace(cleaned)
}

// SkillBodyByteLen returns the exact UTF-8 byte length of ExtractSkillMarkdownBody(content).
// Matches `agy plugin validate` byte-for-byte on LF files and is strictly conservative on CRLF.
func SkillBodyByteLen(content string) int {
	return len(ExtractSkillMarkdownBody(content))
}
