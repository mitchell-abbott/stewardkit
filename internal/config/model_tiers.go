package config

import (
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// ModelTier is a canonical abstract model capability tier name.
type ModelTier = string

// EffortLevel is a canonical abstract reasoning effort level name.
type EffortLevel = string

const (
	// Canonical 4-tier model hierarchy (ordered 1 -> 4).
	ModelTierLightweight ModelTier = "lightweight"
	ModelTierStandard    ModelTier = "standard"
	ModelTierFlagship    ModelTier = "flagship"
	ModelTierFrontier    ModelTier = "frontier"
	// ModelTierFallback is the sweep-stamp sentinel indicating graceful fallback
	// when a harness or plan does not expose or satisfy a concrete tier.
	ModelTierFallback ModelTier = "fallback"

	// Canonical 4-level reasoning effort hierarchy (ordered 1 -> 4).
	EffortLow    EffortLevel = "low"
	EffortMedium EffortLevel = "medium"
	EffortHigh   EffortLevel = "high"
	EffortXHigh  EffortLevel = "xhigh"
	// EffortFallback is the sweep-stamp sentinel indicating graceful fallback
	// when a harness does not expose or satisfy a concrete effort level.
	EffortFallback EffortLevel = "fallback"

	// Default model routing policies under [stewardkit.specialists].
	DefaultSpecialistsModelRouting            = "recommended"
	DefaultSpecialistsCoordinatorModelRouting = "advisory"

	// Bounds for personal/local [stewardkit.specialists.tier_map.<harness>].
	MaxTierMapModelsPerEntry    = 8
	MaxTierMapDomainsPerHarness = 64
	MaxTierMapModelRunes        = 128
	maxDomainSlugLen            = 64
)

var (
	// ValidModelTiers lists the 4 canonical model tiers in ascending capability order.
	ValidModelTiers = []string{
		ModelTierLightweight,
		ModelTierStandard,
		ModelTierFlagship,
		ModelTierFrontier,
	}

	// ValidEffortLevels lists the 4 canonical effort levels in ascending depth order.
	ValidEffortLevels = []string{
		EffortLow,
		EffortMedium,
		EffortHigh,
		EffortXHigh,
	}

	// ValidModelRoutingModes lists allowed values for [stewardkit.specialists].model_routing.
	ValidModelRoutingModes = []string{"recommended", "inherit"}

	// ValidCoordinatorModelRoutingModes lists allowed values for [stewardkit.specialists].coordinator_model_routing.
	ValidCoordinatorModelRoutingModes = []string{"advisory", "auto", "off"}

	validTierMapHarnessSubkeys = toSet(
		ModelTierLightweight,
		ModelTierStandard,
		ModelTierFlagship,
		ModelTierFrontier,
		"domains",
	)
)

// ModelTierRank returns the 1-based ordinal rank of a canonical model tier
// (1=lightweight, 2=standard, 3=flagship, 4=frontier), or 0 if invalid.
func ModelTierRank(tier string) int {
	switch tier {
	case ModelTierLightweight:
		return 1
	case ModelTierStandard:
		return 2
	case ModelTierFlagship:
		return 3
	case ModelTierFrontier:
		return 4
	default:
		return 0
	}
}

// EffortLevelRank returns the 1-based ordinal rank of a canonical effort level
// (1=low, 2=medium, 3=high, 4=xhigh), or 0 if invalid.
func EffortLevelRank(effort string) int {
	switch effort {
	case EffortLow:
		return 1
	case EffortMedium:
		return 2
	case EffortHigh:
		return 3
	case EffortXHigh:
		return 4
	default:
		return 0
	}
}

// IsValidModelTier reports whether tier is one of the 4 canonical lowercase model tiers.
func IsValidModelTier(tier string) bool {
	return ModelTierRank(tier) > 0
}

// IsValidEffortLevel reports whether effort is one of the 4 canonical lowercase effort levels.
func IsValidEffortLevel(effort string) bool {
	return EffortLevelRank(effort) > 0
}

// ModelTierMeetsFloor reports whether tier is a valid canonical model tier at or above
// the valid canonical floor tier. Returns false (fail-closed) if either value is invalid.
func ModelTierMeetsFloor(tier, floor string) bool {
	tr := ModelTierRank(tier)
	fr := ModelTierRank(floor)
	return tr > 0 && fr > 0 && tr >= fr
}

// EffortMeetsFloor reports whether effort is a valid canonical effort level at or above
// the valid canonical floor effort. Returns false (fail-closed) if either value is invalid.
func EffortMeetsFloor(effort, floor string) bool {
	er := EffortLevelRank(effort)
	fr := EffortLevelRank(floor)
	return er > 0 && fr > 0 && er >= fr
}

// ExtractModelEffort deterministically parses canonical trailing parenthesized
// or delimited effort tokens from a concrete model identifier:
// "(Low)" / "-low" -> "low", "(Medium)" / "-medium" -> "medium",
// "(High)" / "-high" -> "high", "(XHigh)" / "-xhigh" -> "xhigh"
// (case-insensitive exact token match, returning "" otherwise).
func ExtractModelEffort(model string) string {
	trimmed := strings.TrimSpace(model)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	for _, spec := range []struct {
		token  string
		effort string
	}{
		{"xhigh", EffortXHigh},
		{"high", EffortHigh},
		{"medium", EffortMedium},
		{"low", EffortLow},
	} {
		if strings.HasSuffix(lower, "("+spec.token+")") {
			return spec.effort
		}
		if len(lower) > len(spec.token)+1 && strings.HasSuffix(lower, spec.token) {
			delim := lower[len(lower)-len(spec.token)-1]
			if delim == '-' || delim == '_' || delim == ' ' || delim == ':' {
				return spec.effort
			}
		}
	}
	return ""
}

// EscalateModelTier computes the deterministic escalated model tier: +1 tier above
// baseline, with a minimum of flagship and capped at frontier.
func EscalateModelTier(baseline string) string {
	rank := ModelTierRank(baseline)
	if rank == 0 {
		return ModelTierFlagship
	}
	escalated := rank + 1
	if escalated < ModelTierRank(ModelTierFlagship) {
		escalated = ModelTierRank(ModelTierFlagship)
	}
	if escalated > ModelTierRank(ModelTierFrontier) {
		escalated = ModelTierRank(ModelTierFrontier)
	}
	return ValidModelTiers[escalated-1]
}

// EscalateEffort computes the deterministic escalated effort level: minimum high,
// preserving xhigh if already set.
func EscalateEffort(baseline string) string {
	if baseline == EffortXHigh {
		return EffortXHigh
	}
	return EffortHigh
}

// ValidateDomainSlugSyntax validates a specialist domain slug without importing
// internal/skills (zero import cycle). It enforces lowercase ASCII alphanumeric
// and single internal hyphens (1..64 chars, no leading/trailing/consecutive hyphens),
// rejects Windows reserved device names, and rejects reserved `steward-*` names.
func ValidateDomainSlugSyntax(domain string) (string, error) {
	trimmed := strings.TrimSpace(domain)
	safeDomain := prescreens.RedactSecretsInText(domain)
	if len(trimmed) == 0 || len(trimmed) > maxDomainSlugLen {
		return "", newConfigError(
			"invalid domain slug %q: must be 1..%d lowercase ASCII alphanumeric/hyphen characters",
			safeDomain,
			maxDomainSlugLen,
		)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isHyphen := c == '-'
		if !isLower && !isDigit && !isHyphen {
			return "", newConfigError(
				"invalid domain slug %q: must contain only lowercase ASCII letters, digits, and single internal hyphens",
				safeDomain,
			)
		}
		if isHyphen && (i == 0 || i == len(trimmed)-1 || trimmed[i-1] == '-') {
			return "", newConfigError(
				"invalid domain slug %q: must not have leading, trailing, or consecutive hyphens",
				safeDomain,
			)
		}
	}
	if windowsReservedDeviceNames[trimmed] {
		return "", newConfigError("invalid domain slug %q: reserved Windows device name", safeDomain)
	}
	if strings.HasPrefix(trimmed, "steward-") {
		return "", newConfigError("invalid domain slug %q: reserved StewardKit managed skill prefix", safeDomain)
	}
	return trimmed, nil
}

// HarnessTierMap maps canonical model tiers and optional per-domain overrides to
// ordered model failover lists for a single harness in user or local config.
type HarnessTierMap struct {
	Lightweight []string            `json:"lightweight,omitempty"`
	Standard    []string            `json:"standard,omitempty"`
	Flagship    []string            `json:"flagship,omitempty"`
	Frontier    []string            `json:"frontier,omitempty"`
	Domains     map[string][]string `json:"domains,omitempty"`
}

// IsEmpty reports whether no tier or domain model overrides are configured.
func (h HarnessTierMap) IsEmpty() bool {
	return len(h.Lightweight) == 0 &&
		len(h.Standard) == 0 &&
		len(h.Flagship) == 0 &&
		len(h.Frontier) == 0 &&
		len(h.Domains) == 0
}

// Clone returns a deep copy of HarnessTierMap.
func (h HarnessTierMap) Clone() HarnessTierMap {
	out := HarnessTierMap{}
	if len(h.Lightweight) > 0 {
		out.Lightweight = slices.Clone(h.Lightweight)
	}
	if len(h.Standard) > 0 {
		out.Standard = slices.Clone(h.Standard)
	}
	if len(h.Flagship) > 0 {
		out.Flagship = slices.Clone(h.Flagship)
	}
	if len(h.Frontier) > 0 {
		out.Frontier = slices.Clone(h.Frontier)
	}
	if len(h.Domains) > 0 {
		out.Domains = make(map[string][]string, len(h.Domains))
		for k, v := range h.Domains {
			out.Domains[k] = slices.Clone(v)
		}
	}
	return out
}

// RedactedCopy returns a deep copy of HarnessTierMap with defense-in-depth secret
// redaction applied to every model string and domain key without mutating the receiver.
func (h HarnessTierMap) RedactedCopy() HarnessTierMap {
	out := HarnessTierMap{}
	if len(h.Lightweight) > 0 {
		out.Lightweight = prescreens.RedactStringSlice(h.Lightweight)
	}
	if len(h.Standard) > 0 {
		out.Standard = prescreens.RedactStringSlice(h.Standard)
	}
	if len(h.Flagship) > 0 {
		out.Flagship = prescreens.RedactStringSlice(h.Flagship)
	}
	if len(h.Frontier) > 0 {
		out.Frontier = prescreens.RedactStringSlice(h.Frontier)
	}
	if len(h.Domains) > 0 {
		out.Domains = make(map[string][]string, len(h.Domains))
		for k, v := range h.Domains {
			out.Domains[prescreens.RedactSecretsInText(k)] = prescreens.RedactStringSlice(v)
		}
	}
	return out
}

// Equal reports deep semantic equality between two HarnessTierMap values.
func (h HarnessTierMap) Equal(other HarnessTierMap) bool {
	if !slices.Equal(h.Lightweight, other.Lightweight) ||
		!slices.Equal(h.Standard, other.Standard) ||
		!slices.Equal(h.Flagship, other.Flagship) ||
		!slices.Equal(h.Frontier, other.Frontier) {
		return false
	}
	if len(h.Domains) != len(other.Domains) {
		return false
	}
	for k, v := range h.Domains {
		ov, ok := other.Domains[k]
		if !ok || !slices.Equal(v, ov) {
			return false
		}
	}
	return true
}

// TierModels returns a cloned model failover list for the given canonical tier,
// or nil if unset or unknown.
func (h HarnessTierMap) TierModels(tier string) []string {
	switch tier {
	case ModelTierLightweight:
		if len(h.Lightweight) > 0 {
			return slices.Clone(h.Lightweight)
		}
	case ModelTierStandard:
		if len(h.Standard) > 0 {
			return slices.Clone(h.Standard)
		}
	case ModelTierFlagship:
		if len(h.Flagship) > 0 {
			return slices.Clone(h.Flagship)
		}
	case ModelTierFrontier:
		if len(h.Frontier) > 0 {
			return slices.Clone(h.Frontier)
		}
	}
	return nil
}

// ResolveModels resolves the ordered model failover list for a domain and tier
// using deterministic precedence: Domains[domain] > TierModels(tier).
// The second return value is "domain", "tier", or "" if no mapping matched.
func (h HarnessTierMap) ResolveModels(domain, tier string) ([]string, string) {
	if domain != "" && len(h.Domains) > 0 {
		if models := h.Domains[domain]; len(models) > 0 {
			return slices.Clone(models), "domain"
		}
	}
	if models := h.TierModels(tier); len(models) > 0 {
		return models, "tier"
	}
	return nil, ""
}

// ResolveModelsForEffort resolves the ordered model failover list for a domain,
// tier, and target effort level using deterministic precedence
// (Domains[domain] > TierModels(tier)). When effort is a valid canonical effort
// level and one or more entries encode that effort via ExtractModelEffort,
// matching entries are stably prioritized to the front of the returned failover
// list while preserving the relative order of all remaining failover entries.
func (h HarnessTierMap) ResolveModelsForEffort(domain, tier, effort string) ([]string, string) {
	models, src := h.ResolveModels(domain, tier)
	if len(models) <= 1 || !IsValidEffortLevel(effort) {
		return models, src
	}
	var matching, rest []string
	for _, m := range models {
		if ExtractModelEffort(m) == effort {
			matching = append(matching, m)
		} else {
			rest = append(rest, m)
		}
	}
	if len(matching) == 0 {
		return models, src
	}
	out := make([]string, 0, len(models))
	out = append(out, matching...)
	out = append(out, rest...)
	return out, src
}

// Validate normalizes and validates HarnessTierMap in place.
func (h *HarnessTierMap) Validate(harness string) error {
	prefix := "specialists.tier_map." + harness
	validateOptionalTier := func(vals *[]string, tier string) error {
		if *vals == nil {
			return nil
		}
		cleaned, err := ValidateTierMapModels(*vals, prefix+"."+tier)
		if err != nil {
			return err
		}
		*vals = cleaned
		return nil
	}
	if err := firstError(
		validateOptionalTier(&h.Lightweight, ModelTierLightweight),
		validateOptionalTier(&h.Standard, ModelTierStandard),
		validateOptionalTier(&h.Flagship, ModelTierFlagship),
		validateOptionalTier(&h.Frontier, ModelTierFrontier),
	); err != nil {
		return err
	}
	if h.Domains != nil {
		if len(h.Domains) > MaxTierMapDomainsPerHarness {
			return newConfigError(
				"%s.domains exceeds maximum of %d domain entries (got %d)",
				prefix,
				MaxTierMapDomainsPerHarness,
				len(h.Domains),
			)
		}
		if len(h.Domains) == 0 {
			h.Domains = nil
			return nil
		}
		keys := make([]string, 0, len(h.Domains))
		for k := range h.Domains {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		cleanedDomains := make(map[string][]string, len(h.Domains))
		for _, k := range keys {
			slug, err := ValidateDomainSlugSyntax(k)
			if err != nil || slug != k {
				if err != nil {
					return newConfigError("%s.domains.%s: %v", prefix, prescreens.RedactSecretsInText(k), err)
				}
				return newConfigError(
					"%s.domains key %q must not have leading or trailing whitespace",
					prefix,
					prescreens.RedactSecretsInText(k),
				)
			}
			models, err := ValidateTierMapModels(h.Domains[k], prefix+".domains."+slug)
			if err != nil {
				return err
			}
			cleanedDomains[slug] = models
		}
		h.Domains = cleanedDomains
	}
	return nil
}

// ValidateTierMapModels validates and deduplicates a non-empty ordered model list
// for a tier_map entry (1..8 entries, each printable single-line <= 128 runes,
// zero ASCII control, newline, or Unicode BiDi/invisible format runes).
func ValidateTierMapModels(values []string, fieldName string) ([]string, error) {
	if len(values) == 0 {
		return nil, newConfigError("%s must be a non-empty string or non-empty list of strings", fieldName)
	}
	if len(values) > MaxTierMapModelsPerEntry {
		return nil, newConfigError(
			"%s exceeds maximum of %d models (got %d)",
			fieldName,
			MaxTierMapModelsPerEntry,
			len(values),
		)
	}
	cleaned := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for i, raw := range values {
		if !utf8.ValidString(raw) {
			return nil, newConfigError(
				"%s[%d] must be valid UTF-8 (got %q)",
				fieldName,
				i,
				prescreens.RedactSecretsInText(raw),
			)
		}
		for _, r := range raw {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || !unicode.IsPrint(r) {
				return nil, newConfigError(
					"%s[%d] must be a printable single-line string without control or Unicode BiDi characters (got %q)",
					fieldName,
					i,
					prescreens.RedactSecretsInText(raw),
				)
			}
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil, newConfigError("%s[%d] must be a non-empty string", fieldName, i)
		}
		if utf8.RuneCountInString(trimmed) > MaxTierMapModelRunes {
			return nil, newConfigError(
				"%s[%d] exceeds maximum length of %d runes (got %d)",
				fieldName,
				i,
				MaxTierMapModelRunes,
				utf8.RuneCountInString(trimmed),
			)
		}
		if !seen[trimmed] {
			seen[trimmed] = true
			cleaned = append(cleaned, trimmed)
		}
	}
	return cleaned, nil
}

// ParseTierMapRaw parses and validates a raw decoded TOML [stewardkit.specialists.tier_map] table.
func ParseTierMapRaw(raw any) (map[string]HarnessTierMap, error) {
	rootMap, ok := raw.(map[string]any)
	if !ok {
		return nil, newConfigError("specialists.tier_map must be a table keyed by canonical harness ID")
	}
	if len(rootMap) == 0 {
		return nil, nil
	}
	harnesses := make([]string, 0, len(rootMap))
	for k := range rootMap {
		harnesses = append(harnesses, k)
	}
	sort.Strings(harnesses)

	out := make(map[string]HarnessTierMap, len(harnesses))
	for _, h := range harnesses {
		if !slices.Contains(ValidHarnesses, h) {
			return nil, newConfigError(
				"unknown harness %q in specialists.tier_map; allowed values: %s",
				prescreens.RedactSecretsInText(h),
				strings.Join(ValidHarnesses, ", "),
			)
		}
		hRaw, ok := rootMap[h].(map[string]any)
		if !ok {
			return nil, newConfigError("specialists.tier_map.%s must be a table", h)
		}
		unknown := sortedUnknownKeys(hRaw, validTierMapHarnessSubkeys)
		if len(unknown) > 0 {
			return nil, newConfigError(
				"unknown key(s) in specialists.tier_map.%s: %s (allowed: lightweight, standard, flagship, frontier, domains)",
				h,
				strings.Join(unknown, ", "),
			)
		}

		var hm HarnessTierMap
		for _, tier := range ValidModelTiers {
			v, exists := hRaw[tier]
			if !exists {
				continue
			}
			models, err := parseTierMapModelListRaw(v, "specialists.tier_map."+h+"."+tier)
			if err != nil {
				return nil, err
			}
			switch tier {
			case ModelTierLightweight:
				hm.Lightweight = models
			case ModelTierStandard:
				hm.Standard = models
			case ModelTierFlagship:
				hm.Flagship = models
			case ModelTierFrontier:
				hm.Frontier = models
			}
		}

		if rawDomains, hasDomains := hRaw["domains"]; hasDomains {
			domMap, ok := rawDomains.(map[string]any)
			if !ok {
				return nil, newConfigError("specialists.tier_map.%s.domains must be a table", h)
			}
			if len(domMap) > MaxTierMapDomainsPerHarness {
				return nil, newConfigError(
					"specialists.tier_map.%s.domains exceeds maximum of %d domain entries (got %d)",
					h,
					MaxTierMapDomainsPerHarness,
					len(domMap),
				)
			}
			domKeys := make([]string, 0, len(domMap))
			for dk := range domMap {
				domKeys = append(domKeys, dk)
			}
			sort.Strings(domKeys)
			if len(domKeys) > 0 {
				hm.Domains = make(map[string][]string, len(domKeys))
				for _, dk := range domKeys {
					slug, err := ValidateDomainSlugSyntax(dk)
					if err != nil || slug != dk {
						if err != nil {
							return nil, newConfigError("specialists.tier_map.%s.domains.%s: %v", h, prescreens.RedactSecretsInText(dk), err)
						}
						return nil, newConfigError(
							"specialists.tier_map.%s.domains key %q must not have leading or trailing whitespace",
							h,
							prescreens.RedactSecretsInText(dk),
						)
					}
					models, err := parseTierMapModelListRaw(domMap[dk], "specialists.tier_map."+h+".domains."+slug)
					if err != nil {
						return nil, err
					}
					hm.Domains[slug] = models
				}
			}
		}

		// All tier lists, domain counts, domain keys, and domain model lists were
		// already validated above; skip redundant hm.Validate(h).
		if !hm.IsEmpty() {
			out[h] = hm
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func parseTierMapModelListRaw(raw any, fieldName string) ([]string, error) {
	switch v := raw.(type) {
	case string:
		return ValidateTierMapModels([]string{v}, fieldName)
	case []string:
		return ValidateTierMapModels(v, fieldName)
	case []any:
		items := make([]string, 0, len(v))
		for i, elem := range v {
			s, ok := elem.(string)
			if !ok {
				return nil, newConfigError("%s[%d] must be a string", fieldName, i)
			}
			items = append(items, s)
		}
		return ValidateTierMapModels(items, fieldName)
	default:
		return nil, newConfigError("%s must be a non-empty string or list of strings", fieldName)
	}
}

// ValidateTierMap validates and normalizes a tier_map in place, returning a clean map
// (or nil when empty).
func ValidateTierMap(tm map[string]HarnessTierMap) (map[string]HarnessTierMap, error) {
	if len(tm) == 0 {
		return nil, nil
	}
	harnesses := make([]string, 0, len(tm))
	for h := range tm {
		harnesses = append(harnesses, h)
	}
	sort.Strings(harnesses)
	out := make(map[string]HarnessTierMap, len(harnesses))
	for _, h := range harnesses {
		if !slices.Contains(ValidHarnesses, h) {
			return nil, newConfigError(
				"unknown harness %q in specialists.tier_map; allowed values: %s",
				prescreens.RedactSecretsInText(h),
				strings.Join(ValidHarnesses, ", "),
			)
		}
		hm := tm[h].Clone()
		if err := hm.Validate(h); err != nil {
			return nil, err
		}
		if !hm.IsEmpty() {
			out[h] = hm
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// CloneTierMap returns a deep copy of a tier_map (or nil when empty).
func CloneTierMap(tm map[string]HarnessTierMap) map[string]HarnessTierMap {
	if len(tm) == 0 {
		return nil
	}
	out := make(map[string]HarnessTierMap, len(tm))
	for h, hm := range tm {
		if !hm.IsEmpty() {
			out[h] = hm.Clone()
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// RedactedTierMap returns a deep-copied, secret-redacted tier_map (or nil when empty).
func RedactedTierMap(tm map[string]HarnessTierMap) map[string]HarnessTierMap {
	if len(tm) == 0 {
		return nil
	}
	out := make(map[string]HarnessTierMap, len(tm))
	for h, hm := range tm {
		if !hm.IsEmpty() {
			out[prescreens.RedactSecretsInText(h)] = hm.RedactedCopy()
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// EqualTierMaps reports deep equality between two tier maps.
func EqualTierMaps(a, b map[string]HarnessTierMap) bool {
	if len(a) != len(b) {
		return false
	}
	for h, hmA := range a {
		hmB, ok := b[h]
		if !ok || !hmA.Equal(hmB) {
			return false
		}
	}
	return true
}

// MergeTierMaps merges override over base per-harness, per-tier, and per-domain key
// without mutating either input.
func MergeTierMaps(base, override map[string]HarnessTierMap) map[string]HarnessTierMap {
	out := CloneTierMap(base)
	if len(override) == 0 {
		return out
	}
	if out == nil {
		out = make(map[string]HarnessTierMap, len(override))
	}
	for h, ov := range override {
		if ov.IsEmpty() {
			continue
		}
		cur := out[h].Clone()
		if len(ov.Lightweight) > 0 {
			cur.Lightweight = slices.Clone(ov.Lightweight)
		}
		if len(ov.Standard) > 0 {
			cur.Standard = slices.Clone(ov.Standard)
		}
		if len(ov.Flagship) > 0 {
			cur.Flagship = slices.Clone(ov.Flagship)
		}
		if len(ov.Frontier) > 0 {
			cur.Frontier = slices.Clone(ov.Frontier)
		}
		if len(ov.Domains) > 0 {
			if cur.Domains == nil {
				cur.Domains = make(map[string][]string, len(ov.Domains))
			}
			for dom, models := range ov.Domains {
				if len(models) > 0 {
					cur.Domains[dom] = slices.Clone(models)
				}
			}
		}
		if !cur.IsEmpty() {
			out[h] = cur
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
