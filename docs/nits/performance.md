# Performance Nits

Out-of-bar items in the `performance` category (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/skills/tailor_store.go:969-979` | Avoid duplicate cache base resolution in WriteTailoredSkill (resolveTailorCacheBaseWithEnv + ResolveTailorCacheRoot) (feat/v1-1-tailor-engine, logged Dec 14, 2026, 3:56 PM CST) |
| `Open` |  | `internal/skills/validate.go, internal/skills/tailor_context.go, internal/skills/routing.go, internal/cli/skills_tailor.go` | Use lazy sync.Once regex compilation in validate.go and tailor_context.go to trim CLI cold-start time on non-skills commands, skip no-op git diff in CollectTailorChangedFiles when baseSHA == headSHA, and deduplicate store-dir resolution in skills_tailor.go (feat/v1-1-tailor-cli, logged Dec 14, 2026, 5:53 PM CST) |
| `Open` |  | `internal/fsutil/safe_out.go` | Use lazy fullComp/fullSeg error-path formatting and Pass-1 dedup in writeFileAtomicInRootSegments (feat/v1-1-tailor-cli, logged Dec 14, 2026, 6:30 PM CST) |
| `Open` |  | `internal/skills/tailor_context.go` | Use zero-alloc index scan in isHyphenatedProse/isSnakeProse instead of strings.Split (feat/v1-1-tailor-cli, logged Dec 14, 2026, 6:30 PM CST) |
| `Open` |  | `internal/skills/validate.go:2842-2856` | Deduplicate findClosedBacktickSpans across replaceClosedBacktickSpans and isolateBacktickSpanNegations on prose lines (feat/v1-1-tailor-cli, logged Dec 14, 2026, 8:43 PM CST) |
| `Open` |  | `internal/doctor/doctor.go:checkConfigBackfill` | Reuse already-loaded .stewardkit.toml / user config.toml raw content instead of re-reading those bounded config files in checkConfigBackfill. (feat/v1-1-tailor-routing, logged Dec 14, 2026, 10:09 PM CST) |
| `Open` |  | `internal/skills/validate.go` | Consider streaming line iteration without strings.Split allocation and avoiding strings.Builder copy on backtick-only lines in HTML-comment scanning. (feat/v1-1-tailor-docs-skills, logged Dec 14, 2026, 11:03 PM CST) |
| `Open` |  | `internal/skills/validate.go` | Skip redundant inner strings.Index scan when a closed backtick span ends strictly before openPos, and defer b.Grow in stripInlineHTMLCommentsBacktickAware until first comment strip. (feat/v1-1-tailor-docs-skills, logged Dec 14, 2026, 11:36 PM CST) |
| `Open` |  | `internal/skills/validate.go:maskFalseNegationsSameLen` | Use a pre-sized strings.Builder instead of []byte(s) + string(buf) to halve transient allocation bytes when false-negation spans match. (feat/v1-1-tailor-docs-skills, logged Dec 15, 2026, 12:19 PM CST) |
| `Open` |  | `internal/skills/validate.go:isClauseNegatedWithBlanked` | Collapse duplicate orNorLeadRE.ReplaceAllString and orNorLeadRE.MatchString calls in Step 3 into a single orNorLeadRE.FindStringIndex sub-slice. (feat/v1-1-tailor-docs-skills, logged Dec 15, 2026, 12:19 PM CST) |
| `Open` |  | `internal/skills/validate.go:isSubClauseNegated` | Replace step3AdverbLeadRE.ReplaceAllString(beforeOr, "") with zero-alloc step3AdverbLeadRE.FindStringIndex sub-slicing. (feat/v1-1-tailor-docs-skills, logged Dec 15, 2026, 12:19 PM CST) |
| `Open` |  | `internal/config/schema.go:796` | Micro-optimization: use strings.SplitSeq(norm, "/") in validateSimplifyIgnoreGlobs to avoid per-glob slice allocation. (feat/v1-2-simplify-config, logged Dec 15, 2026, 9:49 PM CST) |
| `Open` |  | `internal/config/backfill.go:583` | Micro-optimization: backfillTOML could scan once for catalog and all target tables instead of re-scanning per table (currently <=3 linear passes over small TOML configs). (feat/v1-2-simplify-config, logged Dec 15, 2026, 9:49 PM CST) |
| `Open` |  | `internal/config/backfill.go:499` | Micro-optimization: hoist tableName + "." and "stewardkit." + tableName + "." prefixes out of the scan loop in scanTOMLForBackfill. (feat/v1-2-simplify-config, logged Dec 15, 2026, 9:49 PM CST) |
