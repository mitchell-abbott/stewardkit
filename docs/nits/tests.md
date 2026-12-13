# Tests Nits

Out-of-bar items in the `tests` category (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/skills/skills_test.go:699` | Add a unit test directly covering `MatchSkillsFromDiff` failing closed in `ModeExcluded` (Stage 5 R1 Code nit). (feat/go-v1-sweep-and-ops, logged Dec 13, 2026, 12:20 PM CST) |
| `Open` |  | `internal/sweepprep/sweepprep_test.go:1395` | Add a unit test exercising `sanitizeAndTruncateTailUTF8` with a multi-byte UTF-8 rune split across both the front `headDropped` boundary and the tail truncation boundary (Stage 5 R3 Code nit). (feat/go-v1-sweep-and-ops, logged Dec 13, 2026, 1:26 PM CST) |
