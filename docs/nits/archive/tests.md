# Archived Tests Nits

Resolved and closed nits archived from `docs/nits/tests.md`.

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Resolved` |  | `internal/skills/skills_test.go:699` | Add a unit test directly covering `MatchSkillsFromDiff` failing closed in `ModeExcluded` (Stage 5 R1 Code nit). (feat/go-v1-sweep-and-ops, logged Dec 13, 2026, 12:20 PM CST) |
| `Resolved` |  | `internal/sweepprep/sweepprep_test.go:1395` | Add a unit test exercising `sanitizeAndTruncateTailUTF8` with a multi-byte UTF-8 rune split across both the front `headDropped` boundary and the tail truncation boundary (Stage 5 R3 Code nit). (feat/go-v1-sweep-and-ops, logged Dec 13, 2026, 1:26 PM CST) |
| `Resolved` |  | `internal/templates/templates_test.go` | Update stale legacy version comment above Copilot default rendering check. (feat/v1-1-tailor-docs-skills, logged Dec 14, 2026, 11:03 PM CST) (internal/templates/templates_test.go comment already generic.) |
| `Closed` |  | `internal/skills/validate_test.go:perf_nit3_straddling_span_long_token_64k` | Add a non-short-circuiting assertion variant so the long-token straddle stress test exercises all matches rather than returning early on the first unnegated match. (feat/v1-1-tailor-docs-skills, logged Dec 15, 2026, 12:19 PM CST) (Target subtest removed in earlier cleanup.) |
| `Resolved` |  | `internal/templates/templates_test.go:56` | Update stale v0.9.0 comment on Copilot instructions parity check to v1.2.0 to match lines 17 and 50. (feat/v1-2-simplify-skill-and-docs, logged Dec 16, 2026, 10:27 PM CST) (internal/templates/templates_test.go comment already generic.) |
| `Closed` |  | `internal/cli/config_matrix_contract_test.go:4255-4273` | Pass SkipSweepVerify: true in stage2_decision_alone/check_delivery (matching stages 1, 3, and 4) for explicit receipt-store isolation while running in parallel with sweep_prep sharing home. (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 10:48 PM CST) (Target subtest removed in earlier cleanup.) |
| `Closed` |  | `internal/delivery/delivery_test.go:2608-2705` | Optional small local stamp helper or table slice to trim repeated sweepreceipt.StampPass option literals in the delivery sweep-receipt test. (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 10:48 PM CST) (Target file deleted in v2.0.0.) |
