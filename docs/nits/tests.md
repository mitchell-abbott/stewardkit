# Tests Nits

Out-of-bar items in the `tests` category (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/templates/templates_test.go` | Update stale legacy version comment above Copilot default rendering check. (feat/v1-1-tailor-docs-skills, logged Dec 14, 2026, 11:03 PM CST) |
| `Open` |  | `internal/skills/validate_test.go:perf_nit3_straddling_span_long_token_64k` | Add a non-short-circuiting assertion variant so the long-token straddle stress test exercises all matches rather than returning early on the first unnegated match. (feat/v1-1-tailor-docs-skills, logged Dec 15, 2026, 12:19 PM CST) |
| `Open` |  | `embed_test.go:48-59; internal/installer/installer_test.go:756-807` | Optional hardening of TestKitAssetsEmbedded SVG guard via encoding/xml element/attribute allowlist (rejecting generic on[a-z]+=, DTD/ENTITY, <style>, <animate>, <image>, <use>, href=, data:), plus adding second-run idempotency (unchanged) and symlinked assets/ / assets/logo.svg rejection subcases in disk --mode copy tests. (feat/stewardkit-logo, logged Dec 15, 2026, 8:57 PM CST) |
| `Open` |  | `internal/prescreens/dedup_test.go` | Optional extra negative/edge tests for Unix `syscall.Mkfifo` skip, `..`/anchored diff headers, and explicit `RepoSubpath`/`ExemptPatterns` cases. (feat/v1-2-dedup-prescreen, logged Dec 15, 2026, 10:59 PM CST) |
| `Open` |  | `internal/templates/templates_test.go:56` | Update stale v0.9.0 comment on Copilot instructions parity check to v1.2.0 to match lines 17 and 50. (feat/v1-2-simplify-skill-and-docs, logged Dec 16, 2026, 10:27 PM CST) |
| `Open` |  | `internal/cli/wave1_contracts_test.go:708-735` | Distinguish os.Setenv vs t.Setenv labels and inspect FuncLit closures in TestTestHygieneASTContract, plus tighten AST-01/AST-02 wrapper/encoder precision in security_invariants_contract_test.go (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 6:25 PM CST) |
| `Open` |  | `internal/sweepprep/sweepprep_test.go:5083-5092` | Pass child *testing.T into mutCfg (or construct DefaultConfigForProfile("light") before cases) instead of capturing outer t for t.Fatalf inside parallel child subtests. (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 10:48 PM CST) |
| `Open` |  | `internal/cli/config_matrix_contract_test.go:4255-4273` | Pass SkipSweepVerify: true in stage2_decision_alone/check_delivery (matching stages 1, 3, and 4) for explicit receipt-store isolation while running in parallel with sweep_prep sharing home. (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 10:48 PM CST) |
| `Open` |  | `internal/delivery/delivery_test.go:2608-2705` | Optional small local stamp helper or table slice to trim repeated sweepreceipt.StampPass option literals in the delivery sweep-receipt test. (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 10:48 PM CST) |
