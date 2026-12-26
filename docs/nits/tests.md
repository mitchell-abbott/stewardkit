# Tests Nits

Out-of-bar items in the `tests` category (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `embed_test.go:48-59; internal/installer/installer_test.go:756-807` | Optional hardening of TestKitAssetsEmbedded SVG guard via encoding/xml element/attribute allowlist (rejecting generic on[a-z]+=, DTD/ENTITY, <style>, <animate>, <image>, <use>, href=, data:), plus adding second-run idempotency (unchanged) and symlinked assets/ / assets/logo.svg rejection subcases in disk --mode copy tests. (feat/stewardkit-logo, logged Dec 15, 2026, 8:57 PM CST) |
| `Open` |  | `internal/prescreens/dedup_test.go` | Optional extra negative/edge tests for Unix `syscall.Mkfifo` skip, `..`/anchored diff headers, and explicit `RepoSubpath`/`ExemptPatterns` cases. (feat/v1-2-dedup-prescreen, logged Dec 15, 2026, 10:59 PM CST) |
| `Open` |  | `internal/cli/wave1_contracts_test.go:708-735` | Distinguish os.Setenv vs t.Setenv labels and inspect FuncLit closures in TestTestHygieneASTContract, plus tighten AST-01/AST-02 wrapper/encoder precision in security_invariants_contract_test.go (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 6:25 PM CST) |
| `Open` |  | `internal/sweepprep/sweepprep_test.go:5083-5092` | Pass child *testing.T into mutCfg (or construct DefaultConfigForProfile("light") before cases) instead of capturing outer t for t.Fatalf inside parallel child subtests. (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 10:48 PM CST) |
| `Open` |  | `internal/doctor/doctor_test.go:2570-2674` | Optional local setupGlobalInstall(t, mode) helper in TestCheckGlobalInstallDetectsStaleContentDrift to trim repeated kit/home/InstallGlobal setup across the copy, stale, and symlink subtests. (feat/wave1-live-bugs-ast-fortress, logged Dec 19, 2026, 12:39 AM CST) |
