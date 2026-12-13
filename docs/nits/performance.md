# Performance Nits

Out-of-bar items in the `performance` category (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/cli/config.go:70,84; internal/gitutil/gitutil.go:149-153` | Deduplicate DetectGitContext between ResolveWithSources and stewardkit config in Global/Excluded Mode, and combine main/master git show-ref checks in InferDefaultBranch (feat/go-v1-foundation). (feat/go-v1-foundation, logged Dec 12, 2026, 8:22 PM CST) |
| `Open` |  | `internal/timeutil/timeutil.go:46,64,79,127-131` | Cache validated *time.Location entries in a sync.Map (or return *time.Location from ResolveTimezone) to avoid duplicate loadStrictIANA calls per FormatTimestamp (feat/go-v1-foundation). (feat/go-v1-foundation, logged Dec 12, 2026, 8:22 PM CST) |
| `Open` |  | `internal/detect/detect.go:409-421` | Replace O(N^2) nested ancestor loop and inner existing+"/" allocations in CollapseTestRoots with an O(N*depth) slash-prefix map lookup (feat/go-v1-harnesses-and-init). (feat/go-v1-harnesses-and-init, logged Dec 12, 2026, 10:28 PM CST) |
| `Open` |  | `internal/testparity/parity.go` | `posixPathMatch` allocates a DP table per start offset instead of using a single-pass DP, and `isIgnored` normalizes `ignoreGlobs` per file rather than once upfront (Stage 3 Round 1 triage). (feat/go-v1-test-parsers, logged Dec 12, 2026, 11:50 PM CST) |
| `Open` |  | `internal/cli/check_tests.go` | `--scaffold --json` invokes `GroupMissingTestsByFile` twice (once via `RenderMissingTestStubs` and once directly) instead of reusing the grouped result (Stage 3 Round 1 triage). (feat/go-v1-test-parsers, logged Dec 12, 2026, 11:50 PM CST) |
| `Open` |  | `internal/testparsers/terraform.go` | `tfDiscoverJSON` unmarshals the full JSON document into `any` before streaming with `json.NewDecoder` (Stage 3 Round 1 triage). (feat/go-v1-test-parsers, logged Dec 12, 2026, 11:50 PM CST) |
| `Open` |  | `internal/testparsers/cfamily.go; internal/testparsers/vbnet.go` | Symmetric single-line delimiter scans (backtick identifiers and `#` date literals) search for the closing delimiter before checking for newlines (Stage 3 Round 1 triage). (feat/go-v1-test-parsers, logged Dec 12, 2026, 11:50 PM CST) |
| `Open` |  | `internal/testparsers/doc_readers.go` | `ScanLexerDocReadersSource` runs `identRE.FindAllString` on assignment RHS even when `docVars` is empty (Stage 3 Round 1 triage). (feat/go-v1-test-parsers, logged Dec 12, 2026, 11:50 PM CST) |
| `Open` |  | `internal/testparsers/*` | Lexer token slices start unallocated or with a fixed capacity instead of pre-sizing from source length (Stage 3 Round 1 triage). (feat/go-v1-test-parsers, logged Dec 12, 2026, 11:50 PM CST) |
| `Open` |  | `internal/testparity/parity.go; internal/testparsers/types.go` | Per-file `os.OpenRoot` open/close overhead instead of reusing one `*os.Root` handle across the directory walk (Stage 3 Round 2 triage). (feat/go-v1-test-parsers, logged Dec 13, 2026, 12:39 AM CST) |
| `Open` |  | `internal/testparsers/swift.go` | `swiftPrecomputeDelims` uses three map lookups instead of the shared flat-slice `DelimTable` (Stage 3 Round 2 triage). (feat/go-v1-test-parsers, logged Dec 13, 2026, 12:39 AM CST) |
| `Open` |  | `internal/testparsers/doc_readers.go; internal/testparsers/lua.go; internal/testparsers/r_lang.go` | `strings.Repeat` closing-delimiter allocation for long raw/bracket delimiters instead of allocation-free run counting (Stage 3 Round 2 triage). (feat/go-v1-test-parsers, logged Dec 13, 2026, 12:39 AM CST) |
