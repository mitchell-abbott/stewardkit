package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/testparity"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

type checkTestsDocReadersJSONPayload struct {
	OK          bool                           `json:"ok"`
	Mode        string                         `json:"mode"`
	Repo        string                         `json:"repo"`
	DocReaders  []testparsers.DocReaderFinding `json:"doc_readers"`
	ParseErrors []string                       `json:"parse_errors"`
}

type checkTestsJSONPayload struct {
	OK                   bool                           `json:"ok"`
	Repo                 string                         `json:"repo"`
	TestsDoc             string                         `json:"tests_doc"`
	Discovered           int                            `json:"discovered"`
	Documented           int                            `json:"documented"`
	Missing              []string                       `json:"missing"`
	Extra                []string                       `json:"extra"`
	WrongSection         []testparity.WrongSectionEntry `json:"wrong_section"`
	Duplicates           []string                       `json:"duplicates"`
	DocReaders           []testparsers.DocReaderFinding `json:"doc_readers"`
	ParseErrors          []string                       `json:"parse_errors"`
	UnsupportedTestFiles []string                       `json:"unsupported_test_files"`
	ScaffoldMarkdown     *string                        `json:"scaffold_markdown,omitempty"`
	MissingByFile        *map[string][]string           `json:"missing_by_file,omitempty"`
}

func passOrFail(ok bool) string {
	if ok {
		return "PASS"
	}
	return "FAIL"
}

func redactMissingByFile(raw map[string][]string) map[string][]string {
	out := make(map[string][]string, len(raw))
	for k, vals := range raw {
		rk := prescreens.RedactSecretsInText(k)
		out[rk] = append(out[rk], prescreens.RedactStringSlice(vals)...)
	}
	return out
}

func (a *App) newCheckTestsCommand() *cobra.Command {
	var (
		testsDocFlag     string
		testRootsRaw     []string
		ignoreGlobsRaw   []string
		noDocReaderCheck bool
		docReadersOnly   bool
		scaffold         bool
		asJSON           bool
	)

	cmd := &cobra.Command{
		Use:   "check-tests [repo]",
		Short: "Verify 1:1 parity between test files and the configured tests doc (default: docs/tests.md).",
		Long: fmt.Sprintf(
			"Check 1:1 parity between test files and docs/tests.md. Supported languages: %s.",
			testparsers.SupportedLanguageSummary(),
		),
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if docReadersOnly && noDocReaderCheck {
				return a.emitError("check-tests", errors.New("cannot combine --doc-readers-only with --no-doc-reader-check"), asJSON)
			}
			if scaffold && docReadersOnly {
				return a.emitError("check-tests", errors.New("cannot combine --scaffold with --doc-readers-only"), asJSON)
			}

			repo, err := resolveRepoRoot(args)
			if err != nil {
				return a.emitError("check-tests", err, asJSON)
			}

			var docsTests string
			var testRoots []string
			var ignoreGlobs []string
			checkDocReaders := true
			checkDocReadersSet := false

			if cmd.Flags().Changed("tests-doc") {
				docsTests = testsDocFlag
			}
			if cmd.Flags().Changed("test-roots") {
				testRoots = flattenCSV(testRootsRaw)
			}
			if cmd.Flags().Changed("ignore-globs") {
				ignoreGlobs = flattenCSV(ignoreGlobsRaw)
			}
			if noDocReaderCheck {
				checkDocReaders = false
				checkDocReadersSet = true
			}

			cfgPath := filepath.Join(repo, config.ConfigFilename)
			if _, lerr := os.Lstat(cfgPath); lerr == nil {
				cfg, cfgErr := config.Load(cmd.Context(), repo, config.LoadOptions{
					DisableLocal: true,
					DisableUser:  true,
				})
				if cfgErr != nil {
					return a.emitError("check-tests", cfgErr, asJSON)
				}
				if !cmd.Flags().Changed("tests-doc") {
					docsTests = cfg.Docs.Tests
				}
				if !cmd.Flags().Changed("test-roots") {
					testRoots = cfg.Tests.Roots
				}
				if !cmd.Flags().Changed("ignore-globs") {
					ignoreGlobs = cfg.Tests.IgnoreGlobs
				}
				if !checkDocReadersSet {
					checkDocReaders = cfg.Tests.CheckDocReaders
				}
			} else if !errors.Is(lerr, os.ErrNotExist) {
				return a.emitError("check-tests", lerr, asJSON)
			}

			if len(testRoots) == 0 {
				testRoots = []string{"tests"}
			}
			if ignoreGlobs == nil {
				ignoreGlobs = []string{}
			}

			if docReadersOnly {
				info, serr := os.Stat(repo)
				if serr != nil || !info.IsDir() {
					return a.emitError("check-tests", fmt.Errorf("repository directory does not exist: %s", repo), asJSON)
				}
				docReaders, parseErrors, drErr := testparity.FindDocReaderTests(repo, testparity.FindDocReadersOptions{
					TestRoots:          testRoots,
					IgnoreGlobs:        ignoreGlobs,
					CollectParseErrors: true,
				})
				if drErr != nil {
					return a.emitError("check-tests", drErr, asJSON)
				}
				redactedDR := (&testparity.TestParityReport{
					DocReaders:  docReaders,
					ParseErrors: parseErrors,
				}).RedactedCopy()
				ok := len(redactedDR.DocReaders) == 0 && len(redactedDR.ParseErrors) == 0
				if asJSON {
					return a.emitCommandJSONStatus("check-tests", checkTestsDocReadersJSONPayload{
						OK:          ok,
						Mode:        "doc-readers-only",
						Repo:        prescreens.RedactSecretsInText(repo),
						DocReaders:  redactedDR.DocReaders,
						ParseErrors: redactedDR.ParseErrors,
					}, ok)
				}

				summary := fmt.Sprintf("doc_readers=%d parse_errors=%d", len(redactedDR.DocReaders), len(redactedDR.ParseErrors))
				rows := make([][3]string, 0, 1+len(redactedDR.ParseErrors)+len(redactedDR.DocReaders))
				rows = append(rows, [3]string{passOrFail(ok), "doc_readers", summary})
				for _, errMsg := range redactedDR.ParseErrors {
					rows = append(rows, [3]string{"FAIL", "parse_error", errMsg})
				}
				for _, dr := range redactedDR.DocReaders {
					rows = append(rows, [3]string{
						"FAIL",
						"doc_reader",
						fmt.Sprintf("%s::%s (line %d, %s) reads %s", dr.File, dr.TestName, dr.Line, dr.Language, dr.DocRef),
					})
				}
				printTable(a.Stdout, rows)
				return statusExitError(ok)
			}

			if docsTests == "" {
				docsTests = "docs/tests.md"
			}

			report, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
				DocsTestsPath:  docsTests,
				TestRoots:      testRoots,
				IgnoreGlobs:    ignoreGlobs,
				SkipDocReaders: !checkDocReaders,
			})
			if err != nil {
				return a.emitError("check-tests", err, asJSON)
			}

			redacted := report.RedactedCopy()

			if asJSON {
				payload := checkTestsJSONPayload{
					OK:                   redacted.OK(),
					Repo:                 prescreens.RedactSecretsInText(repo),
					TestsDoc:             prescreens.RedactSecretsInText(docsTests),
					Discovered:           redacted.DiscoveredCount,
					Documented:           redacted.DocumentedCount,
					Missing:              redacted.Missing,
					Extra:                redacted.Extra,
					WrongSection:         redacted.WrongSection,
					Duplicates:           redacted.Duplicates,
					DocReaders:           redacted.DocReaders,
					ParseErrors:          redacted.ParseErrors,
					UnsupportedTestFiles: redacted.UnsupportedTestFiles,
				}
				if scaffold {
					missingByFile := redactMissingByFile(testparity.GroupMissingTestsByFile(report))
					stubs := prescreens.RedactSecretsInText(testparity.RenderMissingTestStubsFromGroups(missingByFile))
					payload.ScaffoldMarkdown = &stubs
					payload.MissingByFile = &missingByFile
					ok := redacted.OK()
					if stubs != "" {
						ok = len(redacted.ParseErrors) == 0 && len(redacted.DocReaders) == 0
					}
					return a.emitCommandJSONStatus("check-tests", payload, ok)
				}

				return a.emitCommandJSONStatus("check-tests", payload, redacted.OK())
			}

			if scaffold {
				missingByFile := redactMissingByFile(testparity.GroupMissingTestsByFile(report))
				stubs := prescreens.RedactSecretsInText(testparity.RenderMissingTestStubsFromGroups(missingByFile))
				if stubs != "" {
					fmt.Fprint(a.Stdout, prescreens.RedactSecretsInText(sanitizeMultilineTerminalText(stubs)))
					if len(redacted.ParseErrors) > 0 || len(redacted.DocReaders) > 0 {
						errSummary := sanitizeTerminalText(fmt.Sprintf(
							"check-tests --scaffold completed with errors: parse_errors=%d doc_readers=%d",
							len(redacted.ParseErrors),
							len(redacted.DocReaders),
						))
						fmt.Fprintln(a.Stderr, errSummary)
						return &exitError{code: 1, reported: true}
					}
					return nil
				}
				printTable(a.Stdout, [][3]string{{"INFO", "scaffold", "no missing tests to scaffold"}})
				if !redacted.OK() {
					errSummary := sanitizeTerminalText(fmt.Sprintf(
						"check-tests --scaffold found non-missing parity issues: extra=%d wrong_section=%d duplicates=%d doc_readers=%d parse_errors=%d",
						len(redacted.Extra),
						len(redacted.WrongSection),
						len(redacted.Duplicates),
						len(redacted.DocReaders),
						len(redacted.ParseErrors),
					))
					fmt.Fprintln(a.Stderr, errSummary)
					return &exitError{code: 1, reported: true}
				}
				return nil
			}

			summary := fmt.Sprintf(
				"discovered=%d documented=%d missing=%d extra=%d wrong_section=%d duplicates=%d doc_readers=%d parse_errors=%d",
				redacted.DiscoveredCount,
				redacted.DocumentedCount,
				len(redacted.Missing),
				len(redacted.Extra),
				len(redacted.WrongSection),
				len(redacted.Duplicates),
				len(redacted.DocReaders),
				len(redacted.ParseErrors),
			)
			rows := make([][3]string, 0, 2+len(redacted.ParseErrors)+len(redacted.Missing)+len(redacted.Extra)+len(redacted.WrongSection)+len(redacted.Duplicates)+len(redacted.DocReaders))
			rows = append(rows, [3]string{passOrFail(redacted.OK()), "tests_parity", summary})
			for _, errMsg := range redacted.ParseErrors {
				rows = append(rows, [3]string{"FAIL", "parse_error", errMsg})
			}
			for _, item := range redacted.Missing {
				rows = append(rows, [3]string{"FAIL", "missing", item})
			}
			for _, item := range redacted.Extra {
				rows = append(rows, [3]string{"FAIL", "extra", item})
			}
			for _, ws := range redacted.WrongSection {
				rows = append(rows, [3]string{
					"FAIL",
					"wrong_section",
					fmt.Sprintf("%s: code=%s, doc=%s (line %d)", ws.Name, ws.ActualFile, ws.DocumentedFile, ws.DocLine),
				})
			}
			for _, dup := range redacted.Duplicates {
				rows = append(rows, [3]string{"FAIL", "duplicate", dup})
			}
			for _, dr := range redacted.DocReaders {
				rows = append(rows, [3]string{
					"FAIL",
					"doc_reader",
					fmt.Sprintf("%s::%s (line %d, %s) reads %s", dr.File, dr.TestName, dr.Line, dr.Language, dr.DocRef),
				})
			}
			if redacted.DiscoveredCount == 0 && len(redacted.UnsupportedTestFiles) > 0 {
				sampleSlice := redacted.UnsupportedTestFiles
				if len(sampleSlice) > 3 {
					sampleSlice = sampleSlice[:3]
				}
				sample := strings.Join(sampleSlice, ", ")
				rows = append(rows, [3]string{
					"WARN",
					"unsupported_lang",
					fmt.Sprintf(
						"0 supported tests discovered, but %d unsupported test file(s) found (%s); check-tests currently parses %s (disable parity checks via bar.require_tests_doc_parity = false)",
						len(redacted.UnsupportedTestFiles),
						sample,
						testparsers.SupportedLanguageSummary(),
					),
				})
			}
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK())
		},
	}

	cmd.Flags().StringVar(&testsDocFlag, "tests-doc", "", "Path to tests doc (default: config or docs/tests.md).")
	cmd.Flags().StringArrayVar(&testRootsRaw, "test-roots", nil, "Relative test root directories (default: config or tests).")
	cmd.Flags().StringArrayVar(&ignoreGlobsRaw, "ignore-globs", nil, "Glob patterns excluded from test discovery (overrides config).")
	cmd.Flags().BoolVar(&noDocReaderCheck, "no-doc-reader-check", false, "Skip scanning tests across supported languages for repo Markdown doc file reads.")
	cmd.Flags().BoolVar(&docReadersOnly, "doc-readers-only", false, "Run only the universal doc-reader check without requiring .stewardkit.toml or docs/tests.md.")
	cmd.Flags().BoolVar(&scaffold, "scaffold", false, "Emit ready-to-paste docs/tests.md Markdown stubs for missing tests in source order.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output test parity results as JSON.")
	return cmd
}
