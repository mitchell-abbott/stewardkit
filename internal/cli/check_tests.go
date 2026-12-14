package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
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

			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			repo, err := config.FindRepoRoot(repoArg)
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
				ok := len(docReaders) == 0 && len(parseErrors) == 0
				if asJSON {
					if docReaders == nil {
						docReaders = []testparsers.DocReaderFinding{}
					}
					if parseErrors == nil {
						parseErrors = []string{}
					}
					payload := checkTestsDocReadersJSONPayload{
						OK:          ok,
						Mode:        "doc-readers-only",
						Repo:        repo,
						DocReaders:  docReaders,
						ParseErrors: parseErrors,
					}
					if err := emitJSON(a.Stdout, payload); err != nil {
						return a.emitError("check-tests", err, false)
					}
					if !ok {
						return &exitError{code: 1, reported: true}
					}
					return nil
				}

				summary := fmt.Sprintf("doc_readers=%d parse_errors=%d", len(docReaders), len(parseErrors))
				rows := make([][3]string, 0, 1+len(parseErrors)+len(docReaders))
				rows = append(rows, [3]string{passOrFail(ok), "doc_readers", summary})
				for _, errMsg := range parseErrors {
					rows = append(rows, [3]string{"FAIL", "parse_error", errMsg})
				}
				for _, dr := range docReaders {
					rows = append(rows, [3]string{
						"FAIL",
						"doc_reader",
						fmt.Sprintf("%s::%s (line %d, %s) reads %s", dr.File, dr.TestName, dr.Line, dr.Language, dr.DocRef),
					})
				}
				printTable(a.Stdout, rows)
				if !ok {
					return &exitError{code: 1, reported: true}
				}
				return nil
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

			if asJSON {
				payload := checkTestsJSONPayload{
					OK:                   report.OK(),
					Repo:                 repo,
					TestsDoc:             docsTests,
					Discovered:           report.DiscoveredCount,
					Documented:           report.DocumentedCount,
					Missing:              report.Missing,
					Extra:                report.Extra,
					WrongSection:         report.WrongSection,
					Duplicates:           report.Duplicates,
					DocReaders:           report.DocReaders,
					ParseErrors:          report.ParseErrors,
					UnsupportedTestFiles: report.UnsupportedTestFiles,
				}
				if scaffold {
					missingByFile := testparity.GroupMissingTestsByFile(report)
					stubs := testparity.RenderMissingTestStubsFromGroups(missingByFile)
					payload.ScaffoldMarkdown = &stubs
					payload.MissingByFile = &missingByFile
					if err := emitJSON(a.Stdout, payload); err != nil {
						return a.emitError("check-tests", err, false)
					}
					if stubs != "" {
						if len(report.ParseErrors) == 0 && len(report.DocReaders) == 0 {
							return nil
						}
						return &exitError{code: 1, reported: true}
					}
					if !report.OK() {
						return &exitError{code: 1, reported: true}
					}
					return nil
				}

				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("check-tests", err, false)
				}
				if !report.OK() {
					return &exitError{code: 1, reported: true}
				}
				return nil
			}

			if scaffold {
				missingByFile := testparity.GroupMissingTestsByFile(report)
				stubs := testparity.RenderMissingTestStubsFromGroups(missingByFile)
				if stubs != "" {
					fmt.Fprint(a.Stdout, sanitizeMultilineTerminalText(stubs))
					if len(report.ParseErrors) > 0 || len(report.DocReaders) > 0 {
						errSummary := sanitizeTerminalText(fmt.Sprintf(
							"check-tests --scaffold completed with errors: parse_errors=%d doc_readers=%d",
							len(report.ParseErrors),
							len(report.DocReaders),
						))
						fmt.Fprintln(a.Stderr, errSummary)
						return &exitError{code: 1, reported: true}
					}
					return nil
				}
				printTable(a.Stdout, [][3]string{{"INFO", "scaffold", "no missing tests to scaffold"}})
				if !report.OK() {
					errSummary := sanitizeTerminalText(fmt.Sprintf(
						"check-tests --scaffold found non-missing parity issues: extra=%d wrong_section=%d duplicates=%d doc_readers=%d parse_errors=%d",
						len(report.Extra),
						len(report.WrongSection),
						len(report.Duplicates),
						len(report.DocReaders),
						len(report.ParseErrors),
					))
					fmt.Fprintln(a.Stderr, errSummary)
					return &exitError{code: 1, reported: true}
				}
				return nil
			}

			summary := fmt.Sprintf(
				"discovered=%d documented=%d missing=%d extra=%d wrong_section=%d duplicates=%d doc_readers=%d parse_errors=%d",
				report.DiscoveredCount,
				report.DocumentedCount,
				len(report.Missing),
				len(report.Extra),
				len(report.WrongSection),
				len(report.Duplicates),
				len(report.DocReaders),
				len(report.ParseErrors),
			)
			rows := make([][3]string, 0, 2+len(report.ParseErrors)+len(report.Missing)+len(report.Extra)+len(report.WrongSection)+len(report.Duplicates)+len(report.DocReaders))
			rows = append(rows, [3]string{passOrFail(report.OK()), "tests_parity", summary})
			for _, errMsg := range report.ParseErrors {
				rows = append(rows, [3]string{"FAIL", "parse_error", errMsg})
			}
			for _, item := range report.Missing {
				rows = append(rows, [3]string{"FAIL", "missing", item})
			}
			for _, item := range report.Extra {
				rows = append(rows, [3]string{"FAIL", "extra", item})
			}
			for _, ws := range report.WrongSection {
				rows = append(rows, [3]string{
					"FAIL",
					"wrong_section",
					fmt.Sprintf("%s: code=%s, doc=%s (line %d)", ws.Name, ws.ActualFile, ws.DocumentedFile, ws.DocLine),
				})
			}
			for _, dup := range report.Duplicates {
				rows = append(rows, [3]string{"FAIL", "duplicate", dup})
			}
			for _, dr := range report.DocReaders {
				rows = append(rows, [3]string{
					"FAIL",
					"doc_reader",
					fmt.Sprintf("%s::%s (line %d, %s) reads %s", dr.File, dr.TestName, dr.Line, dr.Language, dr.DocRef),
				})
			}
			if report.DiscoveredCount == 0 && len(report.UnsupportedTestFiles) > 0 {
				sampleSlice := report.UnsupportedTestFiles
				if len(sampleSlice) > 3 {
					sampleSlice = sampleSlice[:3]
				}
				sample := strings.Join(sampleSlice, ", ")
				rows = append(rows, [3]string{
					"WARN",
					"unsupported_lang",
					fmt.Sprintf(
						"0 supported tests discovered, but %d unsupported test file(s) found (%s); check-tests currently parses %s (disable parity checks via bar.require_tests_doc_parity = false)",
						len(report.UnsupportedTestFiles),
						sample,
						testparsers.SupportedLanguageSummary(),
					),
				})
			}
			printTable(a.Stdout, rows)
			if !report.OK() {
				return &exitError{code: 1, reported: true}
			}
			return nil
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
