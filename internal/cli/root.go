// Package cli implements StewardKit's Cobra-based command-line interface.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/version"
)

// SyncDriftChecker optionally checks whether managed harness instruction files
// in repoRoot are out of sync with cfg. Returns (driftedRelPaths, warningMessages).
type SyncDriftChecker func(repoRoot string, cfg *config.Config) ([]string, []string)

// App holds injectable I/O streams and optional command hooks for deterministic,
// in-process CLI execution and testing.
type App struct {
	Stdout           io.Writer
	Stderr           io.Writer
	SyncDriftChecker SyncDriftChecker
}

// NewApp constructs an App bound to stdout and stderr with live sync-drift checking enabled.
func NewApp(stdout, stderr io.Writer) *App {
	return &App{
		Stdout: stdout,
		Stderr: stderr,
		SyncDriftChecker: func(repoRoot string, cfg *config.Config) ([]string, []string) {
			return installer.CheckSyncDrift(context.Background(), repoRoot, cfg)
		},
	}
}

// Run executes the StewardKit CLI with args, writing to stdout/stderr, and returns an OS exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	return NewApp(stdout, stderr).Execute(args)
}

type exitError struct {
	code     int
	reported bool
	err      error
}

func (e *exitError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("exit status %d", e.code)
}

func (e *exitError) Unwrap() error {
	return e.err
}

// NewRootCommand builds the root Cobra command with all registered subcommands.
func (a *App) NewRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:           "stewardkit",
		Short:         "Multi-harness workflow orchestration, sweep, and test-parity toolkit.",
		Version:       version.Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetVersionTemplate("stewardkit {{.Version}}\n")
	root.SetOut(a.Stdout)
	root.SetErr(a.Stderr)

	// Enable Cobra's built-in shell completion command (bash, zsh, fish, powershell).
	root.InitDefaultCompletionCmd()

	root.AddCommand(
		a.newInstallGlobalCommand(),
		a.newInitCommand(),
		a.newConfigCommand(),
		a.newUserConfigCommand(),
		a.newScaffoldCICommand(),
		a.newSyncCommand(),
	)
	return root
}

// Execute parses args and executes the matched command, returning the process exit code.
func (a *App) Execute(args []string) int {
	cmd := a.NewRootCommand()
	cmd.SetArgs(args)

	if err := cmd.Execute(); err != nil {
		var ee *exitError
		if errors.As(err, &ee) {
			if !ee.reported && ee.err != nil {
				fmt.Fprintf(a.Stderr, "Error: %s\n", sanitizeTerminalText(ee.err.Error()))
			}
			return ee.code
		}
		fmt.Fprintf(a.Stderr, "Error: %s\n", sanitizeTerminalText(err.Error()))
		return 2
	}
	return 0
}

var (
	// Linear-time RE2 patterns stripping ANSI/C1 escapes, line-break controls,
	// and disallowed control / Unicode bidi override characters.
	ansiEscapeRE = regexp.MustCompile(
		`(?:\x1b\[[0-?]*[ -/]*[@-~]` +
			`|\x{009b}[0-?]*[ -/]*[@-~]` +
			`|\x1b\][^\x07\x1b\x{009c}]*(?:\x07|\x1b\\|\x{009c})?` +
			`|\x{009d}[^\x07\x1b\x{009c}]*(?:\x07|\x1b\\|\x{009c})?` +
			`|(?:\x1b[PX^_]|[\x{0090}\x{0098}\x{009e}\x{009f}])[^\x1b\x{009c}]*(?:\x1b\\|\x{009c})?` +
			`|\x1b[@-Z\\-_]` +
			`|\x1b)`,
	)
	lineBreakCtrlRE = regexp.MustCompile(`[\t\n\r\v\f\x{0085}\x{2028}\x{2029}]`)
	disallowedCtrlRE = regexp.MustCompile(
		`[\x00-\x08\x0e-\x1f\x7f-\x{0084}\x{0086}-\x{009f}\x{061c}\x{200e}\x{200f}\x{202a}-\x{202e}\x{2066}-\x{2069}]`,
	)
)

func sanitizeTerminalText(text string) string {
	cleaned := ansiEscapeRE.ReplaceAllString(text, "")
	cleaned = lineBreakCtrlRE.ReplaceAllString(cleaned, " ")
	cleaned = disallowedCtrlRE.ReplaceAllString(cleaned, "")
	return strings.Join(strings.Fields(cleaned), " ")
}

func sanitizeTerminalPath(p string) string {
	cleaned := ansiEscapeRE.ReplaceAllString(p, "")
	cleaned = lineBreakCtrlRE.ReplaceAllString(cleaned, " ")
	cleaned = disallowedCtrlRE.ReplaceAllString(cleaned, "")
	return cleaned
}

func emitJSON(w io.Writer, payload any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(payload); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

func (a *App) emitError(command string, err error, asJSON bool) error {
	if asJSON {
		_ = emitJSON(a.Stdout, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
	} else {
		fmt.Fprintf(a.Stderr, "FAIL  %s  %s\n", command, sanitizeTerminalText(err.Error()))
	}
	return &exitError{code: 1, reported: true, err: err}
}

func printTable(w io.Writer, rows [][3]string) {
	if len(rows) == 0 {
		return
	}
	sanitized := make([][3]string, len(rows))
	col1, col2 := 0, 0
	for i, r := range rows {
		s0 := sanitizeTerminalText(r[0])
		s1 := sanitizeTerminalText(r[1])
		s2 := sanitizeTerminalText(r[2])
		sanitized[i] = [3]string{s0, s1, s2}
		if n := utf8.RuneCountInString(s0); n > col1 {
			col1 = n
		}
		if n := utf8.RuneCountInString(s1); n > col2 {
			col2 = n
		}
	}
	for _, r := range sanitized {
		pad1 := strings.Repeat(" ", col1-utf8.RuneCountInString(r[0]))
		pad2 := strings.Repeat(" ", col2-utf8.RuneCountInString(r[1]))
		fmt.Fprintf(w, "%s%s  %s%s  %s\n", r[0], pad1, r[1], pad2, r[2])
	}
}

func formatJSONStringList(vals []string) string {
	if len(vals) == 0 {
		return "[]"
	}
	parts := make([]string, len(vals))
	for i, s := range vals {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(s)
		parts[i] = strings.TrimSuffix(buf.String(), "\n")
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func flattenCSV(values []string) []string {
	out := make([]string, 0, len(values))
	for _, item := range values {
		for _, part := range strings.Split(item, ",") {
			if cleaned := strings.TrimSpace(part); cleaned != "" {
				out = append(out, cleaned)
			}
		}
	}
	return out
}

func formatConfigValue(v any) string {
	switch val := v.(type) {
	case bool:
		if val {
			return "true"
		}
		return "false"
	case float64:
		return config.FormatFloat(val)
	case []string:
		return formatJSONStringList(val)
	case string:
		if val == "" {
			return `""`
		}
		return val
	default:
		return fmt.Sprintf("%v", val)
	}
}
