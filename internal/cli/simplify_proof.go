package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/sweepprep"
)

func resolveSimplifyProofAction(saveBaseline, verifyPost, statusFlag, clearFlag bool) (string, error) {
	selected := 0
	action := sweepprep.SimplifyProofActionStatus
	if saveBaseline {
		selected++
		action = sweepprep.SimplifyProofActionSaveBaseline
	}
	if verifyPost {
		selected++
		action = sweepprep.SimplifyProofActionVerifyPost
	}
	if statusFlag {
		selected++
		action = sweepprep.SimplifyProofActionStatus
	}
	if clearFlag {
		selected++
		action = sweepprep.SimplifyProofActionClear
	}
	if selected > 1 {
		return "", errors.New("specify at most one of --save-baseline-tests, --verify-post-tests, --status, or --clear")
	}
	return action, nil
}

func (a *App) newSimplifyProofCommand() *cobra.Command {
	var (
		saveBaseline bool
		verifyPost   bool
		statusFlag   bool
		clearFlag    bool
		testCmdFlag  string
		timeoutSec   int
		common       homeJSONFlags
	)

	cmd := a.newRepoHomeCommand(
		"simplify-proof [repo]",
		"Record and verify identical green pre/post refactor test proof in external state.",
		"simplify-proof",
		&common,
		func(cmd *cobra.Command, homeDir, repo string) error {
			action, err := resolveSimplifyProofAction(saveBaseline, verifyPost, statusFlag, clearFlag)
			if err != nil {
				return a.emitError("simplify-proof", err, common.asJSON)
			}

			opts := sweepprep.SimplifyProofOptions{
				Action:         action,
				TestTimeoutSec: timeoutSec,
				HomeDir:        homeDir,
			}
			applyChangedFlag(cmd.Flags(), "test-cmd", testCmdFlag, &opts.TestCmd)

			report, err := sweepprep.RunSimplifyProof(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("simplify-proof", err, common.asJSON)
			}

			redacted := report.RedactedCopy()
			if common.asJSON {
				return a.emitCommandJSONStatus("simplify-proof", redacted, redacted.OK)
			}

			rows := redactedCheckRows(redacted.Checks, 2)
			summary := fmt.Sprintf(
				"action=%s, mode=%s, exists=%t, verified=%t — %s",
				redacted.Action,
				redacted.Mode,
				redacted.Exists,
				redacted.Verified,
				prescreens.RedactSecretsInText(redacted.Detail),
			)
			rows = append(rows,
				[3]string{"INFO", "simplify_proof", summary},
				[3]string{"INFO", "proof_path", sanitizeTerminalPath(redacted.ProofPath)},
			)
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	)

	cmd.Flags().BoolVar(&saveBaseline, "save-baseline-tests", false, "Run tests and persist green pre-refactor baseline proof to external state.")
	cmd.Flags().BoolVar(&verifyPost, "verify-post-tests", false, "Verify post-refactor tests pass with the exact saved baseline command.")
	cmd.Flags().BoolVar(&statusFlag, "status", false, "Show current pre/post refactor test proof status (default).")
	cmd.Flags().BoolVar(&clearFlag, "clear", false, "Remove the saved external simplify proof for this repository.")
	cmd.Flags().StringVar(&testCmdFlag, "test-cmd", "", "Test command to execute (default: configured [stewardkit.tests].command).")
	cmd.Flags().IntVar(&timeoutSec, "timeout", 300, "Test command timeout in seconds (1-3600).")
	common.bind(cmd.Flags(), "Output simplify-proof results as JSON.")
	return cmd
}
