package sweepprep

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// SimplifyProofAction constants name the supported `stewardkit simplify-proof` modes.
const (
	SimplifyProofActionSaveBaseline = "save-baseline-tests"
	SimplifyProofActionVerifyPost   = "verify-post-tests"
	SimplifyProofActionStatus       = "status"
	SimplifyProofActionClear        = "clear"
)

const (
	simplifyProofSchemaVersion             = 1
	simplifyProofStoreDirPerm  os.FileMode = 0o700
	simplifyProofStoreFilePerm os.FileMode = 0o600
	maxSimplifyProofBytes      int64       = 256 * 1024
	maxSimplifyProofTimeoutSec             = 3600
	simplifyProofStoreSubdir               = "simplify-proof"
	simplifyProofFileName                  = "proof.json"
)

var simplifyProofSHA256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// SimplifyProofOptions configures RunSimplifyProof (`stewardkit simplify-proof`).
type SimplifyProofOptions struct {
	Action         string
	TestCmd        *string
	TestTimeoutSec *int
	HomeDir        string
	Env            map[string]string
	Platform       string
}

// SimplifyProofRecord is the persisted external pre/post refactoring test proof
// stored at `$XDG_STATE_HOME/stewardkit/repos/<repo-id>/simplify-proof/proof.json`.
type SimplifyProofRecord struct {
	SchemaVersion       int      `json:"schema_version"`
	RepoID              string   `json:"repo_id"`
	Command             []string `json:"command"`
	CommandSHA256       string   `json:"command_sha256"`
	BaselineHeadSHA     string   `json:"baseline_head_sha"`
	BaselinePassed      bool     `json:"baseline_passed"`
	BaselineExitCode    int      `json:"baseline_exit_code"`
	BaselineDurationSec float64  `json:"baseline_duration_sec"`
	BaselineRecordedAt  string   `json:"baseline_recorded_at"`
	PostHeadSHA         string   `json:"post_head_sha"`
	PostVerified        bool     `json:"post_verified"`
	PostExitCode        int      `json:"post_exit_code"`
	PostDurationSec     float64  `json:"post_duration_sec"`
	PostVerifiedAt      string   `json:"post_verified_at"`
}

// RedactedCopy returns a deep, non-mutating copy of SimplifyProofRecord with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (r SimplifyProofRecord) RedactedCopy() SimplifyProofRecord {
	return SimplifyProofRecord{
		SchemaVersion:       r.SchemaVersion,
		RepoID:              prescreens.RedactSecretsInText(r.RepoID),
		Command:             prescreens.RedactStringSlice(r.Command),
		CommandSHA256:       prescreens.RedactSecretsInText(r.CommandSHA256),
		BaselineHeadSHA:     prescreens.RedactSecretsInText(r.BaselineHeadSHA),
		BaselinePassed:      r.BaselinePassed,
		BaselineExitCode:    r.BaselineExitCode,
		BaselineDurationSec: r.BaselineDurationSec,
		BaselineRecordedAt:  prescreens.RedactSecretsInText(r.BaselineRecordedAt),
		PostHeadSHA:         prescreens.RedactSecretsInText(r.PostHeadSHA),
		PostVerified:        r.PostVerified,
		PostExitCode:        r.PostExitCode,
		PostDurationSec:     r.PostDurationSec,
		PostVerifiedAt:      prescreens.RedactSecretsInText(r.PostVerifiedAt),
	}
}

// MarshalJSON serializes SimplifyProofRecord with SetEscapeHTML(false),
// guaranteed non-nil slices, and defense-in-depth secret redaction.
func (r SimplifyProofRecord) MarshalJSON() ([]byte, error) {
	type simplifyProofRecordAlias SimplifyProofRecord
	return prescreens.MarshalJSONNoEscape(simplifyProofRecordAlias(r.RedactedCopy()))
}

// SimplifyProofReport is the structured result returned by RunSimplifyProof.
type SimplifyProofReport struct {
	OK         bool                 `json:"ok"`
	Mode       string               `json:"mode"`
	Action     string               `json:"action"`
	Repo       string               `json:"repo"`
	ProofPath  string               `json:"proof_path"`
	Exists     bool                 `json:"exists"`
	Verified   bool                 `json:"verified"`
	Record     *SimplifyProofRecord `json:"record"`
	TestResult *TestRunResult       `json:"test_result"`
	Checks     []checks.CheckResult `json:"checks"`
	Detail     string               `json:"detail"`
}

// RedactedCopy returns a deep, non-mutating copy of SimplifyProofReport with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (r SimplifyProofReport) RedactedCopy() SimplifyProofReport {
	var recCopy *SimplifyProofRecord
	if r.Record != nil {
		c := r.Record.RedactedCopy()
		recCopy = &c
	}
	var trCopy *TestRunResult
	if r.TestResult != nil {
		c := r.TestResult.redactedCopy()
		trCopy = &c
	}
	return SimplifyProofReport{
		OK:         r.OK,
		Mode:       prescreens.RedactSecretsInText(r.Mode),
		Action:     prescreens.RedactSecretsInText(r.Action),
		Repo:       prescreens.RedactSecretsInText(r.Repo),
		ProofPath:  prescreens.RedactSecretsInText(r.ProofPath),
		Exists:     r.Exists,
		Verified:   r.Verified,
		Record:     recCopy,
		TestResult: trCopy,
		Checks:     prescreens.RedactCheckResults(r.Checks),
		Detail:     prescreens.RedactSecretsInText(r.Detail),
	}
}

// MarshalJSON serializes SimplifyProofReport with SetEscapeHTML(false),
// guaranteed non-nil slices, and defense-in-depth secret redaction.
func (r SimplifyProofReport) MarshalJSON() ([]byte, error) {
	type simplifyProofReportAlias SimplifyProofReport
	return prescreens.MarshalJSONNoEscape(simplifyProofReportAlias(r.RedactedCopy()))
}

type simplifyProofStoreLoc struct {
	stateBase string
	repoID    string
	storeDir  string
	proofPath string
}

type simplifyProofContext struct {
	repoRoot   string
	cfg        *config.Config
	loc        simplifyProofStoreLoc
	timeoutSec int
}

// RunSimplifyProof manages zero-footprint external pre/post refactoring test
// proof records (`save-baseline-tests`, `verify-post-tests`, `status`, `clear`).
func RunSimplifyProof(ctx context.Context, repoDir string, opts SimplifyProofOptions) (SimplifyProofReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	action, timeoutSec, err := validateSimplifyProofOptions(opts)
	if err != nil {
		return SimplifyProofReport{}, err
	}

	repoRoot, resolvedHome, cfg, err := resolveSimplifyProofRepoAndConfig(ctx, repoDir, opts)
	if err != nil {
		return SimplifyProofReport{}, err
	}
	if cfg.Mode == config.ModeExcluded {
		return SimplifyProofReport{}, &SweepPrepError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}

	resolveOpts := config.ResolveOptions{
		HomeDir:  resolvedHome,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	loc, err := resolveSimplifyProofStore(repoRoot, cfg.Mode, resolveOpts)
	if err != nil {
		return SimplifyProofReport{}, err
	}

	pctx := simplifyProofContext{
		repoRoot:   repoRoot,
		cfg:        cfg,
		loc:        loc,
		timeoutSec: timeoutSec,
	}

	switch action {
	case SimplifyProofActionSaveBaseline:
		return runSimplifyProofSaveBaseline(ctx, pctx, opts.TestCmd)
	case SimplifyProofActionVerifyPost:
		return runSimplifyProofVerifyPost(ctx, pctx, opts.TestCmd)
	case SimplifyProofActionStatus:
		return runSimplifyProofStatus(pctx)
	default:
		return runSimplifyProofClear(pctx)
	}
}

func validateSimplifyProofOptions(opts SimplifyProofOptions) (string, int, error) {
	action := strings.TrimSpace(opts.Action)
	if action == "" {
		action = SimplifyProofActionStatus
	}
	switch action {
	case SimplifyProofActionSaveBaseline,
		SimplifyProofActionVerifyPost,
		SimplifyProofActionStatus,
		SimplifyProofActionClear:
	default:
		return "", 0, &SweepPrepError{
			Msg: fmt.Sprintf("invalid simplify-proof action %q (expected save-baseline-tests, verify-post-tests, status, or clear)", prescreens.RedactSecretsInText(action)),
		}
	}

	timeoutSec := defaultTestTimeoutSec
	if opts.TestTimeoutSec != nil {
		timeoutSec = *opts.TestTimeoutSec
	}
	if timeoutSec < 1 || timeoutSec > maxSimplifyProofTimeoutSec {
		return "", 0, &SweepPrepError{
			Msg: fmt.Sprintf("test timeout must be between 1 and %d seconds (got %d)", maxSimplifyProofTimeoutSec, timeoutSec),
		}
	}
	return action, timeoutSec, nil
}

func resolveSimplifyProofRepoAndConfig(
	ctx context.Context,
	repoDir string,
	opts SimplifyProofOptions,
) (repoRoot, resolvedHome string, cfg *config.Config, err error) {
	expandedRepo, err := config.ExpandUser(repoDir)
	if err != nil {
		return "", "", nil, &SweepPrepError{
			Msg: fmt.Sprintf("unable to expand repository root: %s", prescreens.RedactSecretsInText(err.Error())),
			Err: err,
		}
	}
	repoRoot, err = fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		return "", "", nil, &SweepPrepError{
			Msg: fmt.Sprintf("unable to resolve repository root: %s", prescreens.RedactSecretsInText(err.Error())),
			Err: err,
		}
	}
	resolvedHome = opts.HomeDir
	if resolvedHome != "" {
		expandedHome, herr := config.ExpandUser(resolvedHome)
		if herr != nil {
			return "", "", nil, &SweepPrepError{
				Msg: fmt.Sprintf("unable to expand home directory: %s", prescreens.RedactSecretsInText(herr.Error())),
				Err: herr,
			}
		}
		resolvedHome = expandedHome
	}
	resolvedCfg, err := config.ResolveWithSources(ctx, repoRoot, config.LoadOptions{
		HomeDir:  resolvedHome,
		Env:      opts.Env,
		Platform: opts.Platform,
	})
	if err != nil {
		return "", "", nil, err
	}
	return repoRoot, resolvedHome, resolvedCfg.Config, nil
}

func resolveSimplifyProofStore(repoRoot, mode string, resolveOpts config.ResolveOptions) (simplifyProofStoreLoc, error) {
	storeRepo := repoRoot
	if mode == config.ModeGlobal {
		if gitRoot := gitutil.FindGitRootPureFS(repoRoot); gitRoot != "" {
			storeRepo = gitRoot
		}
	}
	stateBase, err := config.ExternalStateBase(resolveOpts)
	if err != nil {
		return simplifyProofStoreLoc{}, &SweepPrepError{
			Msg: fmt.Sprintf("unable to resolve external state directory: %s", prescreens.RedactSecretsInText(err.Error())),
			Err: err,
		}
	}
	extDir, err := config.ExternalStateDir(storeRepo, resolveOpts)
	if err != nil {
		return simplifyProofStoreLoc{}, &SweepPrepError{
			Msg: fmt.Sprintf("unable to resolve external repo state directory: %s", prescreens.RedactSecretsInText(err.Error())),
			Err: err,
		}
	}
	repoID := filepath.Base(extDir)
	if repoID == "" || repoID == "." || repoID == ".." || strings.ContainsAny(repoID, `/\`) {
		return simplifyProofStoreLoc{}, &SweepPrepError{
			Msg: fmt.Sprintf("invalid derived repo_id %q", prescreens.RedactSecretsInText(repoID)),
		}
	}
	storeDir := fsutil.JoinPreservingRawSegments(extDir, []string{simplifyProofStoreSubdir})
	return simplifyProofStoreLoc{
		stateBase: stateBase,
		repoID:    repoID,
		storeDir:  storeDir,
		proofPath: filepath.Join(storeDir, simplifyProofFileName),
	}, nil
}

func bestEffortSimplifyHeadSHA(ctx context.Context, repoRoot string) string {
	res, err := gitutil.RunGit(ctx, repoRoot, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	if err != nil {
		return ""
	}
	sha := strings.TrimSpace(res.Stdout)
	if !oidHexRE.MatchString(sha) {
		return ""
	}
	return sha
}

func resolveSimplifyTestArgv(cfg *config.Config, testCmd *string) ([]string, string, error) {
	var argv []string
	if testCmd != nil {
		var err error
		argv, err = splitTestCmd(*testCmd, runtime.GOOS != "windows")
		if err != nil {
			return nil, "", err
		}
	} else {
		argv = make([]string, len(cfg.Tests.Command))
		copy(argv, cfg.Tests.Command)
	}
	if len(argv) == 0 {
		return nil, "", &SweepPrepError{
			Msg: "no test command configured; pass --test-cmd <cmd> or set [stewardkit.tests].command in .stewardkit.toml",
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(argv, "\x00")))
	return argv, hex.EncodeToString(sum[:]), nil
}

func testExitCodeOrMinusOne(ec *int) int {
	if ec == nil {
		return -1
	}
	return *ec
}

func loadSimplifyProofRecord(loc simplifyProofStoreLoc) (*SimplifyProofRecord, string, bool, error) {
	storeRoot, storeAbs, openErr := fsutil.OpenVerifiedSegmentsInRoot(
		loc.stateBase,
		[]string{"stewardkit", "repos", loc.repoID, simplifyProofStoreSubdir},
	)
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return nil, loc.proofPath, false, nil
		}
		return nil, loc.proofPath, false, &SweepPrepError{
			Msg: fmt.Sprintf("unable to open simplify proof store: %s", prescreens.RedactSecretsInText(openErr.Error())),
			Err: openErr,
		}
	}
	defer storeRoot.Close()

	fullPath := filepath.Join(storeAbs, simplifyProofFileName)
	rawText, readErr := fsutil.ReadRegularUTF8InOpenRoot(storeRoot, simplifyProofFileName, fullPath, maxSimplifyProofBytes)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return nil, fullPath, false, nil
		}
		return nil, fullPath, false, &SweepPrepError{
			Msg: fmt.Sprintf("unable to read simplify proof %s: %s", prescreens.RedactSecretsInText(fullPath), prescreens.RedactSecretsInText(readErr.Error())),
			Err: readErr,
		}
	}

	var rec SimplifyProofRecord
	if uerr := json.Unmarshal([]byte(rawText), &rec); uerr != nil {
		return nil, fullPath, false, &SweepPrepError{
			Msg: fmt.Sprintf("corrupt simplify proof JSON at %s: %s", prescreens.RedactSecretsInText(fullPath), prescreens.RedactSecretsInText(uerr.Error())),
			Err: uerr,
		}
	}
	if err := validateLoadedSimplifyProofRecord(&rec, loc.repoID, fullPath); err != nil {
		return nil, fullPath, false, err
	}
	return &rec, fullPath, true, nil
}

func validateLoadedSimplifyProofRecord(rec *SimplifyProofRecord, expectedRepoID, fullPath string) error {
	if rec.SchemaVersion != simplifyProofSchemaVersion {
		return &SweepPrepError{
			Msg: fmt.Sprintf("unsupported simplify proof schema_version %d at %s", rec.SchemaVersion, prescreens.RedactSecretsInText(fullPath)),
		}
	}
	if rec.RepoID != expectedRepoID {
		return &SweepPrepError{
			Msg: fmt.Sprintf("simplify proof repo_id mismatch at %s", prescreens.RedactSecretsInText(fullPath)),
		}
	}
	if !simplifyProofSHA256RE.MatchString(rec.CommandSHA256) {
		return &SweepPrepError{
			Msg: fmt.Sprintf("invalid simplify proof command_sha256 at %s", prescreens.RedactSecretsInText(fullPath)),
		}
	}
	if rec.Command == nil {
		rec.Command = []string{}
	}
	return nil
}

func saveSimplifyProofRecord(loc simplifyProofStoreLoc, rec SimplifyProofRecord) (string, error) {
	resolvedBase, err := fsutil.ValidateDirPathNoSymlinkLeaf(loc.stateBase)
	if err != nil {
		return "", &SweepPrepError{
			Msg: fmt.Sprintf("invalid simplify proof state directory %q: %s", prescreens.RedactSecretsInText(loc.stateBase), prescreens.RedactSecretsInText(err.Error())),
			Err: err,
		}
	}
	storeRoot, storeAbs, err := fsutil.EnsureVerifiedSegmentsInRoot(
		resolvedBase,
		[]string{"stewardkit", "repos", loc.repoID, simplifyProofStoreSubdir},
		simplifyProofStoreDirPerm,
	)
	if err != nil {
		return "", &SweepPrepError{
			Msg: fmt.Sprintf("unable to prepare simplify proof store: %s", prescreens.RedactSecretsInText(err.Error())),
			Err: err,
		}
	}
	_ = storeRoot.Close()

	payload, merr := prescreens.MarshalJSONNoEscape(rec.RedactedCopy())
	if merr != nil {
		return "", &SweepPrepError{
			Msg: fmt.Sprintf("unable to encode simplify proof JSON: %s", prescreens.RedactSecretsInText(merr.Error())),
			Err: merr,
		}
	}
	payload = append(payload, '\n')

	relPath := path.Join("stewardkit", "repos", loc.repoID, simplifyProofStoreSubdir, simplifyProofFileName)
	if werr := fsutil.WriteFileAtomicInRoot(resolvedBase, relPath, payload, simplifyProofStoreFilePerm); werr != nil {
		return "", &SweepPrepError{
			Msg: fmt.Sprintf("unable to persist simplify proof: %s", prescreens.RedactSecretsInText(werr.Error())),
			Err: werr,
		}
	}
	return filepath.Join(storeAbs, simplifyProofFileName), nil
}

func removeSimplifyProofRecord(loc simplifyProofStoreLoc) (bool, string, error) {
	storeRoot, storeAbs, openErr := fsutil.OpenVerifiedSegmentsInRoot(
		loc.stateBase,
		[]string{"stewardkit", "repos", loc.repoID, simplifyProofStoreSubdir},
	)
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return false, loc.proofPath, nil
		}
		return false, loc.proofPath, &SweepPrepError{
			Msg: fmt.Sprintf("unable to open simplify proof store: %s", prescreens.RedactSecretsInText(openErr.Error())),
			Err: openErr,
		}
	}
	defer storeRoot.Close()

	fullPath := filepath.Join(storeAbs, simplifyProofFileName)
	info, statErr := storeRoot.Lstat(simplifyProofFileName)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return false, fullPath, nil
		}
		return false, fullPath, &SweepPrepError{
			Msg: fmt.Sprintf("unable to inspect simplify proof %s: %s", prescreens.RedactSecretsInText(fullPath), prescreens.RedactSecretsInText(statErr.Error())),
			Err: statErr,
		}
	}
	if fsutil.IsInfoSymlinkOrJunction(info) || !info.Mode().IsRegular() {
		return false, fullPath, &SweepPrepError{
			Msg: fmt.Sprintf("refusing to remove non-regular or symlinked simplify proof at %s", prescreens.RedactSecretsInText(fullPath)),
		}
	}
	if rmErr := storeRoot.Remove(simplifyProofFileName); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		return false, fullPath, &SweepPrepError{
			Msg: fmt.Sprintf("unable to remove simplify proof %s: %s", prescreens.RedactSecretsInText(fullPath), prescreens.RedactSecretsInText(rmErr.Error())),
			Err: rmErr,
		}
	}
	return true, fullPath, nil
}

func runSimplifyProofSaveBaseline(
	ctx context.Context,
	pctx simplifyProofContext,
	testCmd *string,
) (SimplifyProofReport, error) {
	_, cmdHash, err := resolveSimplifyTestArgv(pctx.cfg, testCmd)
	if err != nil {
		return SimplifyProofReport{}, err
	}

	testRes, testCheck, err := runOptInTests(ctx, pctx.repoRoot, pctx.cfg, testCmd, pctx.timeoutSec)
	if err != nil {
		return SimplifyProofReport{}, err
	}
	testCheck.Name = "baseline_tests"

	if !testRes.Passed {
		_, removedPath, rmErr := removeSimplifyProofRecord(pctx.loc)
		if rmErr != nil {
			return SimplifyProofReport{}, rmErr
		}
		return SimplifyProofReport{
			OK:         false,
			Mode:       pctx.cfg.Mode,
			Action:     SimplifyProofActionSaveBaseline,
			Repo:       pctx.repoRoot,
			ProofPath:  removedPath,
			Exists:     false,
			Verified:   false,
			TestResult: testRes,
			Checks:     []checks.CheckResult{testCheck},
			Detail:     "baseline test command failed — green baseline proof was not saved",
		}, nil
	}

	rec := SimplifyProofRecord{
		SchemaVersion:       simplifyProofSchemaVersion,
		RepoID:              pctx.loc.repoID,
		Command:             testRes.Command,
		CommandSHA256:       cmdHash,
		BaselineHeadSHA:     bestEffortSimplifyHeadSHA(ctx, pctx.repoRoot),
		BaselinePassed:      true,
		BaselineExitCode:    testExitCodeOrMinusOne(testRes.ExitCode),
		BaselineDurationSec: testRes.DurationSec,
		BaselineRecordedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	savedPath, err := saveSimplifyProofRecord(pctx.loc, rec)
	if err != nil {
		return SimplifyProofReport{}, err
	}
	return SimplifyProofReport{
		OK:         true,
		Mode:       pctx.cfg.Mode,
		Action:     SimplifyProofActionSaveBaseline,
		Repo:       pctx.repoRoot,
		ProofPath:  savedPath,
		Exists:     true,
		Verified:   false,
		Record:     &rec,
		TestResult: testRes,
		Checks:     []checks.CheckResult{testCheck},
		Detail:     "saved green pre-refactor baseline test proof",
	}, nil
}

func verifyPostBaselineAndCommand(
	pctx simplifyProofContext,
	testCmd *string,
) (*SimplifyProofRecord, string, []checks.CheckResult, *SimplifyProofReport, error) {
	rec, fullPath, exists, err := loadSimplifyProofRecord(pctx.loc)
	if err != nil {
		return nil, "", nil, nil, err
	}
	if !exists || !rec.BaselinePassed {
		detail := "no green baseline test proof found — run 'stewardkit simplify-proof --save-baseline-tests' before refactoring"
		blocked := SimplifyProofReport{
			OK:        false,
			Mode:      pctx.cfg.Mode,
			Action:    SimplifyProofActionVerifyPost,
			Repo:      pctx.repoRoot,
			ProofPath: fullPath,
			Exists:    exists,
			Verified:  false,
			Record:    rec,
			Checks: []checks.CheckResult{
				{Name: "baseline_proof", Status: checks.StatusFail, Detail: detail},
			},
			Detail: detail,
		}
		return nil, fullPath, nil, &blocked, nil
	}

	baseCheck := checks.CheckResult{
		Name:   "baseline_proof",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("green baseline recorded at %s", rec.BaselineRecordedAt),
	}

	_, postHash, err := resolveSimplifyTestArgv(pctx.cfg, testCmd)
	if err != nil {
		return nil, "", nil, nil, err
	}
	if postHash != rec.CommandSHA256 {
		mismatchDetail := "post-refactor test command differs from saved baseline command; run the exact same test command to prove lossless equivalence"
		blocked := SimplifyProofReport{
			OK:        false,
			Mode:      pctx.cfg.Mode,
			Action:    SimplifyProofActionVerifyPost,
			Repo:      pctx.repoRoot,
			ProofPath: fullPath,
			Exists:    true,
			Verified:  false,
			Record:    rec,
			Checks: []checks.CheckResult{
				baseCheck,
				{Name: "command_match", Status: checks.StatusFail, Detail: mismatchDetail},
			},
			Detail: mismatchDetail,
		}
		return nil, fullPath, nil, &blocked, nil
	}

	preChecks := []checks.CheckResult{
		baseCheck,
		{
			Name:   "command_match",
			Status: checks.StatusPass,
			Detail: "post-refactor test command matches saved baseline command",
		},
	}
	return rec, fullPath, preChecks, nil, nil
}

func runSimplifyProofVerifyPost(
	ctx context.Context,
	pctx simplifyProofContext,
	testCmd *string,
) (SimplifyProofReport, error) {
	rec, _, preChecks, blocked, err := verifyPostBaselineAndCommand(pctx, testCmd)
	if err != nil {
		return SimplifyProofReport{}, err
	}
	if blocked != nil {
		return *blocked, nil
	}

	testRes, postCheck, err := runOptInTests(ctx, pctx.repoRoot, pctx.cfg, testCmd, pctx.timeoutSec)
	if err != nil {
		return SimplifyProofReport{}, err
	}
	postCheck.Name = "post_tests"
	allChecks := append(preChecks, postCheck)

	updated := *rec
	updated.PostHeadSHA = bestEffortSimplifyHeadSHA(ctx, pctx.repoRoot)
	updated.PostVerified = testRes.Passed
	updated.PostExitCode = testExitCodeOrMinusOne(testRes.ExitCode)
	updated.PostDurationSec = testRes.DurationSec
	updated.PostVerifiedAt = ""
	detail := "post-refactor test command failed — proof was not marked verified"
	if testRes.Passed {
		updated.PostVerifiedAt = time.Now().UTC().Format(time.RFC3339)
		detail = "post-refactor tests passed with matching baseline command"
	}

	savedPath, err := saveSimplifyProofRecord(pctx.loc, updated)
	if err != nil {
		return SimplifyProofReport{}, err
	}
	return SimplifyProofReport{
		OK:         testRes.Passed,
		Mode:       pctx.cfg.Mode,
		Action:     SimplifyProofActionVerifyPost,
		Repo:       pctx.repoRoot,
		ProofPath:  savedPath,
		Exists:     true,
		Verified:   testRes.Passed,
		Record:     &updated,
		TestResult: testRes,
		Checks:     allChecks,
		Detail:     detail,
	}, nil
}

func runSimplifyProofStatus(pctx simplifyProofContext) (SimplifyProofReport, error) {
	rec, fullPath, exists, err := loadSimplifyProofRecord(pctx.loc)
	if err != nil {
		return SimplifyProofReport{}, err
	}
	if !exists {
		return SimplifyProofReport{
			OK:        false,
			Mode:      pctx.cfg.Mode,
			Action:    SimplifyProofActionStatus,
			Repo:      pctx.repoRoot,
			ProofPath: fullPath,
			Exists:    false,
			Verified:  false,
			Checks: []checks.CheckResult{
				{Name: "baseline_proof", Status: checks.StatusFail, Detail: "no baseline test proof saved"},
				{Name: "post_proof", Status: checks.StatusFail, Detail: "post-refactor tests not verified"},
			},
			Detail: "no simplify proof saved",
		}, nil
	}

	baseCheck := checks.CheckResult{
		Name:   "baseline_proof",
		Status: checks.StatusFail,
		Detail: "baseline test proof is not green",
	}
	if rec.BaselinePassed {
		baseCheck.Status = checks.StatusPass
		baseCheck.Detail = fmt.Sprintf("green baseline saved at %s", rec.BaselineRecordedAt)
	}

	postCheck := checks.CheckResult{
		Name:   "post_proof",
		Status: checks.StatusFail,
		Detail: "post-refactor tests not yet verified",
	}
	if rec.PostVerified {
		postCheck.Status = checks.StatusPass
		postCheck.Detail = fmt.Sprintf("post-refactor tests verified at %s", rec.PostVerifiedAt)
	}

	verified := rec.BaselinePassed && rec.PostVerified
	detail := "baseline saved; post-refactor tests pending verification"
	if verified {
		detail = "pre- and post-refactor test proof verified"
	} else if !rec.BaselinePassed {
		detail = "baseline test proof is not green"
	}

	return SimplifyProofReport{
		OK:        verified,
		Mode:      pctx.cfg.Mode,
		Action:    SimplifyProofActionStatus,
		Repo:      pctx.repoRoot,
		ProofPath: fullPath,
		Exists:    true,
		Verified:  verified,
		Record:    rec,
		Checks:    []checks.CheckResult{baseCheck, postCheck},
		Detail:    detail,
	}, nil
}

func runSimplifyProofClear(pctx simplifyProofContext) (SimplifyProofReport, error) {
	removed, fullPath, err := removeSimplifyProofRecord(pctx.loc)
	if err != nil {
		return SimplifyProofReport{}, err
	}
	detail := "no simplify proof to clear"
	if removed {
		detail = "removed simplify proof"
	}
	return SimplifyProofReport{
		OK:        true,
		Mode:      pctx.cfg.Mode,
		Action:    SimplifyProofActionClear,
		Repo:      pctx.repoRoot,
		ProofPath: fullPath,
		Exists:    false,
		Verified:  false,
		Checks: []checks.CheckResult{
			{Name: "simplify_proof_clear", Status: checks.StatusPass, Detail: detail},
		},
		Detail: detail,
	}, nil
}
