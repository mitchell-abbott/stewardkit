package gitutil

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

const (
	maxBatchHeaderLineBytes         = 512
	defaultMinBatchTotalBytes int64 = 32 * 1024 * 1024
)

// ErrBatchTotalBytesExceeded indicates StreamBlobsBatch stopped before reading
// a blob whose size would cause the aggregate bytes read across the batch to
// exceed BatchBlobOptions.MaxTotalBytes.
var ErrBatchTotalBytesExceeded = errors.New("staged blob batch aggregate size limit exceeded")

// StagedIndexEntry describes one deduplicated entry from `git ls-files -s -z`.
type StagedIndexEntry struct {
	GitPath string
	Mode    string
	OID     string
	Stage   int
	IsLink  bool
	NonReg  bool
}

// BatchBlob represents one object inspected or streamed by StreamBlobsBatch.
type BatchBlob struct {
	OID      string
	Found    bool
	ObjType  string // "blob", "missing", etc.
	Size     int64
	Oversize bool
	Content  []byte // nil when !Found || Oversize || ObjType != "blob"; owned by callback
}

// BatchBlobOptions configures byte caps for StreamBlobsBatch.
type BatchBlobOptions struct {
	MaxBlobBytes  int64 // required > 0
	MaxTotalBytes int64 // optional; defaults to max(4*MaxBlobBytes, 32<<20)
}

// IsGitIgnorecase reports whether git's core.ignorecase is enabled in
// gitToplevel, falling back to runtime.GOOS == "windows" when unset or
// unreadable.
func IsGitIgnorecase(ctx context.Context, gitToplevel string) bool {
	res, err := RunGit(ctx, gitToplevel, "config", "--bool", "--get", "core.ignorecase")
	if err != nil {
		return runtime.GOOS == "windows"
	}
	switch strings.ToLower(strings.TrimSpace(res.Stdout)) {
	case "true":
		return true
	case "false":
		return false
	default:
		return runtime.GOOS == "windows"
	}
}

// FormatLiteralPathspec wraps gitPath in a literal Git pathspec, adding icase
// magic when caseInsensitive is true.
func FormatLiteralPathspec(gitPath string, caseInsensitive bool) string {
	if caseInsensitive {
		return ":(icase,literal)" + gitPath
	}
	return ":(literal)" + gitPath
}

// FormatSubpathScope returns "." for empty or "." repo subpaths, and otherwise
// returns FormatLiteralPathspec(repoSubpath, caseInsensitive).
func FormatSubpathScope(repoSubpath string, caseInsensitive bool) string {
	if repoSubpath == "" || repoSubpath == "." {
		return "."
	}
	return FormatLiteralPathspec(repoSubpath, caseInsensitive)
}

// stagedEntryPrecedence returns a lower rank for higher-priority index stages:
// 0 (resolved) > 2 (ours) > 3 (theirs) > 1 (common ancestor).
func stagedEntryPrecedence(stage int) int {
	switch stage {
	case 0:
		return 0
	case 2:
		return 1
	case 3:
		return 2
	case 1:
		return 3
	default:
		return 4
	}
}

// ParseLsFilesStageEntries parses `git -c core.quotepath=false ls-files -s -z`
// output into deterministic GitPath-sorted entries, deduplicating multi-stage
// conflicts with strict stage precedence 0 > 2 > 3 > 1 and sticky IsLink/NonReg
// taint across all stages for the same GitPath.
func ParseLsFilesStageEntries(raw string) []StagedIndexEntry {
	if raw == "" {
		return []StagedIndexEntry{}
	}
	byPath := make(map[string]StagedIndexEntry)
	for _, rec := range strings.Split(raw, "\x00") {
		if rec == "" {
			continue
		}
		meta, gitPath, ok := strings.Cut(rec, "\t")
		if !ok || gitPath == "" {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) < 3 {
			continue
		}
		stage, err := strconv.Atoi(fields[2])
		if err != nil || stage < 0 || stage > 3 {
			continue
		}
		mode := fields[0]
		oid := fields[1]
		isLink := mode == "120000"
		nonReg := mode != "100644" && mode != "100755"
		incoming := StagedIndexEntry{
			GitPath: gitPath,
			Mode:    mode,
			OID:     oid,
			Stage:   stage,
			IsLink:  isLink,
			NonReg:  nonReg,
		}
		prev, exists := byPath[gitPath]
		if !exists {
			byPath[gitPath] = incoming
			continue
		}
		winner, loser := prev, incoming
		if stagedEntryPrecedence(incoming.Stage) < stagedEntryPrecedence(prev.Stage) {
			winner, loser = incoming, prev
		}
		winnerWasNonReg := winner.NonReg
		winner.IsLink = prev.IsLink || incoming.IsLink
		winner.NonReg = prev.NonReg || incoming.NonReg
		if winner.IsLink {
			winner.Mode = "120000"
		} else if !winnerWasNonReg && loser.NonReg && loser.Mode != "" {
			winner.Mode = loser.Mode
		}
		byPath[gitPath] = winner
	}
	out := make([]StagedIndexEntry, 0, len(byPath))
	for _, entry := range byPath {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].GitPath < out[j].GitPath
	})
	return out
}

// ListStagedEntries lists staged index entries matching gitPaths via
// `git -c core.quotepath=false ls-files -s -z -- <pathspec>...`, returning the
// deduplicated entries, raw stderr (for caller-owned error wrapping/redaction),
// and any execution error.
func ListStagedEntries(
	ctx context.Context,
	resolvedTop string,
	caseInsensitive bool,
	gitPaths ...string,
) ([]StagedIndexEntry, string, error) {
	if len(gitPaths) == 0 {
		return nil, "", errors.New("ListStagedEntries requires at least one git path")
	}
	args := make([]string, 0, 6+len(gitPaths))
	args = append(args, "-c", "core.quotepath=false", "ls-files", "-s", "-z", "--")
	for _, p := range gitPaths {
		if p == "" || strings.ContainsRune(p, 0) {
			return nil, "", errors.New("ListStagedEntries path must be non-empty and contain no NUL bytes")
		}
		args = append(args, FormatSubpathScope(p, caseInsensitive))
	}
	res, err := RunGit(ctx, resolvedTop, args...)
	if err != nil {
		return nil, res.Stderr, err
	}
	return ParseLsFilesStageEntries(res.Stdout), res.Stderr, nil
}

func normalizeBatchOptions(opts BatchBlobOptions) (int64, int64, error) {
	if opts.MaxBlobBytes <= 0 {
		return 0, 0, fmt.Errorf("MaxBlobBytes must be > 0 (got %d)", opts.MaxBlobBytes)
	}
	if opts.MaxTotalBytes < 0 {
		return 0, 0, fmt.Errorf("MaxTotalBytes must be >= 0 (got %d)", opts.MaxTotalBytes)
	}
	maxTotal := opts.MaxTotalBytes
	if maxTotal == 0 {
		if opts.MaxBlobBytes > math.MaxInt64/4 {
			maxTotal = math.MaxInt64
		} else {
			maxTotal = opts.MaxBlobBytes * 4
		}
		if maxTotal < defaultMinBatchTotalBytes {
			maxTotal = defaultMinBatchTotalBytes
		}
	}
	return opts.MaxBlobBytes, maxTotal, nil
}

func dedupAndValidateOIDs(oids []string) ([]string, error) {
	unique := make([]string, 0, len(oids))
	seen := make(map[string]bool, len(oids))
	for _, oid := range oids {
		if !commitOIDHexRE.MatchString(oid) {
			return nil, fmt.Errorf("invalid git object ID %q", SanitizeGitErrText(oid))
		}
		if !seen[oid] {
			seen[oid] = true
			unique = append(unique, oid)
		}
	}
	return unique, nil
}

func readBoundedHeaderLine(br *bufio.Reader, maxLen int) (string, error) {
	buf := make([]byte, 0, 128)
	for {
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && len(buf) > 0 {
				return strings.TrimSuffix(string(buf), "\r"), nil
			}
			return "", err
		}
		if b == '\n' {
			return strings.TrimSuffix(string(buf), "\r"), nil
		}
		if len(buf) >= maxLen {
			return "", fmt.Errorf("git cat-file header line exceeded %d bytes", maxLen)
		}
		buf = append(buf, b)
	}
}

func parseCatFileHeader(hdr, reqOID string) (found bool, objType string, size int64, err error) {
	fields := strings.Fields(hdr)
	if len(fields) == 2 && fields[1] == "missing" {
		if !strings.EqualFold(fields[0], reqOID) {
			return false, "", 0, fmt.Errorf("git cat-file OID mismatch %q != %q", SanitizeGitErrText(fields[0]), SanitizeGitErrText(reqOID))
		}
		return false, "missing", 0, nil
	}
	if len(fields) != 3 || !strings.EqualFold(fields[0], reqOID) {
		return false, "", 0, fmt.Errorf("unexpected git cat-file header %q", SanitizeGitErrText(hdr))
	}
	parsedSize, serr := strconv.ParseInt(fields[2], 10, 64)
	if serr != nil || parsedSize < 0 {
		return false, "", 0, fmt.Errorf("invalid object size in git cat-file header %q", SanitizeGitErrText(hdr))
	}
	return true, fields[1], parsedSize, nil
}

func buildOIDLinesInput(oids []string) string {
	var sb strings.Builder
	for _, oid := range oids {
		sb.WriteString(oid)
		sb.WriteByte('\n')
	}
	return sb.String()
}

type startedCatFileCmd struct {
	cmd        *exec.Cmd
	stdoutPipe io.ReadCloser
	stderr     *LimitedBuffer
	pt         *fsutil.ProcessTree
	stopKill   func() bool
	cancelRun  context.CancelFunc
}

func startCatFileCmd(ctx context.Context, gitExe, dir, modeFlag string, oids []string) (*startedCatFileCmd, error) {
	runCtx, cancelRun := context.WithCancel(ctx)
	cmd := exec.CommandContext(
		runCtx,
		gitExe,
		"-C", dir,
		"-c", "core.fsmonitor=false",
		"cat-file",
		modeFlag,
	)
	cmd.Env = CleanGitEnv()
	cmd.WaitDelay = DefaultWaitDelay
	fsutil.ConfigureProcessGroup(cmd)
	cmd.Stdin = strings.NewReader(buildOIDLinesInput(oids))

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		cancelRun()
		return nil, fmt.Errorf("git cat-file %s pipe error: %s", modeFlag, SanitizeGitErrText(err.Error()))
	}
	stderr := NewLimitedBuffer(DefaultMaxStderrBytes, nil, cancelRun)
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		_ = stdoutPipe.Close()
		cancelRun()
		return nil, fmt.Errorf("unable to start git cat-file %s: %s", modeFlag, SanitizeGitErrText(err.Error()))
	}
	pt, _ := fsutil.AttachProcessTree(cmd)
	var stopKill func() bool
	if pt != nil {
		stopKill = context.AfterFunc(runCtx, pt.Kill)
	}
	return &startedCatFileCmd{
		cmd:        cmd,
		stdoutPipe: stdoutPipe,
		stderr:     stderr,
		pt:         pt,
		stopKill:   stopKill,
		cancelRun:  cancelRun,
	}, nil
}

func (s *startedCatFileCmd) closeAndWait() error {
	_ = s.stdoutPipe.Close()
	waitErr := s.cmd.Wait()
	if s.stopKill != nil {
		s.stopKill()
	}
	if s.pt != nil {
		s.pt.Close()
	}
	s.cancelRun()
	return waitErr
}

func runCatFileBatchCheck(
	ctx context.Context,
	gitExe, dir string,
	oids []string,
	maxBlobBytes int64,
) (nonFetched []BatchBlob, fetchOIDs []string, err error) {
	proc, err := startCatFileCmd(ctx, gitExe, dir, "--batch-check", oids)
	if err != nil {
		return nil, nil, err
	}

	br := bufio.NewReaderSize(proc.stdoutPipe, 64*1024)
	var readErr error
	for _, reqOID := range oids {
		if ctxErr := ctx.Err(); ctxErr != nil {
			readErr = ctxErr
			proc.cancelRun()
			break
		}
		hdr, herr := readBoundedHeaderLine(br, maxBatchHeaderLineBytes)
		if herr != nil {
			readErr = fmt.Errorf("read git cat-file --batch-check header: %w", herr)
			proc.cancelRun()
			break
		}
		found, objType, size, perr := parseCatFileHeader(hdr, reqOID)
		if perr != nil {
			readErr = perr
			proc.cancelRun()
			break
		}
		if !found {
			nonFetched = append(nonFetched, BatchBlob{OID: reqOID, Found: false, ObjType: "missing"})
			continue
		}
		if objType != "blob" {
			nonFetched = append(nonFetched, BatchBlob{OID: reqOID, Found: true, ObjType: objType, Size: size})
			continue
		}
		if size > maxBlobBytes {
			nonFetched = append(nonFetched, BatchBlob{OID: reqOID, Found: true, ObjType: "blob", Size: size, Oversize: true})
			continue
		}
		fetchOIDs = append(fetchOIDs, reqOID)
	}

	waitErr := proc.closeAndWait()
	if readErr != nil {
		if errors.Is(readErr, context.Canceled) || errors.Is(readErr, context.DeadlineExceeded) {
			return nil, nil, readErr
		}
		return nil, nil, fmt.Errorf("git cat-file --batch-check failed: %s", FormatGitErrDetail(readErr, proc.stderr.String()))
	}
	if proc.stderr.Exceeded() {
		return nil, nil, fmt.Errorf("git cat-file --batch-check stderr exceeded %d bytes: %w", DefaultMaxStderrBytes, ErrOutputTooLarge)
	}
	if waitErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, ctxErr
		}
		return nil, nil, fmt.Errorf("git cat-file --batch-check failed: %s", FormatGitErrDetail(waitErr, proc.stderr.String()))
	}
	return nonFetched, fetchOIDs, nil
}

func readNextBatchBlob(
	br *bufio.Reader,
	reqOID string,
	maxBlobBytes, maxTotalBytes, totalRead int64,
) (BatchBlob, int64, error) {
	hdr, herr := readBoundedHeaderLine(br, maxBatchHeaderLineBytes)
	if herr != nil {
		return BatchBlob{}, totalRead, fmt.Errorf("read git cat-file --batch header: %w", herr)
	}
	found, objType, size, perr := parseCatFileHeader(hdr, reqOID)
	if perr != nil {
		return BatchBlob{}, totalRead, perr
	}
	if !found {
		return BatchBlob{OID: reqOID, Found: false, ObjType: "missing"}, totalRead, nil
	}
	if objType != "blob" {
		return BatchBlob{}, totalRead, fmt.Errorf("unexpected non-blob type %q for %s", SanitizeGitErrText(objType), SanitizeGitErrText(reqOID))
	}
	if size > maxBlobBytes {
		return BatchBlob{}, totalRead, fmt.Errorf("staged blob %s exceeded %d bytes (%d bytes): %w", SanitizeGitErrText(reqOID), maxBlobBytes, size, ErrOutputTooLarge)
	}
	if size > maxTotalBytes-totalRead {
		return BatchBlob{}, totalRead, fmt.Errorf("%w: next blob %s (%d bytes) exceeds %d-byte limit", ErrBatchTotalBytesExceeded, SanitizeGitErrText(reqOID), size, maxTotalBytes)
	}
	body := make([]byte, size)
	if size > 0 {
		if _, berr := io.ReadFull(br, body); berr != nil {
			return BatchBlob{}, totalRead, fmt.Errorf("read git cat-file --batch body: %w", berr)
		}
	}
	term, terr := br.ReadByte()
	if terr != nil {
		return BatchBlob{}, totalRead, fmt.Errorf("read git cat-file --batch delimiter: %w", terr)
	}
	if term != '\n' {
		return BatchBlob{}, totalRead, fmt.Errorf("invalid git cat-file --batch delimiter byte 0x%02x", term)
	}
	blob := BatchBlob{
		OID:     reqOID,
		Found:   true,
		ObjType: "blob",
		Size:    size,
		Content: body,
	}
	return blob, totalRead + size, nil
}

func streamCatFileBatch(
	ctx context.Context,
	gitExe, dir string,
	fetchOIDs []string,
	maxBlobBytes, maxTotalBytes int64,
	fn func(BatchBlob) (bool, error),
) error {
	proc, err := startCatFileCmd(ctx, gitExe, dir, "--batch", fetchOIDs)
	if err != nil {
		return err
	}

	br := bufio.NewReaderSize(proc.stdoutPipe, 64*1024)
	var (
		totalRead    int64
		readErr      error
		cbErr        error
		stoppedEarly bool
	)
	for _, reqOID := range fetchOIDs {
		if ctxErr := ctx.Err(); ctxErr != nil {
			readErr = ctxErr
			proc.cancelRun()
			break
		}
		blob, nextTotal, berr := readNextBatchBlob(br, reqOID, maxBlobBytes, maxTotalBytes, totalRead)
		if berr != nil {
			readErr = berr
			proc.cancelRun()
			break
		}
		totalRead = nextTotal
		keepGoing, err := fn(blob)
		if err != nil {
			cbErr = err
			stoppedEarly = true
			proc.cancelRun()
			break
		}
		if !keepGoing {
			stoppedEarly = true
			proc.cancelRun()
			break
		}
	}

	waitErr := proc.closeAndWait()
	if cbErr != nil {
		return cbErr
	}
	if stoppedEarly {
		return nil
	}
	if readErr != nil {
		if errors.Is(readErr, ErrBatchTotalBytesExceeded) ||
			errors.Is(readErr, ErrOutputTooLarge) ||
			errors.Is(readErr, context.Canceled) ||
			errors.Is(readErr, context.DeadlineExceeded) {
			return readErr
		}
		return fmt.Errorf("git cat-file --batch failed: %s", FormatGitErrDetail(readErr, proc.stderr.String()))
	}
	if proc.stderr.Exceeded() {
		return fmt.Errorf("git cat-file --batch stderr exceeded %d bytes: %w", DefaultMaxStderrBytes, ErrOutputTooLarge)
	}
	if waitErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("git cat-file --batch failed: %s", FormatGitErrDetail(waitErr, proc.stderr.String()))
	}
	return nil
}

// StreamBlobsBatch preflights oids via `git cat-file --batch-check` to classify
// missing, non-blob, and oversize objects without reading their bodies, then
// streams remaining valid blobs via bounded `git cat-file --batch`, invoking fn
// for each object and honoring per-blob, aggregate, cancellation, and early-stop
// limits.
func StreamBlobsBatch(
	ctx context.Context,
	dir string,
	oids []string,
	opts BatchBlobOptions,
	fn func(BatchBlob) (keepGoing bool, err error),
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if fn == nil {
		return errors.New("blob callback must not be nil")
	}
	maxBlobBytes, maxTotalBytes, err := normalizeBatchOptions(opts)
	if err != nil {
		return err
	}
	if len(oids) == 0 {
		return nil
	}
	uniqueOIDs, err := dedupAndValidateOIDs(oids)
	if err != nil {
		return err
	}
	gitExe, err := ResolveSafeGit(dir)
	if err != nil {
		return err
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var timeoutCancel context.CancelFunc
		ctx, timeoutCancel = context.WithTimeout(ctx, DefaultTimeout)
		defer timeoutCancel()
	}

	nonFetched, fetchOIDs, err := runCatFileBatchCheck(ctx, gitExe, dir, uniqueOIDs, maxBlobBytes)
	if err != nil {
		return err
	}
	for _, meta := range nonFetched {
		keepGoing, cbErr := fn(meta)
		if cbErr != nil {
			return cbErr
		}
		if !keepGoing {
			return nil
		}
	}
	if len(fetchOIDs) == 0 {
		return nil
	}
	return streamCatFileBatch(ctx, gitExe, dir, fetchOIDs, maxBlobBytes, maxTotalBytes, fn)
}
