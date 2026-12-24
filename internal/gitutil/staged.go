package gitutil

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os/exec"
	"path"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

const (
	maxBatchHeaderLineBytes         = 512
	defaultMinBatchTotalBytes int64 = 32 * 1024 * 1024

	// WindowsGitCmdBudgetBytes caps estimated git command-line length on Windows
	// well below CreateProcess's 32 KiB limit.
	WindowsGitCmdBudgetBytes = 15 * 1024
	// UnixGitCmdBudgetBytes caps estimated git command-line length on Unix-like
	// systems safely below ARG_MAX.
	UnixGitCmdBudgetBytes = 128 * 1024
)

var (
	// ErrBatchTotalBytesExceeded indicates StreamBlobsBatch stopped before reading
	// a blob whose size would cause the aggregate bytes read across the batch to
	// exceed BatchBlobOptions.MaxTotalBytes.
	ErrBatchTotalBytesExceeded = errors.New("staged blob batch aggregate size limit exceeded")
	// ErrStagedNonRegular indicates a staged git index entry has a non-regular
	// mode (e.g. gitlink/submodule 160000 or tree) rather than 100644/100755.
	ErrStagedNonRegular = errors.New("staged entry has non-regular git mode")
	// ErrStagedBlobMissing indicates a staged git object ID could not be found
	// in the repository object database.
	ErrStagedBlobMissing = errors.New("staged git object missing from object database")
	// ErrStagedNonBlob indicates a staged git object resolved to a non-blob type.
	ErrStagedNonBlob = errors.New("staged git object is not a blob")
	// ErrStagedFileLimitExceeded indicates a staged prefix scan matched more
	// files than configured in StagedBlobValidation.MaxFiles.
	ErrStagedFileLimitExceeded = errors.New("staged prefix exceeds maximum file limit")
	// ErrStagedPrefixNotDir indicates a staged prefix resolved to a file rather
	// than a directory when RejectNonDirAtPrefix is set.
	ErrStagedPrefixNotDir = errors.New("staged prefix path is not a directory")
)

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

// ToRepoRel converts a git-toplevel-relative POSIX path to a repo-relative
// POSIX path under repoSubpath. When caseInsensitive is true, repoSubpath
// prefix matching uses Unicode case-folding (strings.EqualFold) on full
// slash-delimited path segments (UTF-8 byte-length safe).
func ToRepoRel(gitPath, repoSubpath string, caseInsensitive bool) (string, bool) {
	norm := strings.TrimLeft(gitPath, "/")
	for strings.HasPrefix(norm, "./") {
		norm = strings.TrimLeft(norm[2:], "/")
	}
	if repoSubpath == "" {
		return norm, true
	}
	sub := strings.Trim(strings.ReplaceAll(repoSubpath, `\`, "/"), "/")
	for strings.HasPrefix(sub, "./") {
		sub = strings.TrimLeft(sub[2:], "/")
	}
	if sub == "" || sub == "." {
		return norm, true
	}
	if !caseInsensitive {
		prefix := sub + "/"
		if strings.HasPrefix(norm, prefix) {
			return norm[len(prefix):], true
		}
		if norm == sub {
			return ".", true
		}
		return norm, false
	}

	slashIdx := -1
	searchFrom := 0
	for rem := strings.Count(sub, "/") + 1; rem > 0; rem-- {
		rel := strings.IndexByte(norm[searchFrom:], '/')
		if rel < 0 {
			slashIdx = -1
			break
		}
		slashIdx = searchFrom + rel
		searchFrom = slashIdx + 1
	}
	if slashIdx >= 0 {
		if strings.EqualFold(norm[:slashIdx], sub) {
			return norm[slashIdx+1:], true
		}
		return norm, false
	}
	if strings.EqualFold(norm, sub) {
		return ".", true
	}
	return norm, false
}

// StagedBlobValidation configures size, file-count, and content validation
// limits for StagedSnapshot blob read and prefix streaming operations.
type StagedBlobValidation struct {
	MaxBlobBytes  int64 // required > 0 for blob reads and prefix streams
	MaxTotalBytes int64 // optional aggregate cap (0 -> StreamBlobsBatch default)
	MaxFiles      int   // optional max matched files for StreamPrefixBlobs (0 = unlimited)
	RequireUTF8   bool  // fail closed with fsutil.ErrInvalidUTF8 on non-UTF-8 content
	// RejectNonDirAtPrefix fails closed in StreamPrefixBlobs with
	// ErrStagedPrefixNotDir if an index entry sits directly at gitPrefix.
	RejectNonDirAtPrefix bool
	// RejectAnyNonRegUnderPrefix fails closed in StreamPrefixBlobs on any
	// non-regular entry strictly under gitPrefix before filter is evaluated.
	RejectAnyNonRegUnderPrefix bool
	// CountLogicalBytes accounts for duplicate OIDs mapped to multiple staged
	// paths against MaxTotalBytes (preventing identical-blob amplification).
	CountLogicalBytes bool
}

// StagedBlobResult holds the per-path outcome of StagedSnapshot.ReadBlobs.
type StagedBlobResult struct {
	Found   bool
	OID     string
	Content string
	Size    int64
	Err     error
}

// StagedPrefixBlob carries one validated blob streamed by
// StagedSnapshot.StreamPrefixBlobs along with all matching staged index entries
// sharing its OID in deterministic sorted GitPath order.
type StagedPrefixBlob struct {
	OID     string
	Entries []StagedIndexEntry
	Size    int64
	Content []byte
}

type cachedStagedBlob struct {
	found    bool
	content  string
	size     int64
	oversize bool
	maxLimit int64
}

// StagedSnapshot caches staged git index entries (with sticky symlink/non-regular
// taint across conflict stages and case-insensitive variants) and fetched blobs
// for a single git worktree and optional repository subpath.
//
// A StagedSnapshot is not safe for concurrent mutation across goroutines.
type StagedSnapshot struct {
	gitToplevel      string
	repoSubpath      string
	caseInsensitive  bool
	entries          map[string]StagedIndexEntry
	entriesLower     map[string]StagedIndexEntry
	queried          map[string]bool
	checkedAncestors map[string]bool
	blobs            map[string]cachedStagedBlob
}

// NewStagedSnapshot constructs a StagedSnapshot from an already-resolved git
// worktree top-level directory, optional slash-normalized repository subpath,
// and core.ignorecase flag.
func NewStagedSnapshot(resolvedTop, repoSubpath string, caseInsensitive bool) (*StagedSnapshot, error) {
	if strings.TrimSpace(resolvedTop) == "" {
		return nil, errors.New("resolved git toplevel must not be empty")
	}
	sub := strings.Trim(repoSubpath, "/")
	if sub == "." {
		sub = ""
	}
	return &StagedSnapshot{
		gitToplevel:      resolvedTop,
		repoSubpath:      sub,
		caseInsensitive:  caseInsensitive,
		entries:          make(map[string]StagedIndexEntry),
		entriesLower:     make(map[string]StagedIndexEntry),
		queried:          make(map[string]bool),
		checkedAncestors: make(map[string]bool),
		blobs:            make(map[string]cachedStagedBlob),
	}, nil
}

// OpenStagedSnapshot resolves the enclosing git worktree, repository subpath,
// and core.ignorecase setting for repoRoot and returns a new StagedSnapshot.
func OpenStagedSnapshot(ctx context.Context, repoRoot string) (*StagedSnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	gitTop, err := RepoRoot(ctx, repoRoot)
	if err != nil {
		return nil, err
	}
	resolvedRepo, resErr := fsutil.ResolveDirStrictCycles(repoRoot)
	if resErr != nil {
		resolvedRepo = repoRoot
	}
	resolvedTop, repoSubpath := ResolveRepoSubpath(gitTop, resolvedRepo)
	caseInsensitive := IsGitIgnorecase(ctx, resolvedTop)
	return NewStagedSnapshot(resolvedTop, repoSubpath, caseInsensitive)
}

// GitToplevel returns the resolved git worktree top-level directory.
func (s *StagedSnapshot) GitToplevel() string {
	if s == nil {
		return ""
	}
	return s.gitToplevel
}

// RepoSubpath returns the slash-normalized subpath of the repo relative to GitToplevel.
func (s *StagedSnapshot) RepoSubpath() string {
	if s == nil {
		return ""
	}
	return s.repoSubpath
}

// CaseInsensitive reports whether git core.ignorecase is enabled for the snapshot.
func (s *StagedSnapshot) CaseInsensitive() bool {
	if s == nil {
		return false
	}
	return s.caseInsensitive
}

// ToGitPath converts a repo-relative POSIX path into a git-toplevel-relative path.
func (s *StagedSnapshot) ToGitPath(relPosix string) string {
	clean := strings.TrimPrefix(path.Clean(relPosix), "./")
	clean = strings.TrimLeft(clean, "/")
	sub := ""
	if s != nil {
		sub = s.repoSubpath
	}
	if clean == "" || clean == "." {
		if sub == "" {
			return "."
		}
		return sub
	}
	if sub == "" {
		return clean
	}
	return path.Join(sub, clean)
}

// FromGitPath converts a git-toplevel-relative path into a repo-relative path
// using the snapshot's repoSubpath and caseInsensitive setting.
func (s *StagedSnapshot) FromGitPath(gitPath string) (string, bool) {
	if s == nil {
		return ToRepoRel(gitPath, "", false)
	}
	return ToRepoRel(gitPath, s.repoSubpath, s.caseInsensitive)
}

func mergeStagedIndexEntries(prev, cur StagedIndexEntry, hasPrev bool) StagedIndexEntry {
	if !hasPrev {
		return cur
	}
	isLink := cur.IsLink || prev.IsLink
	nonReg := cur.NonReg || prev.NonReg || isLink
	mode := cur.Mode
	if isLink {
		mode = "120000"
	} else if !cur.NonReg && prev.NonReg && prev.Mode != "" {
		mode = prev.Mode
	}
	return StagedIndexEntry{
		GitPath: cur.GitPath,
		Mode:    mode,
		OID:     cur.OID,
		Stage:   cur.Stage,
		IsLink:  isLink,
		NonReg:  nonReg,
	}
}

func (s *StagedSnapshot) recordEntries(entries []StagedIndexEntry) {
	if s.entries == nil {
		s.entries = make(map[string]StagedIndexEntry, len(entries))
	}
	if s.caseInsensitive && s.entriesLower == nil {
		s.entriesLower = make(map[string]StagedIndexEntry, len(entries))
	}
	for _, ent := range entries {
		prev, hasPrev := s.entries[ent.GitPath]
		merged := mergeStagedIndexEntries(prev, ent, hasPrev)
		s.entries[ent.GitPath] = merged
		if s.caseInsensitive {
			lk := strings.ToLower(ent.GitPath)
			prevLower, hasLower := s.entriesLower[lk]
			s.entriesLower[lk] = mergeStagedIndexEntries(prevLower, merged, hasLower)
		}
	}
}

// Lookup looks up gitPath in the snapshot's loaded index entries. Under
// caseInsensitive mode, any tainted (symlink or non-regular) case-variant fails
// closed ahead of exact-case lookup.
func (s *StagedSnapshot) Lookup(gitPath string) (StagedIndexEntry, bool) {
	if s == nil || gitPath == "" {
		return StagedIndexEntry{}, false
	}
	if s.caseInsensitive {
		if lower, ok := s.entriesLower[strings.ToLower(gitPath)]; ok && (lower.IsLink || lower.NonReg) {
			return lower, true
		}
	}
	if ent, ok := s.entries[gitPath]; ok {
		return ent, true
	}
	if !s.caseInsensitive {
		return StagedIndexEntry{}, false
	}
	ent, ok := s.entriesLower[strings.ToLower(gitPath)]
	return ent, ok
}

// HasPrefixChildren reports whether any loaded staged index entry is strictly a
// descendant beneath gitPrefix (useful for detecting a staged directory at a
// configured single-file path). Returns the lexicographically first child
// GitPath and true if present.
func (s *StagedSnapshot) HasPrefixChildren(gitPrefix string) (string, bool) {
	if s == nil || gitPrefix == "" || len(s.entries) == 0 {
		return "", false
	}
	var firstChild string
	for gp := range s.entries {
		rel, inside := ToRepoRel(gp, gitPrefix, s.caseInsensitive)
		if !inside || rel == "" || rel == "." {
			continue
		}
		if firstChild == "" || gp < firstChild {
			firstChild = gp
		}
	}
	return firstChild, firstChild != ""
}

// LoadPaths queries `git ls-files -s -z` in command-budgeted chunks for any
// gitPaths not already queried in the snapshot and caches the parsed entries.
func (s *StagedSnapshot) LoadPaths(ctx context.Context, gitPaths []string) error {
	if s == nil {
		return errors.New("StagedSnapshot must not be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(gitPaths) == 0 {
		return nil
	}
	if s.entries == nil {
		s.entries = make(map[string]StagedIndexEntry, len(gitPaths))
	}
	if s.queried == nil {
		s.queried = make(map[string]bool, len(gitPaths))
	}

	missingSet := make(map[string]bool, len(gitPaths))
	missingPaths := make([]string, 0, len(gitPaths))
	for _, p := range gitPaths {
		if p == "" {
			continue
		}
		if strings.ContainsRune(p, 0) {
			return errors.New("LoadPaths path must not contain NUL bytes")
		}
		queryKey := p
		if s.caseInsensitive {
			queryKey = strings.ToLower(p)
		}
		if missingSet[queryKey] {
			continue
		}
		if s.queried[queryKey] {
			continue
		}
		if !s.caseInsensitive {
			if _, cached := s.entries[p]; cached {
				continue
			}
		}
		missingSet[queryKey] = true
		missingPaths = append(missingPaths, p)
	}
	if len(missingPaths) == 0 {
		return nil
	}
	sort.Strings(missingPaths)

	baseArgs := []string{
		"-c", "core.quotepath=false",
		"ls-files",
		"-s",
		"-z",
		"--",
	}
	for _, batch := range ChunkLiteralPathspecs(s.gitToplevel, baseArgs, missingPaths, s.caseInsensitive, GitCmdBudgetBytes()) {
		args := make([]string, 0, len(baseArgs)+len(batch))
		args = append(args, baseArgs...)
		args = append(args, batch...)
		lsRes, lsErr := RunGit(ctx, s.gitToplevel, args...)
		if lsErr != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			return wrapGitErr("unable to inspect staged git index entries", lsErr, lsRes.Stderr)
		}
		s.recordEntries(ParseLsFilesStageEntries(lsRes.Stdout))
	}
	for _, p := range missingPaths {
		queryKey := p
		if s.caseInsensitive {
			queryKey = strings.ToLower(p)
		}
		s.queried[queryKey] = true
	}
	return nil
}

// normalizeStagedGitPath normalizes a git-toplevel-relative POSIX path by
// rejecting NUL bytes, stripping leading/trailing slashes, and collapsing
// redundant empty or "." segments while preserving repo-root "." (including
// "./" and "./."). Returns ("", false) when raw contains a NUL byte.
func normalizeStagedGitPath(raw string) (string, bool) {
	if strings.IndexByte(raw, 0) >= 0 {
		return "", false
	}
	if raw == "" {
		return "", true
	}
	rawSegs := strings.Split(raw, "/")
	segs := make([]string, 0, len(rawSegs))
	sawDot := false
	for _, seg := range rawSegs {
		if seg == "" {
			continue
		}
		if seg == "." {
			sawDot = true
			continue
		}
		segs = append(segs, seg)
	}
	if len(segs) == 0 {
		if sawDot {
			return ".", true
		}
		return "", true
	}
	return strings.Join(segs, "/"), true
}

func escapeGitPathspecGlob(p string) string {
	if !strings.ContainsAny(p, `\*?[`) {
		return p
	}
	var b strings.Builder
	b.Grow(len(p) + 4)
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\', '*', '?', '[':
			b.WriteByte('\\')
		}
		b.WriteByte(p[i])
	}
	return b.String()
}

func groupHasParentGlobMetachar(ancestors []string) bool {
	for _, a := range ancestors {
		if idx := strings.LastIndexByte(a, '/'); idx > 0 && strings.ContainsAny(a[:idx], `\*?[`) {
			return true
		}
	}
	return false
}

// formatExcludeDescendantsPathspec builds an exclude pathspec matching all
// descendants strictly beneath gitPath without matching gitPath itself.
// Deliberately omits `glob` magic so `*` matches nested `/` descendants too.
func formatExcludeDescendantsPathspec(gitPath string, caseInsensitive bool) string {
	escaped := escapeGitPathspecGlob(gitPath) + "/*"
	if caseInsensitive {
		return ":(icase,exclude)" + escaped
	}
	return ":(exclude)" + escaped
}

// chunkAncestorPairPathspecs splits exact-ancestor positive+exclude pathspec
// pairs into atomic batches fitting within budgetBytes, never splitting an
// ancestor's positive and descendant-exclusion pathspecs across chunks.
func chunkAncestorPairPathspecs(dir string, baseArgs, ancestors []string, caseInsensitive bool, budgetBytes int) [][]string {
	if len(ancestors) == 0 {
		return nil
	}
	baseUsed := EstimateCmdBytes(dir, baseArgs)
	var batches [][]string
	var cur []string
	used := baseUsed
	for _, a := range ancestors {
		pos := FormatLiteralPathspec(a, caseInsensitive)
		excl := formatExcludeDescendantsPathspec(a, caseInsensitive)
		cost := (len(pos) + 4) + (len(excl) + 4)
		if len(cur) > 0 && used+cost > budgetBytes {
			batches = append(batches, cur)
			cur = nil
			used = baseUsed
		}
		cur = append(cur, pos, excl)
		used += cost
	}
	if len(cur) > 0 {
		batches = append(batches, cur)
	}
	return batches
}

func collectStrictAncestorPaths(gitPaths []string) ([]string, error) {
	if len(gitPaths) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool)
	var ancestors []string
	for _, raw := range gitPaths {
		norm, ok := normalizeStagedGitPath(raw)
		if !ok {
			return nil, errors.New("CheckAncestors path must not contain NUL bytes")
		}
		if norm == "" || norm == "." {
			continue
		}
		for idx := strings.IndexByte(norm, '/'); idx >= 0; {
			anc := norm[:idx]
			if !seen[anc] {
				seen[anc] = true
				ancestors = append(ancestors, anc)
			}
			next := strings.IndexByte(norm[idx+1:], '/')
			if next < 0 {
				break
			}
			idx += 1 + next
		}
	}
	sort.Strings(ancestors)
	return ancestors, nil
}

// CheckAncestors verifies that no strict parent directory prefix of any path in
// gitPaths is staged as a symlink (mode 120000) or other non-regular git entry
// (e.g. submodule 160000). Under core.ignorecase=true, case-colliding tainted
// ancestors fail closed ahead of clean exact-case entries. Plain regular file
// ancestors (100644/100755) are allowed so callers preserve ErrNotDirectory
// skip parity when a configured parent directory does not exist.
//
// Queries only exact ancestor paths (excluding descendants per depth group) so
// checking a normal directory ancestor runs in O(K) without streaming directory
// subtrees or poisoning s.queried for subsequent LoadPaths/HasPrefixChildren.
func (s *StagedSnapshot) CheckAncestors(ctx context.Context, gitPaths []string) error {
	if s == nil {
		return errors.New("StagedSnapshot must not be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ancestors, err := collectStrictAncestorPaths(gitPaths)
	if err != nil {
		return err
	}
	if len(ancestors) == 0 {
		return nil
	}
	if s.checkedAncestors == nil {
		s.checkedAncestors = make(map[string]bool, len(ancestors))
	}

	// Group uncached ancestors by slash depth so a parent directory's exclude
	// pathspec never masks a deeper ancestor in the same git ls-files call.
	byDepth := make(map[int][]string)
	var depths []int
	seenMissing := make(map[string]bool, len(ancestors))
	var missingKeys []string
	for _, a := range ancestors {
		queryKey := a
		if s.caseInsensitive {
			queryKey = strings.ToLower(a)
		}
		if s.checkedAncestors[queryKey] || s.queried[queryKey] || seenMissing[queryKey] {
			continue
		}
		seenMissing[queryKey] = true
		missingKeys = append(missingKeys, queryKey)
		depth := strings.Count(a, "/")
		if _, exists := byDepth[depth]; !exists {
			depths = append(depths, depth)
		}
		byDepth[depth] = append(byDepth[depth], a)
	}

	if len(depths) > 0 {
		sort.Ints(depths)
		baseArgs := []string{
			"-c", "core.quotepath=false",
			"ls-files",
			"-s",
			"-z",
			"--",
		}
		budget := GitCmdBudgetBytes()
		for _, d := range depths {
			group := byDepth[d]
			sort.Strings(group)
			groupBaseArgs := baseArgs
			if d > 0 && groupHasParentGlobMetachar(group) {
				// Work around Git's dir.c common_prefix optimization: when all
				// positive pathspecs share a directory prefix containing glob
				// metacharacters (e.g. "a[1]/"), Git strips len("a[1]/") bytes
				// from backslash-escaped exclude pathspecs ("a\[1]/..."), shifting
				// the match offset and breaking descendant exclusion. A depth-0
				// literal ".git" pathspec forces common_prefix="" (and Git's
				// verify_path forbids ".git" as an index entry).
				groupBaseArgs = append(append([]string(nil), baseArgs...), ":(literal).git")
			}
			for _, batch := range chunkAncestorPairPathspecs(s.gitToplevel, groupBaseArgs, group, s.caseInsensitive, budget) {
				args := make([]string, 0, len(groupBaseArgs)+len(batch))
				args = append(args, groupBaseArgs...)
				args = append(args, batch...)
				lsRes, lsErr := RunGit(ctx, s.gitToplevel, args...)
				if lsErr != nil {
					if ctxErr := ctx.Err(); ctxErr != nil {
						return ctxErr
					}
					return wrapGitErr("unable to inspect staged git index entries", lsErr, lsRes.Stderr)
				}
				parsed := ParseLsFilesStageEntries(lsRes.Stdout)
				if len(parsed) > 0 {
					exact := make([]StagedIndexEntry, 0, len(parsed))
					for _, ent := range parsed {
						if strings.Count(ent.GitPath, "/") == d {
							exact = append(exact, ent)
						}
					}
					if len(exact) > 0 {
						s.recordEntries(exact)
					}
				}
			}
		}
		for _, key := range missingKeys {
			s.checkedAncestors[key] = true
		}
	}

	for _, ancestor := range ancestors {
		ent, ok := s.Lookup(ancestor)
		if !ok {
			continue
		}
		if ent.IsLink {
			return fmt.Errorf("staged ancestor path %q is a symlink: %w", SanitizeGitErrText(ancestor), fsutil.ErrSymlinkOrJunction)
		}
		if ent.NonReg {
			return fmt.Errorf("staged ancestor path %q is non-regular: %w", SanitizeGitErrText(ancestor), ErrStagedNonRegular)
		}
	}
	return nil
}

// LoadPrefix lists and caches all staged index entries matching gitPrefix via
// ListStagedEntries, returning them in deterministic sorted GitPath order.
func (s *StagedSnapshot) LoadPrefix(ctx context.Context, gitPrefix string) ([]StagedIndexEntry, error) {
	if s == nil {
		return nil, errors.New("StagedSnapshot must not be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if gitPrefix == "" {
		return nil, nil
	}
	normPrefix, ok := normalizeStagedGitPath(gitPrefix)
	if !ok {
		return nil, errors.New("LoadPrefix path must not contain NUL bytes")
	}
	if normPrefix == "" {
		return nil, nil
	}
	if err := s.CheckAncestors(ctx, []string{normPrefix}); err != nil {
		return nil, err
	}
	entries, stderr, err := ListStagedEntries(ctx, s.gitToplevel, s.caseInsensitive, normPrefix)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, wrapGitErr("unable to list staged git index entries", err, stderr)
	}
	s.recordEntries(entries)
	if normPrefix != "." {
		if s.queried == nil {
			s.queried = make(map[string]bool)
		}
		queryKey := normPrefix
		if s.caseInsensitive {
			queryKey = strings.ToLower(normPrefix)
		}
		s.queried[queryKey] = true
	}
	return entries, nil
}

// IsFatalCatFileStderr reports whether stderr from `git cat-file` indicates a
// fatal repository, object-corruption, permission, or I/O error rather than a
// genuinely missing object.
func IsFatalCatFileStderr(stderr string) bool {
	lower := strings.ToLower(stderr)
	return strings.Contains(lower, "corrupt") ||
		strings.Contains(lower, "permission denied") ||
		strings.Contains(lower, "unable to read") ||
		strings.Contains(lower, "bad object") ||
		strings.Contains(lower, "short read")
}

// ReadBlobBounded reads a single git blob by OID or object spec with a strict
// maxBytes cap. Returns (content, true, nil) on success, ("", false, nil) only
// when the object genuinely does not exist (verified via `git cat-file -e`),
// and fails closed on context cancellation, ErrOutputTooLarge, spawn errors,
// fatal/corrupt git stderr, or unexpected git failures.
func (s *StagedSnapshot) ReadBlobBounded(ctx context.Context, oidOrSpec string, maxBytes int64) (string, bool, error) {
	if s == nil {
		return "", false, errors.New("StagedSnapshot must not be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if maxBytes <= 0 {
		return "", false, fmt.Errorf("maxBytes must be > 0 (got %d)", maxBytes)
	}
	if err := ValidateGitRef(oidOrSpec); err != nil {
		return "", false, err
	}
	res, err := RunGitWithLimits(
		ctx,
		s.gitToplevel,
		maxBytes,
		DefaultMaxStderrBytes,
		"cat-file", "blob", oidOrSpec,
	)
	if err == nil {
		return res.Stdout, true, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", false, ctxErr
	}
	safeSpec := SanitizeGitErrText(oidOrSpec)
	if errors.Is(err, ErrOutputTooLarge) {
		return "", false, fmt.Errorf("git blob %s exceeds maximum allowed size (%d bytes): %w", safeSpec, maxBytes, ErrOutputTooLarge)
	}
	if res.ExitCode < 0 || IsFatalCatFileStderr(res.Stderr) {
		return "", false, wrapGitErr("unable to read git blob "+safeSpec, err, res.Stderr)
	}

	// Verify non-existence via `git cat-file -e` so existing-but-unreadable
	// objects or fatal git errors always fail closed.
	existRes, existErr := RunGit(ctx, s.gitToplevel, "cat-file", "-e", oidOrSpec)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", false, ctxErr
	}
	if existErr == nil {
		return "", false, wrapGitErr("unable to read existing git blob "+safeSpec, err, res.Stderr)
	}
	if existRes.ExitCode < 0 || IsFatalCatFileStderr(existRes.Stderr) {
		return "", false, wrapGitErr("unable to inspect git blob "+safeSpec, existErr, existRes.Stderr)
	}
	return "", false, nil
}

// ReadBlobs loads any missing index entries for gitPaths, batch-fetches any
// uncached blob OIDs via StreamBlobsBatch, caches results by OID, and returns a
// per-path StagedBlobResult map enforcing symlink, non-regular, size, and
// optional UTF-8 validation.
func (s *StagedSnapshot) ReadBlobs(
	ctx context.Context,
	gitPaths []string,
	opts StagedBlobValidation,
) (map[string]StagedBlobResult, error) {
	if s == nil {
		return nil, errors.New("StagedSnapshot must not be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	results := make(map[string]StagedBlobResult, len(gitPaths))
	if len(gitPaths) == 0 {
		return results, nil
	}
	if opts.MaxBlobBytes <= 0 {
		return nil, fmt.Errorf("MaxBlobBytes must be > 0 (got %d)", opts.MaxBlobBytes)
	}
	if err := s.CheckAncestors(ctx, gitPaths); err != nil {
		return nil, err
	}
	if err := s.LoadPaths(ctx, gitPaths); err != nil {
		return nil, err
	}
	if s.blobs == nil {
		s.blobs = make(map[string]cachedStagedBlob, len(gitPaths))
	}

	type lookupOutcome struct {
		entry StagedIndexEntry
		found bool
	}
	resolved := make([]lookupOutcome, len(gitPaths))
	needOIDSet := make(map[string]bool)
	var needOIDs []string
	for i, p := range gitPaths {
		ent, ok := s.Lookup(p)
		resolved[i] = lookupOutcome{entry: ent, found: ok}
		if !ok || ent.IsLink || ent.NonReg || !commitOIDHexRE.MatchString(ent.OID) {
			continue
		}
		if cached, cachedOK := s.blobs[ent.OID]; cachedOK {
			if !cached.oversize || cached.maxLimit >= opts.MaxBlobBytes {
				continue
			}
		}
		if !needOIDSet[ent.OID] {
			needOIDSet[ent.OID] = true
			needOIDs = append(needOIDs, ent.OID)
		}
	}
	sort.Strings(needOIDs)

	if len(needOIDs) > 0 {
		err := StreamBlobsBatch(ctx, s.gitToplevel, needOIDs, BatchBlobOptions{
			MaxBlobBytes:  opts.MaxBlobBytes,
			MaxTotalBytes: opts.MaxTotalBytes,
		}, func(b BatchBlob) (bool, error) {
			if !b.Found {
				s.blobs[b.OID] = cachedStagedBlob{found: false, maxLimit: opts.MaxBlobBytes}
				return true, nil
			}
			if b.ObjType != "blob" {
				return false, fmt.Errorf("%w: unexpected git object type %q for %q", ErrStagedNonBlob, SanitizeGitErrText(b.ObjType), SanitizeGitErrText(b.OID))
			}
			if b.Oversize {
				s.blobs[b.OID] = cachedStagedBlob{
					found:    true,
					size:     b.Size,
					oversize: true,
					maxLimit: opts.MaxBlobBytes,
				}
				return true, nil
			}
			s.blobs[b.OID] = cachedStagedBlob{
				found:    true,
				content:  string(b.Content),
				size:     b.Size,
				maxLimit: opts.MaxBlobBytes,
			}
			return true, nil
		})
		if err != nil {
			return nil, err
		}
	}

	for i, p := range gitPaths {
		out := resolved[i]
		if !out.found {
			results[p] = StagedBlobResult{Found: false}
			continue
		}
		ent := out.entry
		if ent.IsLink {
			results[p] = StagedBlobResult{Found: true, Err: fsutil.ErrSymlinkOrJunction}
			continue
		}
		if ent.NonReg {
			results[p] = StagedBlobResult{
				Found: true,
				Err:   fmt.Errorf("%w %s", ErrStagedNonRegular, SanitizeGitErrText(ent.Mode)),
			}
			continue
		}
		if !commitOIDHexRE.MatchString(ent.OID) {
			results[p] = StagedBlobResult{
				Found: true,
				Err:   fmt.Errorf("staged entry has invalid git object ID %q", SanitizeGitErrText(ent.OID)),
			}
			continue
		}
		blob, ok := s.blobs[ent.OID]
		if !ok || !blob.found {
			results[p] = StagedBlobResult{
				Found: true,
				Err:   fmt.Errorf("%w: %s", ErrStagedBlobMissing, SanitizeGitErrText(ent.OID)),
			}
			continue
		}
		if blob.oversize || blob.size > opts.MaxBlobBytes {
			results[p] = StagedBlobResult{
				Found: true,
				Size:  blob.size,
				Err:   fmt.Errorf("staged file exceeds %d-byte safety read limit (%d bytes): %w", opts.MaxBlobBytes, blob.size, ErrOutputTooLarge),
			}
			continue
		}
		if opts.RequireUTF8 && !utf8.ValidString(blob.content) {
			results[p] = StagedBlobResult{Found: true, Size: blob.size, Err: fsutil.ErrInvalidUTF8}
			continue
		}
		results[p] = StagedBlobResult{Found: true, OID: ent.OID, Content: blob.content, Size: blob.size}
	}
	return results, nil
}

// StreamPrefixBlobs performs a two-phase fail-closed prefix scan over staged
// entries beneath gitPrefix:
//  1. Lists all staged entries under gitPrefix via LoadPrefix and validates
//     symlinks, non-regular entries, prefix-is-file conflicts, OID syntax, and
//     opts.MaxFiles across ALL entries before streaming any blob body.
//  2. Deduplicates matched OIDs and streams their bodies via StreamBlobsBatch,
//     enforcing per-blob, aggregate (and optional logical-expansion), and UTF-8
//     caps while invoking fn for each StagedPrefixBlob.
func (s *StagedSnapshot) StreamPrefixBlobs(
	ctx context.Context,
	gitPrefix string,
	opts StagedBlobValidation,
	filter func(ent StagedIndexEntry, relUnderPrefix string) bool,
	fn func(StagedPrefixBlob) (keepGoing bool, err error),
) error {
	if s == nil {
		return errors.New("StagedSnapshot must not be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if fn == nil {
		return errors.New("prefix blob callback must not be nil")
	}
	maxBlobBytes, maxTotalBytes, err := normalizeBatchOptions(BatchBlobOptions{
		MaxBlobBytes:  opts.MaxBlobBytes,
		MaxTotalBytes: opts.MaxTotalBytes,
	})
	if err != nil {
		return err
	}
	normPrefix, ok := normalizeStagedGitPath(gitPrefix)
	if !ok {
		return errors.New("StreamPrefixBlobs path must not contain NUL bytes")
	}
	if normPrefix == "" {
		return nil
	}
	entries, err := s.LoadPrefix(ctx, normPrefix)
	if err != nil {
		return err
	}

	var uniqueOIDs []string
	targetsByOID := make(map[string][]StagedIndexEntry)
	matchedCount := 0

	for _, ent := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		relUnder, inside := ToRepoRel(ent.GitPath, normPrefix, s.caseInsensitive)
		if !inside {
			continue
		}
		if relUnder == "." {
			if ent.IsLink {
				return fmt.Errorf("refusing to traverse staged symlink %s: %w", SanitizeGitErrText(ent.GitPath), fsutil.ErrSymlinkOrJunction)
			}
			if opts.RejectNonDirAtPrefix {
				return fmt.Errorf("%w: %s", ErrStagedPrefixNotDir, SanitizeGitErrText(gitPrefix))
			}
			if ent.NonReg {
				return fmt.Errorf("%w %s at %s", ErrStagedNonRegular, SanitizeGitErrText(ent.Mode), SanitizeGitErrText(ent.GitPath))
			}
			continue
		}
		if relUnder == "" {
			continue
		}
		if ent.IsLink {
			return fmt.Errorf("refusing to read staged symlink %s: %w", SanitizeGitErrText(ent.GitPath), fsutil.ErrSymlinkOrJunction)
		}
		if opts.RejectAnyNonRegUnderPrefix && ent.NonReg {
			return fmt.Errorf("%w %s at %s", ErrStagedNonRegular, SanitizeGitErrText(ent.Mode), SanitizeGitErrText(ent.GitPath))
		}
		if filter != nil && !filter(ent, relUnder) {
			continue
		}
		if ent.NonReg {
			return fmt.Errorf("%w %s at %s", ErrStagedNonRegular, SanitizeGitErrText(ent.Mode), SanitizeGitErrText(ent.GitPath))
		}
		matchedCount++
		if opts.MaxFiles > 0 && matchedCount > opts.MaxFiles {
			return fmt.Errorf("%w (%d files) under %s", ErrStagedFileLimitExceeded, opts.MaxFiles, SanitizeGitErrText(gitPrefix))
		}
		if !commitOIDHexRE.MatchString(ent.OID) {
			return fmt.Errorf("invalid staged blob OID %q for %s", SanitizeGitErrText(ent.OID), SanitizeGitErrText(ent.GitPath))
		}
		if _, seen := targetsByOID[ent.OID]; !seen {
			uniqueOIDs = append(uniqueOIDs, ent.OID)
		}
		targetsByOID[ent.OID] = append(targetsByOID[ent.OID], ent)
	}

	if len(uniqueOIDs) == 0 {
		return nil
	}

	var totalLogicalBytes int64
	return StreamBlobsBatch(ctx, s.gitToplevel, uniqueOIDs, BatchBlobOptions{
		MaxBlobBytes:  maxBlobBytes,
		MaxTotalBytes: maxTotalBytes,
	}, func(blob BatchBlob) (bool, error) {
		targets := targetsByOID[blob.OID]
		firstPath := blob.OID
		if len(targets) > 0 {
			firstPath = targets[0].GitPath
		}
		safeFirst := SanitizeGitErrText(firstPath)
		if blob.Oversize {
			return false, fmt.Errorf("staged blob %s exceeds maximum allowed size (%d bytes): %w", safeFirst, maxBlobBytes, ErrOutputTooLarge)
		}
		if !blob.Found {
			return false, fmt.Errorf("%w: %s", ErrStagedBlobMissing, SanitizeGitErrText(blob.OID))
		}
		if blob.ObjType != "blob" {
			return false, fmt.Errorf("%w: %s has object type %q", ErrStagedNonBlob, safeFirst, SanitizeGitErrText(blob.ObjType))
		}
		if opts.RequireUTF8 && !utf8.Valid(blob.Content) {
			return false, fmt.Errorf("staged file %s is not valid UTF-8: %w", safeFirst, fsutil.ErrInvalidUTF8)
		}
		if len(targets) == 0 {
			return true, nil
		}
		if opts.CountLogicalBytes {
			blobLen := int64(len(blob.Content))
			if blobLen > 0 && int64(len(targets)) > (maxTotalBytes-totalLogicalBytes)/blobLen {
				return false, fmt.Errorf("%w: expanded staged files under %s exceed %d-byte aggregate limit", ErrBatchTotalBytesExceeded, SanitizeGitErrText(gitPrefix), maxTotalBytes)
			}
			totalLogicalBytes += int64(len(targets)) * blobLen
		}
		return fn(StagedPrefixBlob{
			OID:     blob.OID,
			Entries: targets,
			Size:    blob.Size,
			Content: blob.Content,
		})
	})
}

// GitCmdBudgetBytes returns the safe per-invocation command-line byte budget
// for git subprocesses on the current OS.
func GitCmdBudgetBytes() int {
	if runtime.GOOS == "windows" {
		return WindowsGitCmdBudgetBytes
	}
	return UnixGitCmdBudgetBytes
}

// EstimateCmdBytes estimates the command-line byte size of invoking git in dir
// with args, accounting for flag/quoting overhead.
func EstimateCmdBytes(dir string, args []string) int {
	total := 16 + len(dir)
	for _, a := range args {
		total += len(a) + 4
	}
	return total
}

// AppendBoundedExcludePathspecs appends as many `:(exclude,literal)<p>`
// pathspecs from exemptGit as fit within budgetBytes; any omitted exempt paths
// remain safely post-filtered by callers.
func AppendBoundedExcludePathspecs(dir string, baseArgs, exemptGit []string, budgetBytes int) []string {
	args := make([]string, len(baseArgs), len(baseArgs)+len(exemptGit))
	copy(args, baseArgs)
	used := EstimateCmdBytes(dir, baseArgs)
	for _, p := range exemptGit {
		spec := ":(exclude,literal)" + p
		cost := len(spec) + 4
		if used+cost > budgetBytes {
			break
		}
		args = append(args, spec)
		used += cost
	}
	return args
}

// ChunkLiteralPathspecs splits literal pathspecs into batches whose estimated
// command-line length fits within budgetBytes (always emitting at least one
// pathspec per batch so progress is guaranteed). When caseInsensitive is true,
// uses `:(icase,literal)` so Git matches paths case-insensitively under
// core.ignorecase = true.
func ChunkLiteralPathspecs(dir string, baseArgs, gitPaths []string, caseInsensitive bool, budgetBytes int) [][]string {
	if len(gitPaths) == 0 {
		return nil
	}
	baseUsed := EstimateCmdBytes(dir, baseArgs)
	var batches [][]string
	var cur []string
	used := baseUsed
	for _, p := range gitPaths {
		spec := FormatLiteralPathspec(p, caseInsensitive)
		cost := len(spec) + 4
		if len(cur) > 0 && used+cost > budgetBytes {
			batches = append(batches, cur)
			cur = nil
			used = baseUsed
		}
		cur = append(cur, spec)
		used += cost
	}
	if len(cur) > 0 {
		batches = append(batches, cur)
	}
	return batches
}

// DiffChunkAccumulator appends unified-diff chunks in O(total bytes) amortized
// time while avoiding an extra copy for single-chunk diffs. Non-empty chunks
// are separated by '\n' whenever the preceding chunk did not end with '\n'.
type DiffChunkAccumulator struct {
	first      string
	buf        strings.Builder
	usingBuf   bool
	endsWithNL bool
}

// Append appends chunk to the accumulator, inserting a '\n' separator if a
// previous non-empty chunk did not end with '\n'.
func (a *DiffChunkAccumulator) Append(chunk string) {
	if chunk == "" {
		return
	}
	if !a.usingBuf {
		if a.first == "" {
			a.first = chunk
			a.endsWithNL = chunk[len(chunk)-1] == '\n'
			return
		}
		a.buf.Grow(len(a.first) + len(chunk) + 1)
		a.buf.WriteString(a.first)
		a.first = ""
		a.usingBuf = true
	}
	if !a.endsWithNL {
		a.buf.WriteByte('\n')
	}
	a.buf.WriteString(chunk)
	a.endsWithNL = chunk[len(chunk)-1] == '\n'
}

// String returns the concatenated diff output.
func (a *DiffChunkAccumulator) String() string {
	if a.usingBuf {
		return a.buf.String()
	}
	return a.first
}
