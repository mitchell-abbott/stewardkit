package sweepreceipt

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const (
	receiptStoreDirPerm  os.FileMode = 0o700
	receiptStoreFilePerm os.FileMode = 0o600
)

type storeLocation struct {
	stateBase string
	repoID    string
	storeDir  string
}

// ResolveReceiptStoreDir computes the external, zero-footprint sweep receipt
// directory for repoRoot (`$XDG_STATE_HOME/stewardkit/repos/<repo-id>/sweeps`
// on POSIX, `%LOCALAPPDATA%\stewardkit\repos\<repo-id>\sweeps` on Windows),
// strictly respecting resolveOpts.HomeDir without ambient env escape outside
// --home. Never creates directories on disk.
func ResolveReceiptStoreDir(repoRoot string, resolveOpts config.ResolveOptions) (string, error) {
	loc, err := resolveStoreLocation(repoRoot, resolveOpts)
	if err != nil {
		return "", err
	}
	return loc.storeDir, nil
}

func resolveStoreLocation(repoRoot string, resolveOpts config.ResolveOptions) (storeLocation, error) {
	stateBase, err := config.ExternalStateBase(resolveOpts)
	if err != nil {
		return storeLocation{}, err
	}
	extDir, err := config.ExternalStateDir(repoRoot, resolveOpts)
	if err != nil {
		return storeLocation{}, err
	}
	repoID := filepath.Base(extDir)
	if repoID == "" || repoID == "." || repoID == ".." || strings.ContainsAny(repoID, `/\`) {
		return storeLocation{}, newReceiptError("invalid derived repo_id %q", prescreens.RedactSecretsInText(repoID))
	}
	storeDir := fsutil.JoinPreservingRawSegments(extDir, []string{"sweeps"})
	return storeLocation{
		stateBase: stateBase,
		repoID:    repoID,
		storeDir:  storeDir,
	}, nil
}

func stripTrailingDirMarkers(raw string) string {
	if raw == "" {
		return raw
	}
	isWin := runtime.GOOS == "windows"
	vol := filepath.VolumeName(raw)
	rest := raw[len(vol):]

	isRoot := strings.HasPrefix(rest, "/") || (isWin && strings.HasPrefix(rest, `\`))
	trimCutset := "/"
	if isWin {
		trimCutset = `/\`
	}

	cur := rest
	for {
		trimmed := strings.TrimRight(cur, trimCutset)
		if trimmed == "" {
			if isRoot {
				sep := "/"
				if isWin {
					sep = `\`
				}
				if len(rest) > 0 && (rest[0] == '/' || (isWin && rest[0] == '\\')) {
					sep = rest[:1]
				}
				return vol + sep
			}
			return vol
		}
		if strings.HasSuffix(trimmed, "/.") || (isWin && strings.HasSuffix(trimmed, `\.`)) {
			next := trimmed[:len(trimmed)-2]
			if next == "" {
				if isRoot {
					return vol + trimmed[:1]
				}
				return vol + "."
			}
			cur = next
			continue
		}
		cur = trimmed
		break
	}
	return vol + cur
}

func lstatNonSymlinkDirIfExists(p, rawPath, label string) error {
	info, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return wrapReceiptError(err, "unable to inspect %s %q: %v", label, prescreens.RedactSecretsInText(rawPath), err)
	}
	if fsutil.IsInfoSymlinkOrJunction(info) {
		return wrapReceiptError(fsutil.ErrSymlinkOrJunction, "%s must not be a symlink or junction: %s", label, prescreens.RedactSecretsInText(rawPath))
	}
	if !info.IsDir() {
		return newReceiptError("%s is not a directory: %s", label, prescreens.RedactSecretsInText(rawPath))
	}
	return nil
}

func validateStateBaseDir(rawBase string) (string, error) {
	stripped := stripTrailingDirMarkers(rawBase)
	if err := lstatNonSymlinkDirIfExists(stripped, rawBase, "receipt state directory"); err != nil {
		return "", err
	}
	resolved, err := fsutil.ResolveDirStrictCycles(rawBase)
	if err != nil {
		return "", wrapReceiptError(err, "invalid receipt state directory %q: %v", prescreens.RedactSecretsInText(rawBase), err)
	}
	if err := lstatNonSymlinkDirIfExists(resolved, rawBase, "receipt state directory"); err != nil {
		return "", err
	}
	return filepath.Clean(resolved), nil
}

func openVerifiedDirRoot(dir string) (*os.Root, error) {
	stripped := stripTrailingDirMarkers(dir)
	linfo, lerr := os.Lstat(stripped)
	if lerr != nil {
		return nil, lerr
	}
	if fsutil.IsInfoSymlinkOrJunction(linfo) {
		return nil, wrapReceiptError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction directory: %s", prescreens.RedactSecretsInText(dir))
	}
	if !linfo.IsDir() {
		return nil, newReceiptError("path is not a directory: %s", prescreens.RedactSecretsInText(dir))
	}
	rootHandle, err := os.OpenRoot(stripped)
	if err != nil {
		return nil, err
	}
	rootStat, statErr := rootHandle.Stat(".")
	if statErr != nil {
		_ = rootHandle.Close()
		return nil, statErr
	}
	if fsutil.IsInfoSymlinkOrJunction(rootStat) || !rootStat.IsDir() || !os.SameFile(linfo, rootStat) {
		_ = rootHandle.Close()
		return nil, wrapReceiptError(fsutil.ErrSymlinkOrJunction, "directory resolved through symlink or changed during open: %s", prescreens.RedactSecretsInText(dir))
	}
	return rootHandle, nil
}

func openVerifiedSegmentsInRoot(baseDir string, segments []string, createMissing bool) (*os.Root, string, error) {
	resolvedBase, err := validateStateBaseDir(baseDir)
	if err != nil {
		return nil, "", err
	}
	if createMissing {
		if mkErr := os.MkdirAll(resolvedBase, receiptStoreDirPerm); mkErr != nil {
			return nil, "", wrapReceiptError(mkErr, "unable to create receipt state directory %q: %v", prescreens.RedactSecretsInText(resolvedBase), mkErr)
		}
	}
	cur, err := openVerifiedDirRoot(resolvedBase)
	if err != nil {
		return nil, "", err
	}
	curPath := resolvedBase
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, `/\`) {
			_ = cur.Close()
			return nil, "", newReceiptError("invalid store segment %q", prescreens.RedactSecretsInText(seg))
		}
		nextPath := filepath.Join(curPath, seg)
		linfo, lerr := cur.Lstat(seg)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) && createMissing {
				mkErr := cur.Mkdir(seg, receiptStoreDirPerm)
				if mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
					_ = cur.Close()
					return nil, "", wrapReceiptError(mkErr, "unable to create directory %s: %v", prescreens.RedactSecretsInText(nextPath), mkErr)
				}
				linfo, lerr = cur.Lstat(seg)
			}
			if lerr != nil {
				_ = cur.Close()
				if errors.Is(lerr, os.ErrNotExist) {
					return nil, "", lerr
				}
				return nil, "", wrapReceiptError(lerr, "unable to inspect directory %s: %v", prescreens.RedactSecretsInText(nextPath), lerr)
			}
		}
		if fsutil.IsInfoSymlinkOrJunction(linfo) {
			_ = cur.Close()
			return nil, "", wrapReceiptError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction directory: %s", prescreens.RedactSecretsInText(nextPath))
		}
		if !linfo.IsDir() {
			_ = cur.Close()
			return nil, "", newReceiptError("path is not a directory: %s", prescreens.RedactSecretsInText(nextPath))
		}
		next, oerr := cur.OpenRoot(seg)
		if oerr != nil {
			_ = cur.Close()
			if errors.Is(oerr, os.ErrNotExist) {
				return nil, "", oerr
			}
			return nil, "", wrapReceiptError(oerr, "unable to open directory %s: %v", prescreens.RedactSecretsInText(nextPath), oerr)
		}
		nstat, serr := next.Stat(".")
		if serr != nil {
			_ = next.Close()
			_ = cur.Close()
			return nil, "", wrapReceiptError(serr, "unable to stat directory %s: %v", prescreens.RedactSecretsInText(nextPath), serr)
		}
		if fsutil.IsInfoSymlinkOrJunction(nstat) || !nstat.IsDir() || !os.SameFile(linfo, nstat) {
			_ = next.Close()
			_ = cur.Close()
			return nil, "", wrapReceiptError(fsutil.ErrSymlinkOrJunction, "directory resolved through symlink or changed during open: %s", prescreens.RedactSecretsInText(nextPath))
		}
		_ = cur.Close()
		cur = next
		curPath = nextPath
	}
	return cur, curPath, nil
}

func validateTreeHash(treeHash string) error {
	if !sha256HexRE.MatchString(treeHash) {
		return newReceiptError("invalid non_exempt_tree_hash %q (expected 64 lowercase hex characters)", prescreens.RedactSecretsInText(treeHash))
	}
	return nil
}

func readReceiptFromStore(loc storeLocation, treeHash string) (*SweepReceipt, string, bool, error) {
	if err := validateTreeHash(treeHash); err != nil {
		return nil, "", false, err
	}
	fileName := treeHash + ".json"
	expectedPath := filepath.Join(loc.storeDir, fileName)

	sweepsRoot, sweepsAbs, err := openVerifiedSegmentsInRoot(
		loc.stateBase,
		[]string{"stewardkit", "repos", loc.repoID, "sweeps"},
		false,
	)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, expectedPath, false, nil
		}
		return nil, expectedPath, false, err
	}
	defer sweepsRoot.Close()

	fullPath := filepath.Join(sweepsAbs, fileName)
	rawText, readErr := fsutil.ReadRegularUTF8InOpenRoot(sweepsRoot, fileName, fullPath, maxReceiptBytes)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return nil, fullPath, false, nil
		}
		return nil, fullPath, false, wrapReceiptError(readErr, "unable to read sweep receipt %s: %v", prescreens.RedactSecretsInText(fullPath), readErr)
	}

	var rec SweepReceipt
	if jerr := json.Unmarshal([]byte(rawText), &rec); jerr != nil {
		return nil, fullPath, false, wrapReceiptError(jerr, "corrupt sweep receipt JSON at %s: %v", prescreens.RedactSecretsInText(fullPath), jerr)
	}
	if rec.SchemaVersion != CurrentSchemaVersion {
		return nil, fullPath, false, newReceiptError("unsupported sweep receipt schema_version %d at %s", rec.SchemaVersion, prescreens.RedactSecretsInText(fullPath))
	}
	if rec.NonExemptTreeHash != treeHash {
		return nil, fullPath, false, newReceiptError("sweep receipt tree hash mismatch at %s", prescreens.RedactSecretsInText(fullPath))
	}
	if rec.RequiredReviewPasses == nil {
		rec.RequiredReviewPasses = []string{}
	}
	if rec.Stamps == nil {
		rec.Stamps = []PassStamp{}
	}
	return &rec, fullPath, true, nil
}

func writeReceiptToStore(loc storeLocation, treeHash string, rec *SweepReceipt) (string, error) {
	if err := validateTreeHash(treeHash); err != nil {
		return "", err
	}
	if rec == nil {
		return "", newReceiptError("receipt must not be nil")
	}

	sweepsRoot, sweepsAbs, err := openVerifiedSegmentsInRoot(
		loc.stateBase,
		[]string{"stewardkit", "repos", loc.repoID, "sweeps"},
		true,
	)
	if err != nil {
		return "", err
	}
	_ = sweepsRoot.Close()

	payload, merr := prescreens.MarshalJSONNoEscape(rec.RedactedCopy())
	if merr != nil {
		return "", wrapReceiptError(merr, "unable to encode sweep receipt JSON: %v", merr)
	}
	payload = append(payload, '\n')

	fileName := treeHash + ".json"
	if werr := fsutil.WriteFileAtomicInRoot(sweepsAbs, fileName, payload, receiptStoreFilePerm); werr != nil {
		return "", wrapReceiptError(werr, "unable to persist sweep receipt: %v", werr)
	}
	return filepath.Join(sweepsAbs, fileName), nil
}
