package sweepreceipt

import (
	"encoding/json"
	"errors"
	"os"
	"path"
	"path/filepath"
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

	sweepsRoot, sweepsAbs, err := fsutil.OpenVerifiedSegmentsInRoot(
		loc.stateBase,
		[]string{"stewardkit", "repos", loc.repoID, "sweeps"},
	)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, expectedPath, false, nil
		}
		return nil, expectedPath, false, wrapReceiptError(
			err,
			"unable to open sweep receipt store: %s",
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	defer sweepsRoot.Close()

	fullPath := filepath.Join(sweepsAbs, fileName)
	rawText, readErr := fsutil.ReadRegularUTF8InOpenRoot(sweepsRoot, fileName, fullPath, maxReceiptBytes)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return nil, fullPath, false, nil
		}
		return nil, fullPath, false, wrapReceiptError(
			readErr,
			"unable to read sweep receipt %s: %s",
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(readErr.Error()),
		)
	}

	var rec SweepReceipt
	if jerr := json.Unmarshal([]byte(rawText), &rec); jerr != nil {
		return nil, fullPath, false, wrapReceiptError(
			jerr,
			"corrupt sweep receipt JSON at %s: %s",
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(jerr.Error()),
		)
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

	resolvedBase, err := fsutil.ValidateDirPathNoSymlinkLeaf(loc.stateBase)
	if err != nil {
		return "", wrapReceiptError(
			err,
			"invalid receipt state directory %q: %s",
			prescreens.RedactSecretsInText(loc.stateBase),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}

	sweepsRoot, sweepsAbs, err := fsutil.EnsureVerifiedSegmentsInRoot(
		resolvedBase,
		[]string{"stewardkit", "repos", loc.repoID, "sweeps"},
		receiptStoreDirPerm,
	)
	if err != nil {
		return "", wrapReceiptError(
			err,
			"unable to prepare sweep receipt store: %s",
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	_ = sweepsRoot.Close()

	// SweepReceipt.MarshalJSON performs single-pass defense-in-depth redaction
	// via RedactedCopy(); marshal rec directly to avoid double-redaction.
	payload, merr := prescreens.MarshalJSONNoEscape(rec)
	if merr != nil {
		return "", wrapReceiptError(merr, "unable to encode sweep receipt JSON: %s", prescreens.RedactSecretsInText(merr.Error()))
	}
	payload = append(payload, '\n')

	fileName := treeHash + ".json"
	relPath := path.Join("stewardkit", "repos", loc.repoID, "sweeps", fileName)
	if werr := fsutil.WriteFileAtomicInRoot(resolvedBase, relPath, payload, receiptStoreFilePerm); werr != nil {
		return "", wrapReceiptError(werr, "unable to persist sweep receipt: %s", prescreens.RedactSecretsInText(werr.Error()))
	}
	return filepath.Join(sweepsAbs, fileName), nil
}
