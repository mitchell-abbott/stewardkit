package doctor

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

// readRegularBytesNoFollow opens targetPath without following symlinks or
// Windows reparse points, verifies it is a regular file, and reads either up to
// maxBytes (returning FileTooLargeError if exceeded when rejectOversize is
// true) or a bounded prefix of at most maxBytes bytes.
func readRegularBytesNoFollow(targetPath string, maxBytes int64, rejectOversize bool) ([]byte, error) {
	data, _, err := readRegularBytesAndModTimeNoFollow(targetPath, maxBytes, rejectOversize)
	return data, err
}

// readBoundedRegularFile validates an already-opened regular file handle
// (optionally verifying handle identity against expectedInfo via os.SameFile)
// and reads up to maxBytes bytes along with its UTC modification timestamp.
func readBoundedRegularFile(f *os.File, targetPath string, expectedInfo os.FileInfo, maxBytes int64, rejectOversize bool) ([]byte, time.Time, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, err
	}
	if !info.Mode().IsRegular() {
		return nil, time.Time{}, fmt.Errorf("%w: %s", fsutil.ErrNotRegularFile, targetPath)
	}
	if expectedInfo != nil && !os.SameFile(expectedInfo, info) {
		return nil, time.Time{}, fmt.Errorf("%w: %s", fsutil.ErrSymlinkOrJunction, targetPath)
	}
	if rejectOversize && info.Size() > maxBytes {
		return nil, time.Time{}, &fsutil.FileTooLargeError{Path: targetPath, MaxBytes: maxBytes}
	}

	limit := maxBytes
	if rejectOversize {
		limit = maxBytes + 1
	}
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, time.Time{}, err
	}
	if rejectOversize && int64(len(data)) > maxBytes {
		return nil, time.Time{}, &fsutil.FileTooLargeError{Path: targetPath, MaxBytes: maxBytes}
	}
	return data, info.ModTime().UTC(), nil
}
