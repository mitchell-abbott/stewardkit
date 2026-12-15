//go:build !windows

package doctor

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

const bytesPerGiB = 1024.0 * 1024.0 * 1024.0

// freeDiskGB returns the available free disk space in GiB for unprivileged users
// on the filesystem containing path using POSIX statfs.
func freeDiskGB(path string) (float64, error) {
	if path == "" || strings.ContainsRune(path, 0) {
		return 0, fmt.Errorf("%w: %q", fsutil.ErrInvalidPath, path)
	}
	var st syscall.Statfs_t
	for {
		err := syscall.Statfs(path, &st)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EINTR) {
			return 0, err
		}
	}
	if st.Bsize <= 0 {
		return 0, fmt.Errorf("invalid filesystem block size %d for %s", st.Bsize, path)
	}
	freeBytes := float64(uint64(st.Bavail)) * float64(uint64(st.Bsize))
	return freeBytes / bytesPerGiB, nil
}

// readRegularBytesNoFollow opens targetPath non-blocking without following
// symlinks, verifies via fstat that it is a regular file, and reads either up
// to maxBytes (returning FileTooLargeError if exceeded when rejectOversize is
// true) or a bounded prefix of at most maxBytes bytes.
func readRegularBytesNoFollow(targetPath string, maxBytes int64, rejectOversize bool) ([]byte, error) {
	data, _, err := readRegularBytesAndModTimeNoFollow(targetPath, maxBytes, rejectOversize)
	return data, err
}

// readRegularBytesAndModTimeNoFollow performs a single non-blocking O_NOFOLLOW
// open, verifies regular-file mode via fstat, and returns the bounded bytes and
// UTC modification timestamp from the same open file descriptor.
func readRegularBytesAndModTimeNoFollow(targetPath string, maxBytes int64, rejectOversize bool) ([]byte, time.Time, error) {
	if targetPath == "" || strings.ContainsRune(targetPath, 0) {
		return nil, time.Time{}, fmt.Errorf("%w: %q", fsutil.ErrInvalidPath, targetPath)
	}
	flags := syscall.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	var fd int
	var err error
	for {
		fd, err = syscall.Open(targetPath, flags, 0)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	f := os.NewFile(uintptr(fd), targetPath)
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, err
	}
	if !info.Mode().IsRegular() {
		return nil, time.Time{}, fmt.Errorf("%w: %s", fsutil.ErrNotRegularFile, targetPath)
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
