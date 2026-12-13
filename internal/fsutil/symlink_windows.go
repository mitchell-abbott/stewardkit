//go:build windows

package fsutil

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

const (
	winErrorFileNotFound        syscall.Errno = 2
	winErrorPathNotFound        syscall.Errno = 3
	winErrorCantResolveFilename syscall.Errno = 1921
)

// IsSymlinkOrJunction reports whether path is a symbolic link or Windows NTFS
// directory junction / reparse point.
//
// Returns (false, nil) when path does not exist; propagates other OS errors
// fail-closed.
func IsSymlinkOrJunction(path string) (bool, error) {
	if err := validateRawPath(path); err != nil {
		return false, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) ||
			errors.Is(err, winErrorFileNotFound) ||
			errors.Is(err, winErrorPathNotFound) {
			return false, nil
		}
		return false, err
	}
	return isInfoSymlinkOrJunction(info), nil
}

func isInfoSymlinkOrJunction(info os.FileInfo) bool {
	if info.Mode()&os.ModeSymlink != 0 {
		return true
	}
	if sys, ok := info.Sys().(*syscall.Win32FileAttributeData); ok && sys != nil {
		if sys.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return true
		}
	}
	return false
}

func isNotDirErr(err error) bool {
	return errors.Is(err, winErrorPathNotFound)
}

func isSymlinkLoopErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, winErrorCantResolveFilename) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "too many links")
}

// openRegularReadOnly verifies path is not a symlink/junction, opens it read-only,
// and confirms via handle stat that it is a regular file.
func openRegularReadOnly(path string) (*os.File, os.FileInfo, error) {
	isLink, err := IsSymlinkOrJunction(path)
	if err != nil {
		return nil, nil, err
	}
	if isLink {
		return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, path)
	}
	return f, info, nil
}
