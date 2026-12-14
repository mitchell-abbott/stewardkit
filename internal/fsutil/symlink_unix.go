//go:build !windows

package fsutil

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

// IsSymlinkOrJunction reports whether path is a symbolic link.
//
// Returns (false, nil) when path does not exist or an intermediate component is
// not a directory; propagates permission, loop, and other OS errors fail-closed.
func IsSymlinkOrJunction(path string) (bool, error) {
	if err := validateRawPath(path); err != nil {
		return false, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return false, nil
		}
		return false, err
	}
	return isInfoSymlinkOrJunction(info), nil
}

// IsInfoSymlinkOrJunction reports whether an os.Lstat FileInfo describes a
// symbolic link.
func IsInfoSymlinkOrJunction(info os.FileInfo) bool {
	return isInfoSymlinkOrJunction(info)
}

func isInfoSymlinkOrJunction(info os.FileInfo) bool {
	return info != nil && info.Mode()&os.ModeSymlink != 0
}

func isNotDirErr(err error) bool {
	return errors.Is(err, syscall.ENOTDIR)
}

func isSymlinkLoopErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ELOOP) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "too many links")
}

// openRegularReadOnly opens path non-blocking without following symlinks and
// verifies via fstat that the opened descriptor refers to a regular file.
func openRegularReadOnly(path string) (*os.File, os.FileInfo, error) {
	flags := syscall.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	fd, err := syscall.Open(path, flags, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, path)
		}
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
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

func isSymlinkOpenErr(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK)
}

func openLeafInOpenRoot(curRoot *os.Root, leaf, displayPath string) (*os.File, error) {
	const flags = os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOFOLLOW
	for {
		f, err := curRoot.OpenFile(leaf, flags, 0)
		if err == nil {
			return f, nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if isSymlinkOpenErr(err) {
			return nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, displayPath)
		}
		return nil, err
	}
}
