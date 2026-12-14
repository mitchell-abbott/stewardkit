//go:build windows

package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

// IsInfoSymlinkOrJunction reports whether an os.Lstat FileInfo describes a
// symbolic link or Windows NTFS directory junction / reparse point.
func IsInfoSymlinkOrJunction(info os.FileInfo) bool {
	return isInfoSymlinkOrJunction(info)
}

func isInfoSymlinkOrJunction(info os.FileInfo) bool {
	if info == nil {
		return false
	}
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

// openRegularReadOnly verifies path via Lstat before opening (preventing named
// pipe or console device opens), opens with FILE_FLAG_OPEN_REPARSE_POINT so
// symlinks/junctions are never followed, and validates handle attributes and
// FILE_TYPE_DISK on the opened handle.
func openRegularReadOnly(path string) (*os.File, os.FileInfo, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if isInfoSymlinkOrJunction(linfo) {
		return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, path)
	}
	if !linfo.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, path)
	}

	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, nil, err
	}

	shareMode := uint32(syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE)
	attrs := uint32(syscall.FILE_ATTRIBUTE_NORMAL | syscall.FILE_FLAG_OPEN_REPARSE_POINT)
	h, err := syscall.CreateFile(
		pathPtr,
		syscall.GENERIC_READ,
		shareMode,
		nil,
		syscall.OPEN_EXISTING,
		attrs,
		0,
	)
	if err != nil {
		return nil, nil, &os.PathError{Op: "open", Path: path, Err: err}
	}

	var byHandle syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &byHandle); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, nil, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if byHandle.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = syscall.CloseHandle(h)
		return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, path)
	}
	if byHandle.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = syscall.CloseHandle(h)
		return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, path)
	}

	fileType, err := syscall.GetFileType(h)
	if err != nil {
		_ = syscall.CloseHandle(h)
		return nil, nil, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if fileType != syscall.FILE_TYPE_DISK {
		_ = syscall.CloseHandle(h)
		return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, path)
	}

	f := os.NewFile(uintptr(h), path)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, path)
	}
	if !os.SameFile(linfo, info) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, path)
	}
	return f, info, nil
}

// openRegularInRoot walks relParts inside os.OpenRoot(rootResolved) rejecting
// escapes and any symlink/junction component, then opens the verified leaf via
// openRegularReadOnly and confirms handle identity with os.SameFile.
func openRegularInRoot(rootResolved string, relParts []string) (*os.File, os.FileInfo, error) {
	filtered := make([]string, 0, len(relParts))
	for _, part := range relParts {
		if part == "" || part == "." {
			continue
		}
		filtered = append(filtered, part)
	}
	if len(filtered) == 0 {
		return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, rootResolved)
	}

	rootHandle, err := os.OpenRoot(rootResolved)
	if err != nil {
		return nil, nil, err
	}
	defer rootHandle.Close()

	stack := make([]string, 0, len(filtered))
	var leafLinfo os.FileInfo
	for i, part := range filtered {
		isLast := i == len(filtered)-1
		if part == ".." {
			if len(stack) == 0 {
				return nil, nil, fmt.Errorf("%w: %s", ErrPathEscapesRoot, rootResolved)
			}
			stack = stack[:len(stack)-1]
			if isLast {
				return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, rootResolved)
			}
			continue
		}

		stack = append(stack, part)
		relSlash := strings.Join(stack, "/")
		compPath := filepath.Join(rootResolved, filepath.FromSlash(relSlash))

		info, lstatErr := rootHandle.Lstat(relSlash)
		if lstatErr != nil {
			return nil, nil, lstatErr
		}
		if isInfoSymlinkOrJunction(info) {
			return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, compPath)
		}
		if !isLast {
			if !info.IsDir() {
				return nil, nil, &os.PathError{Op: "open", Path: compPath, Err: winErrorPathNotFound}
			}
		} else {
			if !info.Mode().IsRegular() {
				return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, compPath)
			}
			leafLinfo = info
		}
	}

	if len(stack) == 0 {
		return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, rootResolved)
	}

	fullPath := filepath.Join(rootResolved, filepath.FromSlash(strings.Join(stack, "/")))
	if !IsWithinRoot(rootResolved, fullPath) {
		return nil, nil, fmt.Errorf("%w: %s resolves outside %s", ErrPathEscapesRoot, fullPath, rootResolved)
	}

	f, info, err := openRegularReadOnly(fullPath)
	if err != nil {
		return nil, nil, err
	}
	if leafLinfo != nil && !os.SameFile(leafLinfo, info) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, fullPath)
	}
	return f, info, nil
}

func isSymlinkOpenErr(err error) bool {
	return false
}

func openLeafInOpenRoot(curRoot *os.Root, leaf, displayPath string) (*os.File, error) {
	f, err := curRoot.Open(leaf)
	if err != nil {
		return nil, err
	}
	rawConn, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	var handleErr error
	ctrlErr := rawConn.Control(func(fd uintptr) {
		h := syscall.Handle(fd)
		var byHandle syscall.ByHandleFileInformation
		if err := syscall.GetFileInformationByHandle(h, &byHandle); err != nil {
			handleErr = &os.PathError{Op: "stat", Path: displayPath, Err: err}
			return
		}
		if byHandle.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			handleErr = fmt.Errorf("%w: %s", ErrSymlinkOrJunction, displayPath)
			return
		}
		if byHandle.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
			handleErr = fmt.Errorf("%w: %s", ErrNotRegularFile, displayPath)
			return
		}
		fileType, err := syscall.GetFileType(h)
		if err != nil {
			handleErr = &os.PathError{Op: "stat", Path: displayPath, Err: err}
			return
		}
		if fileType != syscall.FILE_TYPE_DISK {
			handleErr = fmt.Errorf("%w: %s", ErrNotRegularFile, displayPath)
			return
		}
	})
	if ctrlErr != nil {
		_ = f.Close()
		return nil, ctrlErr
	}
	if handleErr != nil {
		_ = f.Close()
		return nil, handleErr
	}
	return f, nil
}
