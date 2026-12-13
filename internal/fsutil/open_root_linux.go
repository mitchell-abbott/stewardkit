//go:build linux

package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// openRegularInRoot atomically traverses relParts starting from rootResolved
// using openat(2) with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC on every intermediate
// segment and O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC on the final leaf,
// verifying via fstat(2) that the opened descriptor is a regular file.
func openRegularInRoot(rootResolved string, relParts []string) (*os.File, os.FileInfo, error) {
	filtered := make([]string, 0, len(relParts))
	lastDotDot := -1
	for _, part := range relParts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			lastDotDot = len(filtered)
		}
		filtered = append(filtered, part)
	}
	if len(filtered) == 0 {
		return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, rootResolved)
	}

	rootFd, err := syscall.Open(rootResolved, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, &os.PathError{Op: "open", Path: rootResolved, Err: err}
	}

	fdStack := []int{rootFd}
	pathStack := []string{rootResolved}
	closeAll := func() {
		for i := len(fdStack) - 1; i >= 0; i-- {
			_ = syscall.Close(fdStack[i])
		}
		fdStack = nil
	}
	defer closeAll()

	for i, part := range filtered {
		isLast := i == len(filtered)-1
		if part == ".." {
			if len(fdStack) <= 1 {
				return nil, nil, fmt.Errorf("%w: %s", ErrPathEscapesRoot, rootResolved)
			}
			_ = syscall.Close(fdStack[len(fdStack)-1])
			fdStack = fdStack[:len(fdStack)-1]
			pathStack = pathStack[:len(pathStack)-1]
			if isLast {
				return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, pathStack[len(pathStack)-1])
			}
			continue
		}

		curFd := fdStack[len(fdStack)-1]
		compPath := filepath.Join(pathStack[len(pathStack)-1], part)

		if !isLast {
			nextFd, openErr := syscall.Openat(
				curFd,
				part,
				syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,
				0,
			)
			if openErr != nil {
				if errors.Is(openErr, syscall.ELOOP) || errors.Is(openErr, syscall.EMLINK) {
					return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, compPath)
				}
				if errors.Is(openErr, syscall.ENOTDIR) {
					if isLink, _ := IsSymlinkOrJunction(compPath); isLink {
						return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, compPath)
					}
				}
				return nil, nil, &os.PathError{Op: "open", Path: compPath, Err: openErr}
			}
			if i < lastDotDot {
				fdStack = append(fdStack, nextFd)
				pathStack = append(pathStack, compPath)
			} else {
				closeAll()
				fdStack = []int{nextFd}
				pathStack = []string{compPath}
			}
			continue
		}

		leafFd, openErr := syscall.Openat(
			curFd,
			part,
			syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,
			0,
		)
		if openErr != nil {
			if errors.Is(openErr, syscall.ELOOP) || errors.Is(openErr, syscall.EMLINK) {
				return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, compPath)
			}
			return nil, nil, &os.PathError{Op: "open", Path: compPath, Err: openErr}
		}

		f := os.NewFile(uintptr(leafFd), compPath)
		info, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return nil, nil, statErr
		}
		if !info.Mode().IsRegular() {
			_ = f.Close()
			return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, compPath)
		}
		return f, info, nil
	}

	return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, rootResolved)
}
