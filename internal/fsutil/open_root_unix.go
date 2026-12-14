//go:build !windows && !linux

package fsutil

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// openRegularInRoot traverses relParts starting from rootResolved using
// dirfd-backed os.Root handles, verifying each intermediate directory via
// Lstat + OpenRoot + os.SameFile (rejecting internal and external symlinks)
// and opening the final leaf non-blocking via OpenFile(O_RDONLY|O_NONBLOCK)
// with fstat + os.SameFile regular-file validation.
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

	rootHandle, err := os.OpenRoot(rootResolved)
	if err != nil {
		return nil, nil, err
	}

	rootStack := []*os.Root{rootHandle}
	pathStack := []string{rootResolved}
	closeAll := func() {
		for i := len(rootStack) - 1; i >= 0; i-- {
			_ = rootStack[i].Close()
		}
		rootStack = nil
	}
	defer closeAll()

	for i, part := range filtered {
		isLast := i == len(filtered)-1
		if part == ".." {
			if len(rootStack) <= 1 {
				return nil, nil, fmt.Errorf("%w: %s", ErrPathEscapesRoot, rootResolved)
			}
			_ = rootStack[len(rootStack)-1].Close()
			rootStack = rootStack[:len(rootStack)-1]
			pathStack = pathStack[:len(pathStack)-1]
			if isLast {
				return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, pathStack[len(pathStack)-1])
			}
			continue
		}

		curRoot := rootStack[len(rootStack)-1]
		compPath := filepath.Join(pathStack[len(pathStack)-1], part)

		linfo, lstatErr := curRoot.Lstat(part)
		if lstatErr != nil {
			return nil, nil, lstatErr
		}
		if isInfoSymlinkOrJunction(linfo) {
			return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, compPath)
		}

		if !isLast {
			if !linfo.IsDir() {
				return nil, nil, &os.PathError{Op: "open", Path: compPath, Err: syscall.ENOTDIR}
			}
			nextRoot, openErr := curRoot.OpenRoot(part)
			if openErr != nil {
				return nil, nil, openErr
			}
			nextInfo, statErr := nextRoot.Stat(".")
			if statErr != nil {
				_ = nextRoot.Close()
				return nil, nil, statErr
			}
			if !os.SameFile(linfo, nextInfo) {
				_ = nextRoot.Close()
				return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, compPath)
			}
			if i < lastDotDot {
				rootStack = append(rootStack, nextRoot)
				pathStack = append(pathStack, compPath)
			} else {
				closeAll()
				rootStack = []*os.Root{nextRoot}
				pathStack = []string{compPath}
			}
			continue
		}

		if !linfo.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, compPath)
		}
		f, openErr := curRoot.OpenFile(part, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if openErr != nil {
			return nil, nil, openErr
		}
		finfo, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return nil, nil, statErr
		}
		if !finfo.Mode().IsRegular() {
			_ = f.Close()
			return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, compPath)
		}
		if !os.SameFile(linfo, finfo) {
			_ = f.Close()
			return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, compPath)
		}
		return f, finfo, nil
	}

	return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, rootResolved)
}
