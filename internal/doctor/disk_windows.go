//go:build windows

package doctor

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// readRegularBytesAndModTimeNoFollow performs a single reparse-safe open on
// Windows and returns the bounded bytes and UTC modification timestamp from the
// same verified handle.
func readRegularBytesAndModTimeNoFollow(targetPath string, maxBytes int64, rejectOversize bool) ([]byte, time.Time, error) {
	if targetPath == "" || strings.ContainsRune(targetPath, 0) {
		return nil, time.Time{}, fmt.Errorf("%w: %q", fsutil.ErrInvalidPath, prescreens.RedactSecretsInText(targetPath))
	}
	isLink, err := fsutil.IsSymlinkOrJunction(targetPath)
	if err != nil {
		return nil, time.Time{}, err
	}
	if isLink {
		return nil, time.Time{}, fmt.Errorf("%w: %s", fsutil.ErrSymlinkOrJunction, targetPath)
	}
	linfo, err := os.Lstat(targetPath)
	if err != nil {
		return nil, time.Time{}, err
	}
	if !linfo.Mode().IsRegular() {
		return nil, time.Time{}, fmt.Errorf("%w: %s", fsutil.ErrNotRegularFile, targetPath)
	}

	pathPtr, err := syscall.UTF16PtrFromString(targetPath)
	if err != nil {
		return nil, time.Time{}, err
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
		return nil, time.Time{}, &os.PathError{Op: "open", Path: targetPath, Err: err}
	}

	var byHandle syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &byHandle); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, time.Time{}, &os.PathError{Op: "stat", Path: targetPath, Err: err}
	}
	if byHandle.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = syscall.CloseHandle(h)
		return nil, time.Time{}, fmt.Errorf("%w: %s", fsutil.ErrSymlinkOrJunction, targetPath)
	}
	if byHandle.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = syscall.CloseHandle(h)
		return nil, time.Time{}, fmt.Errorf("%w: %s", fsutil.ErrNotRegularFile, targetPath)
	}

	fileType, err := syscall.GetFileType(h)
	if err != nil {
		_ = syscall.CloseHandle(h)
		return nil, time.Time{}, &os.PathError{Op: "stat", Path: targetPath, Err: err}
	}
	if fileType != syscall.FILE_TYPE_DISK {
		_ = syscall.CloseHandle(h)
		return nil, time.Time{}, fmt.Errorf("%w: %s", fsutil.ErrNotRegularFile, targetPath)
	}

	f := os.NewFile(uintptr(h), targetPath)
	defer f.Close()

	return readBoundedRegularFile(f, targetPath, linfo, maxBytes, rejectOversize)
}
