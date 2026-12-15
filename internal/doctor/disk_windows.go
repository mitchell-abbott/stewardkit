//go:build windows

package doctor

import (
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

const bytesPerGiB = 1024.0 * 1024.0 * 1024.0

var (
	kernel32DLL         = syscall.NewLazyDLL("kernel32.dll")
	procGetDiskFreeSpEx = kernel32DLL.NewProc("GetDiskFreeSpaceExW")
)

// freeDiskGB returns the available free disk space in GiB for the calling user
// on the volume containing path using Win32 GetDiskFreeSpaceExW.
func freeDiskGB(path string) (float64, error) {
	if path == "" || strings.ContainsRune(path, 0) {
		return 0, fmt.Errorf("%w: %q", fsutil.ErrInvalidPath, path)
	}
	ptr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var freeBytesAvailable, totalNumberOfBytes, totalNumberOfFreeBytes uint64
	r1, _, callErr := procGetDiskFreeSpEx.Call(
		uintptr(unsafe.Pointer(ptr)),
		uintptr(unsafe.Pointer(&freeBytesAvailable)),
		uintptr(unsafe.Pointer(&totalNumberOfBytes)),
		uintptr(unsafe.Pointer(&totalNumberOfFreeBytes)),
	)
	if r1 == 0 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return 0, callErr
		}
		return 0, syscall.EINVAL
	}
	return float64(freeBytesAvailable) / bytesPerGiB, nil
}

// readRegularBytesNoFollow verifies targetPath is not a symlink or junction,
// opens it read-only via CreateFile with FILE_FLAG_OPEN_REPARSE_POINT so
// reparse points are never followed, validates handle attributes, FILE_TYPE_DISK,
// regular-file mode, and handle identity via os.SameFile, and reads either up
// to maxBytes (returning FileTooLargeError if exceeded when rejectOversize is
// true) or a bounded prefix of at most maxBytes bytes.
func readRegularBytesNoFollow(targetPath string, maxBytes int64, rejectOversize bool) ([]byte, error) {
	data, _, err := readRegularBytesAndModTimeNoFollow(targetPath, maxBytes, rejectOversize)
	return data, err
}

// readRegularBytesAndModTimeNoFollow performs a single reparse-safe open on
// Windows and returns the bounded bytes and UTC modification timestamp from the
// same verified handle.
func readRegularBytesAndModTimeNoFollow(targetPath string, maxBytes int64, rejectOversize bool) ([]byte, time.Time, error) {
	if targetPath == "" || strings.ContainsRune(targetPath, 0) {
		return nil, time.Time{}, fmt.Errorf("%w: %q", fsutil.ErrInvalidPath, targetPath)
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

	info, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, err
	}
	if !info.Mode().IsRegular() {
		return nil, time.Time{}, fmt.Errorf("%w: %s", fsutil.ErrNotRegularFile, targetPath)
	}
	if !os.SameFile(linfo, info) {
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
