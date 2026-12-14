//go:build windows

package fsutil

import (
	"syscall"
	"unsafe"
)

const bytesPerGiB = 1024.0 * 1024.0 * 1024.0

var (
	kernel32DLL         = syscall.NewLazyDLL("kernel32.dll")
	procGetDiskFreeSpEx = kernel32DLL.NewProc("GetDiskFreeSpaceExW")
)

// FreeDiskGB returns the available free disk space in GiB for the calling user
// on the volume containing path.
func FreeDiskGB(path string) (float64, error) {
	if err := validateRawPath(path); err != nil {
		return 0, err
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
