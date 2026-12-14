//go:build !windows

package fsutil

import (
	"fmt"
	"syscall"
)

const bytesPerGiB = 1024.0 * 1024.0 * 1024.0

// FreeDiskGB returns the available free disk space in GiB for unprivileged users
// on the filesystem containing path.
func FreeDiskGB(path string) (float64, error) {
	if err := validateRawPath(path); err != nil {
		return 0, err
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, fmt.Errorf("invalid filesystem block size %d for %s", st.Bsize, path)
	}
	availBytes := uint64(st.Bavail) * uint64(st.Bsize)
	return float64(availBytes) / bytesPerGiB, nil
}
