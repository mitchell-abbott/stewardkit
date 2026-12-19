//go:build !windows

package doctor

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// readRegularBytesAndModTimeNoFollow performs a single non-blocking O_NOFOLLOW
// open, verifies regular-file mode via fstat, and returns the bounded bytes and
// UTC modification timestamp from the same open file descriptor.
func readRegularBytesAndModTimeNoFollow(targetPath string, maxBytes int64, rejectOversize bool) ([]byte, time.Time, error) {
	if targetPath == "" || strings.ContainsRune(targetPath, 0) {
		return nil, time.Time{}, fmt.Errorf("%w: %q", fsutil.ErrInvalidPath, prescreens.RedactSecretsInText(targetPath))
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

	return readBoundedRegularFile(f, targetPath, nil, maxBytes, rejectOversize)
}
