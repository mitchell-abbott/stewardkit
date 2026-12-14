//go:build !windows

package sweepprep

import (
	"errors"
	"syscall"
)

func isSymlinkLoopErr(err error) bool {
	return errors.Is(err, syscall.ELOOP)
}
