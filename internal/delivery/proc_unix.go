//go:build !windows

package delivery

import (
	"errors"
	"syscall"
)

const unixXOK = 0x1

func isExecutableByCurrentUser(path string) bool {
	if path == "" {
		return false
	}
	for {
		err := syscall.Access(path, unixXOK)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return err == nil
	}
}
