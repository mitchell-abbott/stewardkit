//go:build !windows

package testparsers

import (
	"os"
	"syscall"
)

func isInfoSymlinkOrJunction(info os.FileInfo) bool {
	return info != nil && info.Mode()&os.ModeSymlink != 0
}

func openFileInRootNonBlocking(r *os.Root, name string) (*os.File, error) {
	return r.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
