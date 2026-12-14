//go:build windows

package testparsers

import (
	"os"
	"syscall"
)

func isInfoSymlinkOrJunction(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return true
	}
	if sys, ok := info.Sys().(*syscall.Win32FileAttributeData); ok && sys != nil {
		if sys.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return true
		}
	}
	return false
}

func openFileInRootNonBlocking(r *os.Root, name string) (*os.File, error) {
	return r.Open(name)
}
