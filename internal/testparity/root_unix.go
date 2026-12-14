//go:build !windows

package testparity

import "os"

func isInfoSymlinkOrJunction(info os.FileInfo) bool {
	return info != nil && info.Mode()&os.ModeSymlink != 0
}
