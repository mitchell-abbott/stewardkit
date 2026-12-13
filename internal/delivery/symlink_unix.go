//go:build !windows

package delivery

import "os"

func isInfoSymlinkOrJunction(info os.FileInfo) bool {
	return info.Mode()&os.ModeSymlink != 0
}
