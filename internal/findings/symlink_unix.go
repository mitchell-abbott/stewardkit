//go:build !windows

package findings

import (
	"io/fs"
	"os"
)

func isInfoSymlinkOrJunction(info fs.FileInfo) bool {
	return info.Mode()&os.ModeSymlink != 0
}
