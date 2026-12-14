//go:build !windows

package testparity

import (
	"os"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

func isInfoSymlinkOrJunction(info os.FileInfo) bool {
	return fsutil.IsInfoSymlinkOrJunction(info)
}
