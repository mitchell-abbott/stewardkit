//go:build !windows

package skills

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// ReadSkillTextBounded safely opens a canonical regular SKILL.md non-blocking
// without following symlinks, reads at most MaxSkillReadBytes (+1 to detect
// truncation), and validates strict UTF-8 with RFC 3629-safe truncation.
// Returns (text, warning).
func ReadSkillTextBounded(skillMD string) (string, string) {
	st, err := os.Stat(skillMD)
	if err != nil {
		return "", fmt.Sprintf("%s: unable to inspect file (%v)", skillMD, err)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Sprintf("%s: skipping non-regular file", skillMD)
	}

	flags := syscall.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	var fd int
	for {
		fd, err = syscall.Open(skillMD, flags, 0)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		return "", fmt.Sprintf("%s: unable to read file (%v)", skillMD, err)
	}
	f := os.NewFile(uintptr(fd), skillMD)
	defer f.Close()

	fst, err := f.Stat()
	if err != nil {
		return "", fmt.Sprintf("%s: unable to read file (%v)", skillMD, err)
	}
	if !fst.Mode().IsRegular() {
		return "", fmt.Sprintf("%s: skipping non-regular file", skillMD)
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxSkillReadBytes+1))
	if err != nil {
		return "", fmt.Sprintf("%s: unable to read file (%v)", skillMD, err)
	}

	return decodeBoundedSkillUTF8(skillMD, raw)
}
