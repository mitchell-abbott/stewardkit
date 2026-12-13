//go:build windows

package sweepprep

import (
	"errors"
	"os/exec"
	"strings"
	"syscall"
)

const createNewProcessGroup = 0x00000200

func configureProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNewProcessGroup,
	}
}

func killProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}

func isSymlinkLoopErr(err error) bool {
	if err == nil {
		return false
	}
	// ERROR_CANT_RESOLVE_FILENAME (1921) and ERROR_TOO_MANY_LINKS (1142)
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if errno == syscall.Errno(1921) || errno == syscall.Errno(1142) {
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "too many levels of symbolic links") ||
		strings.Contains(msg, "cannot be resolved by the system")
}
