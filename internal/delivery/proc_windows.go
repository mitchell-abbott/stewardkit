//go:build windows

package delivery

import (
	"os/exec"
	"syscall"
)

const createNewProcessGroup = 0x00000200

func isExecutableByCurrentUser(_ string) bool {
	return true
}

func configureGhProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNewProcessGroup,
	}
}
