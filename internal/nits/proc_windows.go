//go:build windows

package nits

import (
	"os/exec"
	"syscall"
)

const createNewProcessGroup = 0x00000200

func configureCommandProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNewProcessGroup,
	}
}
