//go:build !windows

package sweepprep

import (
	"errors"
	"os/exec"
	"syscall"
)

func configureProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if pid > 0 {
		if err := syscall.Kill(-pid, syscall.SIGKILL); err == nil {
			return
		}
	}
	_ = cmd.Process.Kill()
}

type processTree struct{}

func attachProcessTree(_ *exec.Cmd) *processTree {
	return &processTree{}
}

func (pt *processTree) kill(cmd *exec.Cmd) {
	killProcessTree(cmd)
}

func (pt *processTree) close() {}

func isSymlinkLoopErr(err error) bool {
	return errors.Is(err, syscall.ELOOP)
}
