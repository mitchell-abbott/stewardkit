//go:build !windows

package nits

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func configureCommandProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		pid := cmd.Process.Pid
		if pid > 0 {
			if err := syscall.Kill(-pid, syscall.SIGKILL); err == nil {
				return nil
			} else if errors.Is(err, syscall.ESRCH) {
				return os.ErrProcessDone
			}
		}
		return cmd.Process.Kill()
	}
}
