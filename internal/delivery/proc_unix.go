//go:build !windows

package delivery

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

const unixXOK = 0x1

func isExecutableByCurrentUser(path string) bool {
	if path == "" {
		return false
	}
	for {
		err := syscall.Access(path, unixXOK)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return err == nil
	}
}

func configureGhProcessGroup(cmd *exec.Cmd) {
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
