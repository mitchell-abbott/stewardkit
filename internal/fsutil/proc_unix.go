//go:build !windows

package fsutil

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// ConfigureProcessGroup isolates cmd into its own POSIX process group and sets
// cmd.Cancel to send SIGKILL to the entire process group (-pid), ensuring
// grandchildren do not survive context cancellation or timeout.
func ConfigureProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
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

// ProcessTree represents an OS-managed process tree handle. On Unix, process
// group signaling via ConfigureProcessGroup already handles grandchildren, so
// AttachProcessTree returns (nil, nil) and all methods are nil-safe no-ops.
type ProcessTree struct{}

// AttachProcessTree is a no-op on Unix and returns (nil, nil).
func AttachProcessTree(_ *exec.Cmd) (*ProcessTree, error) {
	return nil, nil
}

// Kill is a no-op on Unix (safe to call on a nil receiver).
func (*ProcessTree) Kill() {}

// Close is a no-op on Unix (safe to call on a nil receiver).
func (*ProcessTree) Close() {}
