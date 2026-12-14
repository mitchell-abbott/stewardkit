//go:build windows

package sweepprep

import (
	"errors"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
)

const (
	createNewProcessGroup                  = 0x00000200
	jobObjectExtendedLimitInformationClass = 9
	jobObjectLimitKillOnJobClose           = 0x00002000
	processSetQuota                        = 0x0100
	processTerminate                       = 0x0001
)

var (
	kernel32DLL                 = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW        = kernel32DLL.NewProc("CreateJobObjectW")
	procSetInformationJobObject = kernel32DLL.NewProc("SetInformationJobObject")
	procAssignProcessToJobObj   = kernel32DLL.NewProc("AssignProcessToJobObject")
	procTerminateJobObject      = kernel32DLL.NewProc("TerminateJobObject")
	procCloseHandle             = kernel32DLL.NewProc("CloseHandle")
)

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInformation struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

type processTree struct {
	job syscall.Handle
}

func configureProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNewProcessGroup,
	}
}

// attachProcessTree binds cmd to an unnamed Win32 Job Object configured with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so timeout termination and handle cleanup
// cleanly terminate grandchild opt-in test processes. Falls back gracefully to
// cmd.Process.Kill() if job assignment is disallowed in restricted nested-job
// environments.
func attachProcessTree(cmd *exec.Cmd) *processTree {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return &processTree{}
	}
	if err := kernel32DLL.Load(); err != nil {
		return &processTree{}
	}
	job, _, _ := procCreateJobObjectW.Call(0, 0)
	if job == 0 {
		return &processTree{}
	}

	var info jobObjectExtendedLimitInformation
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	r1, _, _ := procSetInformationJobObject.Call(
		job,
		uintptr(jobObjectExtendedLimitInformationClass),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r1 == 0 {
		_, _, _ = procCloseHandle.Call(job)
		return &processTree{}
	}

	procHandle, err := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(cmd.Process.Pid))
	if err != nil || procHandle == 0 {
		_, _, _ = procCloseHandle.Call(job)
		return &processTree{}
	}
	assigned, _, _ := procAssignProcessToJobObj.Call(job, uintptr(procHandle))
	_, _, _ = procCloseHandle.Call(uintptr(procHandle))
	if assigned == 0 {
		_, _, _ = procCloseHandle.Call(job)
		return &processTree{}
	}
	return &processTree{job: syscall.Handle(job)}
}

func (pt *processTree) kill(cmd *exec.Cmd) {
	if pt != nil && pt.job != 0 {
		r1, _, _ := procTerminateJobObject.Call(uintptr(pt.job), 1)
		if r1 != 0 {
			return
		}
	}
	killProcessTree(cmd)
}

func (pt *processTree) close() {
	if pt != nil && pt.job != 0 {
		_, _, _ = procCloseHandle.Call(uintptr(pt.job))
		pt.job = 0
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
