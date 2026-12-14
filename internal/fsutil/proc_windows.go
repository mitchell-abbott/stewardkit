//go:build windows

package fsutil

import (
	"os/exec"
	"sync"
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

// ConfigureProcessGroup isolates cmd into a new Windows process group.
func ConfigureProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNewProcessGroup,
	}
}

// ProcessTree holds a Win32 Job Object handle configured with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so timeout/cancellation and handle cleanup
// terminate the full child and grandchild process tree. All methods are safe on
// a nil receiver and concurrency-safe.
type ProcessTree struct {
	mu  sync.Mutex
	job syscall.Handle
}

// AttachProcessTree binds a started cmd to an unnamed Win32 Job Object with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE. Falls back gracefully by returning
// (nil, nil) if job creation or assignment is disallowed in restricted
// nested-job environments, so callers can still rely on cmd.Process.Kill().
func AttachProcessTree(cmd *exec.Cmd) (*ProcessTree, error) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return nil, nil
	}
	if err := kernel32DLL.Load(); err != nil {
		return nil, nil
	}
	job, _, _ := procCreateJobObjectW.Call(0, 0)
	if job == 0 {
		return nil, nil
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
		return nil, nil
	}

	procHandle, err := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(cmd.Process.Pid))
	if err != nil || procHandle == 0 {
		_, _, _ = procCloseHandle.Call(job)
		return nil, nil
	}
	assigned, _, _ := procAssignProcessToJobObj.Call(job, uintptr(procHandle))
	_, _, _ = procCloseHandle.Call(uintptr(procHandle))
	if assigned == 0 {
		_, _, _ = procCloseHandle.Call(job)
		return nil, nil
	}
	return &ProcessTree{job: syscall.Handle(job)}, nil
}

// Kill terminates all processes currently assigned to the Win32 Job Object.
// Safe on a nil receiver and safe to call concurrently with Close.
func (pt *ProcessTree) Kill() {
	if pt == nil {
		return
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if pt.job != 0 {
		_, _, _ = procTerminateJobObject.Call(uintptr(pt.job), 1)
	}
}

// Close closes the underlying Win32 Job Object handle (also terminating any
// remaining job processes via JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE). Safe on a
// nil receiver and safe to call multiple times or concurrently with Kill.
func (pt *ProcessTree) Close() {
	if pt == nil {
		return
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if pt.job != 0 {
		_, _, _ = procCloseHandle.Call(uintptr(pt.job))
		pt.job = 0
	}
}
