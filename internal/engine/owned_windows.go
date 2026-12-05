package engine

import (
	"encoding/binary"
	"fmt"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

var (
	kernel    = syscall.NewLazyDLL("kernel32.dll") // KnownDLL
	createJob = kernel.NewProc("CreateJobObjectW")
	jobInfo   = kernel.NewProc("SetInformationJobObject")
	assignJob = kernel.NewProc("AssignProcessToJobObject")
)

func startOwned(cmd *exec.Cmd) (func(), error) {
	h, _, e := createJob.Call(0, 0)
	if h == 0 {
		return nil, fmt.Errorf("CreateJobObject: %w", e)
	}
	stop := sync.OnceFunc(func() { _ = syscall.CloseHandle(syscall.Handle(h)) })
	// JOBOBJECT_EXTENDED_LIMIT_INFORMATION. Only LimitFlags is set, at offset
	// 16 in both ABIs; the struct is 112 bytes on x86 and 144 on x64.
	var info [144]byte
	size := uintptr(112)
	if unsafe.Sizeof(h) == 8 {
		size = 144
	}
	binary.LittleEndian.PutUint32(info[16:], 0x2000) // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if ok, _, e := jobInfo.Call(h, 9, uintptr(unsafe.Pointer(&info[0])), size); ok == 0 {
		stop()
		return nil, fmt.Errorf("SetInformationJobObject: %w", e)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	if err := cmd.Start(); err != nil {
		stop()
		return nil, err
	}
	// The child cannot start its listeners until we provide the config on stdin.
	ph, err := syscall.OpenProcess(0x0001|0x0100, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = cmd.Process.Kill()
		stop()
		return nil, err
	}
	ok, _, e := assignJob.Call(h, uintptr(ph))
	_ = syscall.CloseHandle(ph)
	if ok == 0 {
		_ = cmd.Process.Kill()
		stop()
		return nil, fmt.Errorf("AssignProcessToJobObject: %w", e)
	}
	return stop, nil
}
