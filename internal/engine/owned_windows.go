package engine

import (
	"context"
	"encoding/binary"
	"fmt"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"
)

var (
	kernel         = syscall.NewLazyDLL("kernel32.dll") // KnownDLL
	createJob      = kernel.NewProc("CreateJobObjectW")
	jobInfo        = kernel.NewProc("SetInformationJobObject")
	assignJob      = kernel.NewProc("AssignProcessToJobObject")
	ctrlEvent      = kernel.NewProc("GenerateConsoleCtrlEvent")
	setCtrlHandler = kernel.NewProc("SetConsoleCtrlHandler")
	consoleHandler = syscall.NewCallback(func(event uintptr) uintptr {
		if event == 0 { // CTRL_C_EVENT in the worker's private console
			return 1
		}
		return 0
	})
)

// StartTUN is called only by the elevated TUN supervisor. It does not expose
// a mixed proxy port or inherit configuration paths from the user's session.
func StartTUN(ctx context.Context, exe string, config []byte, log func(string)) (*Session, error) {
	return start(ctx, exe, 0, config, log, true)
}

func startOwned(cmd *exec.Cmd, tun bool) (ownedProcess, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	if tun {
		if err := prepareTUNChild(cmd); err != nil {
			return ownedProcess{}, err
		}
	}
	h, _, e := createJob.Call(0, 0)
	if h == 0 {
		return ownedProcess{}, fmt.Errorf("CreateJobObject: %w", e)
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
		return ownedProcess{}, fmt.Errorf("SetInformationJobObject: %w", e)
	}
	if err := cmd.Start(); err != nil {
		stop()
		return ownedProcess{}, err
	}
	// The child cannot start its listeners until we provide the config on stdin.
	ph, err := syscall.OpenProcess(0x0001|0x0100, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = cmd.Process.Kill()
		stop()
		return ownedProcess{}, err
	}
	ok, _, e := assignJob.Call(h, uintptr(ph))
	_ = syscall.CloseHandle(ph)
	if ok == 0 {
		_ = cmd.Process.Kill()
		stop()
		return ownedProcess{}, fmt.Errorf("AssignProcessToJobObject: %w", e)
	}
	child := ownedProcess{kill: stop}
	if tun {
		child.interrupt = func() bool {
			// Only the worker and its children share this new console. The
			// worker handles CTRL+C itself so it can finish recovery.
			ok, _, _ := ctrlEvent.Call(0, 0)
			return ok != 0
		}
	}
	return child, nil
}

func prepareTUNChild(cmd *exec.Cmd) error {
	var win [260]uint16
	n, _, e := kernel.NewProc("GetWindowsDirectoryW").Call(uintptr(unsafe.Pointer(&win[0])), uintptr(len(win)))
	if n == 0 || n >= uintptr(len(win)) {
		return fmt.Errorf("GetWindowsDirectoryW: %w", e)
	}
	root := syscall.UTF16ToString(win[:n])
	// tunstate creates this protected subtree for the driver installer so
	// cleanup can remove its remnants without walking unrelated directories.
	temp := filepath.Join(cmd.Dir, "temp")
	cmd.Env = []string{
		"SystemRoot=" + root, "WINDIR=" + root, "SystemDrive=" + filepath.VolumeName(root),
		"PATH=" + filepath.Join(root, "System32"), "TEMP=" + temp, "TMP=" + temp,
	}
	// Isolate the elevated worker and the child from any inherited terminal.
	// FreeConsole succeeds even when the worker is not currently attached.
	if ok, _, e := kernel.NewProc("FreeConsole").Call(); ok == 0 {
		return fmt.Errorf("FreeConsole: %w", e)
	}
	if ok, _, e := kernel.NewProc("AllocConsole").Call(); ok == 0 {
		return fmt.Errorf("AllocConsole: %w", e)
	}
	if ok, _, e := setCtrlHandler.Call(consoleHandler, 1); ok == 0 {
		return fmt.Errorf("SetConsoleCtrlHandler: %w", e)
	}
	if hwnd, _, _ := kernel.NewProc("GetConsoleWindow").Call(); hwnd != 0 {
		syscall.NewLazyDLL("user32.dll").NewProc("ShowWindow").Call(hwnd, 0)
	}
	cmd.SysProcAttr.CreationFlags = 0 // inherit the private console and receive CTRL+C
	return nil
}
