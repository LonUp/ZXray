//go:build windows

package wintunrun

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	workerArgument            = "--zxray-wintun-worker"
	workerPipePrefix          = `\\.\pipe\zxray-tun-`
	pipeAccessDuplex          = 0x00000003
	pipeFirstInstance         = 0x00080000
	pipeRejectRemoteClients   = 0x00000008
	pipeNowait                = 0x00000001
	pipeConnected             = 535
	pipeListening             = 536
	fileOpenExisting          = 3
	fileGenericRead           = 0x80000000
	fileGenericWrite          = 0x40000000
	fileFlagOverlapped        = 0x40000000
	securitySQOSPresent       = 0x00100000
	securityIdentification    = 0x00010000
	errorPipeBusy             = 231
	errorNoData               = 232
	errorBrokenPipe           = 109
	errorHandleEOF            = 38
	errorIOPending            = 997
	errorOperationAborted     = 995
	shellExecuteNoCloseHandle = 0x00000040
	shellExecuteNoAsync       = 0x00000100
	waitFailed                = 0xFFFFFFFF
	waitObject0               = 0
	infinite                  = 0xFFFFFFFF
	tokenQuery                = 0x0008
	tokenUser                 = 1
	tokenElevation            = 20
	processQueryLimitedInfo   = 0x1000
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")

	procCreateNamedPipeW           = kernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe           = kernel32.NewProc("ConnectNamedPipe")
	procCreateFileW                = kernel32.NewProc("CreateFileW")
	procWaitNamedPipeW             = kernel32.NewProc("WaitNamedPipeW")
	procSetNamedPipeHandleState    = kernel32.NewProc("SetNamedPipeHandleState")
	procReadFile                   = kernel32.NewProc("ReadFile")
	procWriteFile                  = kernel32.NewProc("WriteFile")
	procCreateEventW               = kernel32.NewProc("CreateEventW")
	procCancelIoEx                 = kernel32.NewProc("CancelIoEx")
	procGetOverlappedResult        = kernel32.NewProc("GetOverlappedResult")
	procGetNamedPipeClientPID      = kernel32.NewProc("GetNamedPipeClientProcessId")
	procGetNamedPipeServerPID      = kernel32.NewProc("GetNamedPipeServerProcessId")
	procGetCurrentProcess          = kernel32.NewProc("GetCurrentProcess")
	procGetProcessID               = kernel32.NewProc("GetProcessId")
	procOpenProcess                = kernel32.NewProc("OpenProcess")
	procQueryFullProcessImageNameW = kernel32.NewProc("QueryFullProcessImageNameW")
	procWaitForSingleObject        = kernel32.NewProc("WaitForSingleObject")
	procGetSystemDirectoryW        = kernel32.NewProc("GetSystemDirectoryW")
	procSetCurrentDirectoryW       = kernel32.NewProc("SetCurrentDirectoryW")
	procSetDllDirectoryW           = kernel32.NewProc("SetDllDirectoryW")
	procLocalFree                  = kernel32.NewProc("LocalFree")
	procOpenProcessToken           = advapi32.NewProc("OpenProcessToken")
	procGetTokenInformation        = advapi32.NewProc("GetTokenInformation")
	procConvertSidToStringSidW     = advapi32.NewProc("ConvertSidToStringSidW")
	procConvertSDDLToSDW           = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procShellExecuteExW            = shell32.NewProc("ShellExecuteExW")
)

type securityAttributes struct {
	length             uint32
	securityDescriptor uintptr
	inheritHandle      int32
}

type shellExecuteInfo struct {
	cbSize       uint32
	fMask        uint32
	hwnd         uintptr
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     uintptr
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    uintptr
	dwHotKey     uint32
	hIcon        uintptr
	hProcess     syscall.Handle
}
type pipeEndpoint struct {
	handle        syscall.Handle
	overlapped    bool
	mu            sync.RWMutex
	closed        chan struct{}
	closeOnce     sync.Once
	writeDeadline time.Time
}

func winError(err error) error {
	if err == nil || err == syscall.Errno(0) {
		return syscall.EINVAL
	}
	return err
}

func privatePipeName() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("create private supervisor name: %w", err)
	}
	return workerPipePrefix + hex.EncodeToString(random[:]), nil
}

func validPipeName(name string) bool {
	if !strings.HasPrefix(name, workerPipePrefix) || len(name) != len(workerPipePrefix)+32 {
		return false
	}
	_, err := hex.DecodeString(name[len(workerPipePrefix):])
	return err == nil
}

func createPipeSecurity() (securityAttributes, uintptr, error) {
	sid, err := currentUserSID()
	if err != nil {
		return securityAttributes{}, 0, err
	}
	var userSIDString *uint16
	ok, _, callErr := procConvertSidToStringSidW.Call(uintptr(unsafe.Pointer(&sid[0])), uintptr(unsafe.Pointer(&userSIDString)))
	runtime.KeepAlive(sid)
	if ok == 0 || userSIDString == nil {
		return securityAttributes{}, 0, fmt.Errorf("convert user SID for supervisor pipe: %w", winError(callErr))
	}
	userSID := utf16PointerString(userSIDString, 256)
	procLocalFree.Call(uintptr(unsafe.Pointer(userSIDString)))
	if userSID == "" {
		return securityAttributes{}, 0, errors.New("current user SID is unavailable")
	}

	sddl, err := syscall.UTF16PtrFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + userSID + ")")
	if err != nil {
		return securityAttributes{}, 0, err
	}
	var descriptor uintptr
	var descriptorSize uint32
	ok, _, callErr = procConvertSDDLToSDW.Call(uintptr(unsafe.Pointer(sddl)), 1, uintptr(unsafe.Pointer(&descriptor)), uintptr(unsafe.Pointer(&descriptorSize)))
	runtime.KeepAlive(sddl)
	if ok == 0 || descriptor == 0 {
		return securityAttributes{}, 0, fmt.Errorf("secure supervisor pipe: %w", winError(callErr))
	}
	attrs := securityAttributes{
		length:             uint32(unsafe.Sizeof(securityAttributes{})),
		securityDescriptor: descriptor,
	}
	return attrs, descriptor, nil
}

func utf16PointerString(pointer *uint16, max int) string {
	if pointer == nil || max <= 0 {
		return ""
	}
	units := unsafe.Slice(pointer, max)
	for i, unit := range units {
		if unit == 0 {
			return syscall.UTF16ToString(units[:i])
		}
	}
	return ""
}

func currentUserSID() ([]byte, error) {
	process, _, _ := procGetCurrentProcess.Call()
	var token syscall.Handle
	ok, _, callErr := procOpenProcessToken.Call(process, tokenQuery, uintptr(unsafe.Pointer(&token)))
	if ok == 0 {
		return nil, fmt.Errorf("open GUI user token: %w", winError(callErr))
	}
	defer syscall.CloseHandle(token)

	var required uint32
	procGetTokenInformation.Call(uintptr(token), tokenUser, 0, 0, uintptr(unsafe.Pointer(&required)))
	if required == 0 || required > 1<<16 {
		return nil, errors.New("query GUI user SID size failed")
	}
	buffer := make([]byte, required)
	ok, _, callErr = procGetTokenInformation.Call(uintptr(token), tokenUser, uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)), uintptr(unsafe.Pointer(&required)))
	if ok == 0 || len(buffer) < int(unsafe.Sizeof(uintptr(0))) {
		return nil, fmt.Errorf("query GUI user SID: %w", winError(callErr))
	}
	sidPointer := *(*unsafe.Pointer)(unsafe.Pointer(&buffer[0]))
	if sidPointer == nil {
		return nil, errors.New("GUI user token has no SID")
	}
	length, _, _ := advapi32.NewProc("GetLengthSid").Call(uintptr(sidPointer))
	if length == 0 || length > 1024 {
		return nil, errors.New("GUI user SID has an invalid length")
	}
	sid := make([]byte, int(length))
	copy(sid, unsafe.Slice((*byte)(sidPointer), int(length)))
	return sid, nil
}

func createServerPipe(name string) (*pipeEndpoint, syscall.Handle, error) {
	name16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, 0, err
	}
	attrs, descriptor, err := createPipeSecurity()
	if err != nil {
		return nil, 0, err
	}
	defer procLocalFree.Call(descriptor)
	handle, _, callErr := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(name16)),
		pipeAccessDuplex|pipeFirstInstance,
		pipeRejectRemoteClients|pipeNowait,
		1,
		frameHeaderSize+maxFrameBody,
		frameHeaderSize+maxFrameBody,
		0,
		uintptr(unsafe.Pointer(&attrs)),
	)
	runtime.KeepAlive(name16)
	runtime.KeepAlive(attrs)
	if handle == uintptr(syscall.InvalidHandle) {
		return nil, 0, fmt.Errorf("create private supervisor pipe: %w", winError(callErr))
	}
	pipeHandle := syscall.Handle(handle)
	return newPipeEndpoint(pipeHandle, false), pipeHandle, nil
}

func connectServerPipe(ctx context.Context, pipe syscall.Handle, processDone <-chan struct{}) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-processDone:
			return errors.New("elevated TUN worker exited before connecting")
		default:
		}
		ok, _, callErr := procConnectNamedPipe.Call(uintptr(pipe), 0)
		if ok != 0 {
			return nil
		}
		errno := winError(callErr)
		if errno == syscall.Errno(pipeConnected) {
			return nil
		}
		if errno != syscall.Errno(pipeListening) && errno != syscall.Errno(errorNoData) {
			return fmt.Errorf("accept private supervisor pipe: %w", errno)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func serverPeerPID(pipe syscall.Handle) (uint32, error) {
	var pid uint32
	ok, _, callErr := procGetNamedPipeClientPID.Call(uintptr(pipe), uintptr(unsafe.Pointer(&pid)))
	if ok == 0 || pid == 0 {
		return 0, fmt.Errorf("authenticate supervisor worker: %w", winError(callErr))
	}
	return pid, nil
}

func clientServerPID(pipe syscall.Handle) (uint32, error) {
	var pid uint32
	ok, _, callErr := procGetNamedPipeServerPID.Call(uintptr(pipe), uintptr(unsafe.Pointer(&pid)))
	if ok == 0 || pid == 0 {
		return 0, fmt.Errorf("authenticate GUI pipe server: %w", winError(callErr))
	}
	return pid, nil
}
func verifyGUIImage(pid uint32) error {
	current, _, _ := procGetCurrentProcess.Call()
	currentImage, err := processImage(syscall.Handle(current))
	if err != nil {
		return err
	}
	process, _, callErr := procOpenProcess.Call(processQueryLimitedInfo, 0, uintptr(pid))
	if process == 0 {
		return fmt.Errorf("open GUI pipe-server process: %w", winError(callErr))
	}
	defer syscall.CloseHandle(syscall.Handle(process))
	serverImage, err := processImage(syscall.Handle(process))
	if err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Clean(currentImage), filepath.Clean(serverImage)) {
		return errors.New("private TUN pipe server image did not match the elevated GUI")
	}
	return nil
}

func processImage(process syscall.Handle) (string, error) {
	buffer := make([]uint16, 32768)
	size := uint32(len(buffer))
	ok, _, callErr := procQueryFullProcessImageNameW.Call(
		uintptr(process),
		0,
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if ok == 0 || size == 0 || size >= uint32(len(buffer)) {
		return "", fmt.Errorf("query GUI executable image: %w", winError(callErr))
	}
	return syscall.UTF16ToString(buffer[:size]), nil
}

func openWorkerPipe(name string) (*pipeEndpoint, syscall.Handle, error) {
	name16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, 0, err
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		handle, _, callErr := procCreateFileW.Call(
			uintptr(unsafe.Pointer(name16)),
			fileGenericRead|fileGenericWrite,
			0,
			0,
			fileOpenExisting,
			fileFlagOverlapped|securitySQOSPresent|securityIdentification,
			0,
		)
		runtime.KeepAlive(name16)
		if handle != uintptr(syscall.InvalidHandle) {
			pipeHandle := syscall.Handle(handle)
			var mode uint32 = pipeNowait
			ok, _, modeErr := procSetNamedPipeHandleState.Call(uintptr(pipeHandle), uintptr(unsafe.Pointer(&mode)), 0, 0)
			if ok == 0 {
				_ = syscall.CloseHandle(pipeHandle)
				return nil, 0, fmt.Errorf("set private pipe nonblocking mode: %w", winError(modeErr))
			}
			return newPipeEndpoint(pipeHandle, true), pipeHandle, nil
		}
		errno := winError(callErr)
		if errno != syscall.Errno(errorPipeBusy) {
			return nil, 0, fmt.Errorf("connect to private supervisor pipe: %w", errno)
		}
		if time.Now().After(deadline) {
			return nil, 0, errors.New("supervisor pipe connection timed out")
		}
		ok, _, waitErr := procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(name16)), 100)
		if ok == 0 {
			waitErr = winError(waitErr)
			if waitErr != syscall.Errno(121) && waitErr != syscall.Errno(errorPipeBusy) {
				return nil, 0, fmt.Errorf("wait for private supervisor pipe: %w", waitErr)
			}
		}
	}
}

func systemDirectory() (string, error) {
	buffer := make([]uint16, 32768)
	n, _, callErr := procGetSystemDirectoryW.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
	if n == 0 || n >= uintptr(len(buffer)) {
		return "", fmt.Errorf("get Windows system directory: %w", winError(callErr))
	}
	return syscall.UTF16ToString(buffer[:n]), nil
}

func isolateWorkerEnvironment() error {
	directory, err := systemDirectory()
	if err != nil {
		return err
	}
	cwd16, err := syscall.UTF16PtrFromString(directory)
	if err != nil {
		return err
	}
	ok, _, callErr := procSetCurrentDirectoryW.Call(uintptr(unsafe.Pointer(cwd16)))
	runtime.KeepAlive(cwd16)
	if ok == 0 {
		return fmt.Errorf("set protected worker directory: %w", winError(callErr))
	}
	empty, _ := syscall.UTF16PtrFromString("")
	ok, _, callErr = procSetDllDirectoryW.Call(uintptr(unsafe.Pointer(empty)))
	runtime.KeepAlive(empty)
	if ok == 0 {
		return fmt.Errorf("remove current directory from DLL search: %w", winError(callErr))
	}
	return nil
}

func launchElevated(exe, pipeName string, parentPID uint32) (syscall.Handle, error) {
	verb, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return 0, err
	}
	file, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return 0, err
	}
	parameters, err := syscall.UTF16PtrFromString(fmt.Sprintf("%s %s %d", workerArgument, pipeName, parentPID))
	if err != nil {
		return 0, err
	}
	directory, err := systemDirectory()
	if err != nil {
		return 0, err
	}
	directory16, err := syscall.UTF16PtrFromString(directory)
	if err != nil {
		return 0, err
	}
	info := shellExecuteInfo{
		cbSize:       uint32(unsafe.Sizeof(shellExecuteInfo{})),
		fMask:        shellExecuteNoCloseHandle | shellExecuteNoAsync,
		lpVerb:       verb,
		lpFile:       file,
		lpParameters: parameters,
		lpDirectory:  directory16,
		nShow:        0,
	}
	ok, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&info)))
	runtime.KeepAlive(verb)
	runtime.KeepAlive(file)
	runtime.KeepAlive(parameters)
	runtime.KeepAlive(directory16)
	runtime.KeepAlive(info)
	if ok == 0 {
		return 0, fmt.Errorf("request per-session administrator approval: %w", winError(callErr))
	}
	if info.hProcess == 0 {
		return 0, errors.New("elevated supervisor did not return a process handle")
	}
	return info.hProcess, nil
}

func processID(handle syscall.Handle) (uint32, error) {
	pid, _, callErr := procGetProcessID.Call(uintptr(handle))
	if pid == 0 {
		return 0, fmt.Errorf("get elevated supervisor process ID: %w", winError(callErr))
	}
	return uint32(pid), nil
}

func watchProcess(handle syscall.Handle) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		procWaitForSingleObject.Call(uintptr(handle), infinite)
		close(done)
	}()
	return done
}

func waitProcess(done <-chan struct{}, timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

func currentPID() uint32 { return uint32(os.Getpid()) }

func validateGUIExecutable(exe string) error {
	if !filepath.IsAbs(exe) {
		return errors.New("the GUI executable path must be absolute")
	}
	info, err := os.Stat(exe)
	if err != nil {
		return fmt.Errorf("open GUI executable: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("the GUI executable is not a regular file")
	}
	return nil
}

func parseWorkerPID(s string) (uint32, error) {
	if s == "" || strings.TrimSpace(s) != s {
		return 0, errors.New("invalid supervisor parent process ID")
	}
	pid, err := strconv.ParseUint(s, 10, 32)
	if err != nil || pid == 0 {
		return 0, errors.New("invalid supervisor parent process ID")
	}
	return uint32(pid), nil
}
