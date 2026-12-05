//go:build windows

package winproxy

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	internetOptionPerConnectionOption = 75
	internetOptionRefresh             = 37
	internetOptionSettingsChanged     = 39
	internetIncorrectHandleType       = 12018

	internetPerConnFlags         = 1
	internetPerConnProxyServer   = 2
	internetPerConnProxyBypass   = 3
	internetPerConnAutoConfigURL = 4

	proxyTypeDirect = 1
	proxyTypeProxy  = 2

	tokenQuery                 = 0x0008
	tokenUser                  = 1
	securityDescriptorRevision = 1
	aclRevision                = 2
	seDACLProtected            = 0x1000

	ownerSecurityInformation           = 0x00000001
	daclSecurityInformation            = 0x00000004
	protectedDACL_SECURITY_INFORMATION = 0x80000000
	securityObjectFile                 = 1

	objectInheritACE    = 0x01
	containerInheritACE = 0x02
	fileAllAccess       = 0x001F01FF

	genericRead         = 0x80000000
	genericWrite        = 0x40000000
	openAlways          = 4
	fileAttributeHidden = 0x2

	pipeAccessOutbound        = 0x00000002
	fileFlagFirstPipeInstance = 0x00080000
	pipeTypeByte              = 0x00000000
	pipeReadModeByte          = 0x00000000
	pipeNowait                = 0x00000001
	pipeRejectRemoteClients   = 0x00000008
	pipeConnected             = 535
	pipeListening             = 536
	pipeNoData                = 232
	brokenPipe                = 109
	handleEOF                 = 38
	sharingViolation          = 32
	lockViolation             = 33
	alreadyExists             = 183
	invalidFileAttributes     = 0xFFFFFFFF
	fileAttributeDirectory    = 0x10
	fileAttributeReparsePoint = 0x400
	moveFileReplaceExisting   = 0x1
	moveFileWriteThrough      = 0x8
)

const (
	workerArgument   = "--zxray-winproxy-worker"
	workerPipePrefix = `\\.\pipe\zxray-winproxy-`
	storeDirectory   = "ZXray.Win7Client/WinProxy"
	leaseFileName    = "lease.json"
	lockFileName     = "owner.lock"
	leaseVersion     = 1
	maxLeaseBytes    = 1 << 20
)

var errOwnerLockBusy = errors.New("another client instance owns the system proxy lease")

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")

	procGetSystemDirectoryW          = kernel32.NewProc("GetSystemDirectoryW")
	procGetCurrentProcess            = kernel32.NewProc("GetCurrentProcess")
	procOpenProcessToken             = advapi32.NewProc("OpenProcessToken")
	procGetTokenInformation          = advapi32.NewProc("GetTokenInformation")
	procGetLengthSid                 = advapi32.NewProc("GetLengthSid")
	procInitializeAcl                = advapi32.NewProc("InitializeAcl")
	procAddAccessAllowedAceEx        = advapi32.NewProc("AddAccessAllowedAceEx")
	procInitializeSecurityDescriptor = advapi32.NewProc("InitializeSecurityDescriptor")
	procSetSecurityDescriptorDacl    = advapi32.NewProc("SetSecurityDescriptorDacl")
	procSetSecurityDescriptorOwner   = advapi32.NewProc("SetSecurityDescriptorOwner")
	procSetSecurityDescriptorControl = advapi32.NewProc("SetSecurityDescriptorControl")
	procSetNamedSecurityInfoW        = advapi32.NewProc("SetNamedSecurityInfoW")
	procCreateDirectoryW             = kernel32.NewProc("CreateDirectoryW")
	procGetFileAttributesW           = kernel32.NewProc("GetFileAttributesW")
	procCreateFileW                  = kernel32.NewProc("CreateFileW")
	procCloseHandle                  = kernel32.NewProc("CloseHandle")
	procGlobalFree                   = kernel32.NewProc("GlobalFree")
	procLstrlenW                     = kernel32.NewProc("lstrlenW")
	procMoveMemory                   = syscall.NewLazyDLL("ntdll.dll").NewProc("RtlMoveMemory")
	procMoveFileExW                  = kernel32.NewProc("MoveFileExW")
	procCreateNamedPipeW             = kernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe             = kernel32.NewProc("ConnectNamedPipe")
	procReadFile                     = kernel32.NewProc("ReadFile")
	procSleep                        = kernel32.NewProc("Sleep")

	wininetOnce  sync.Once
	wininetErr   error
	wininetSet   *syscall.LazyProc
	wininetQuery *syscall.LazyProc
	wininetOpen  *syscall.LazyProc
	wininetClose *syscall.LazyProc

	manager = struct {
		sync.Mutex
		initialized bool
		store       *leaseStore
		lock        syscall.Handle
		watcher     *watchdog
	}{lock: syscall.InvalidHandle}
)

type leaseStore struct {
	directory string
	leasePath string
	lockPath  string
	sid       []byte
	acl       []byte
}

type watchdog struct {
	pipe syscall.Handle
}

type securityDescriptor struct {
	revision byte
	sbz1     byte
	control  uint16
	owner    uintptr
	group    uintptr
	sacl     uintptr
	dacl     uintptr
}

type securityAttributes struct {
	length             uint32
	securityDescriptor uintptr
	inheritHandle      int32
}

type internetConnOptionList struct {
	size        uint32
	connection  uintptr
	optionCount uint32
	optionError uint32
	options     uintptr
}

// Init acquires the per-user lease, securely stores recovery state under
// LocalAppData, and restores any lease left by a previous process. The owner
// lock is retained until Close or process exit; call Close during normal
// shutdown (for example, defer Close after a successful Init).
func Init() error {
	manager.Lock()
	defer manager.Unlock()
	if manager.initialized {
		return errors.New("winproxy is already initialized in this process")
	}

	store, err := newLeaseStore()
	if err != nil {
		return err
	}
	lock, err := acquireOwnerLock(store)
	if err != nil {
		return err
	}
	if err := recoverLease(store); err != nil {
		closeHandle(lock)
		return fmt.Errorf("recover previous system proxy lease: %w", err)
	}
	manager.store = store
	manager.lock = lock
	manager.initialized = true
	return nil
}

// Enable installs a loopback HTTP proxy for the default WinINet LAN
// connection. Call it only after the local proxy core is ready.
func Enable(port uint16) error {
	if port == 0 {
		return errors.New("winproxy port must be non-zero")
	}
	manager.Lock()
	defer manager.Unlock()
	if !manager.initialized {
		return errors.New("winproxy is not initialized")
	}
	return enableLocked(port)
}

// Disable conditionally restores the snapshot captured by Enable. It leaves
// any WinINet flags or server string that another program changed untouched.
func Disable() error {
	manager.Lock()
	defer manager.Unlock()
	if !manager.initialized {
		return errors.New("winproxy is not initialized")
	}
	return recoverLease(manager.store)
}

// Close restores an active lease, closes the watchdog pipe, and releases the
// per-user owner lock. If restoration fails, the persisted lease is retained
// and the watchdog retries after this process releases its lock.
func Close() error {
	manager.Lock()
	defer manager.Unlock()
	if !manager.initialized {
		return nil
	}

	restoreErr := recoverLease(manager.store)
	closeHandle(manager.lock)
	manager.lock = syscall.InvalidHandle
	if manager.watcher != nil {
		closeHandle(manager.watcher.pipe)
		manager.watcher = nil
	}
	manager.store = nil
	manager.initialized = false
	return restoreErr
}

// Worker handles only the private watchdog command line. Call it at process
// entry with os.Args[1:]; when handled is true, the caller should exit after
// returning (use a non-zero exit status if err is non-nil).
func Worker(args []string) (handled bool, err error) {
	if len(args) == 0 || args[0] != workerArgument {
		return false, nil
	}
	if len(args) != 2 || !validWorkerPipeName(args[1]) {
		return true, errors.New("invalid winproxy worker arguments")
	}
	if err := waitForOwnerExit(args[1]); err != nil {
		return true, fmt.Errorf("winproxy watchdog wait: %w", err)
	}
	store, err := newLeaseStore()
	if err != nil {
		return true, err
	}
	for attempt := range 5 {
		lock, err := acquireOwnerLockEventually(store)
		if errors.Is(err, errOwnerLockBusy) {
			// A successor process owns initialization and stale-lease recovery.
			return true, nil
		}
		if err != nil {
			return true, err
		}
		restoreErr := recoverLease(store)
		closeHandle(lock)
		if restoreErr == nil {
			return true, nil
		}
		if attempt == 4 {
			return true, fmt.Errorf("winproxy watchdog restore: %w", restoreErr)
		}
		procSleep.Call(1000)
	}
	return true, nil
}

func enableLocked(port uint16) error {
	if err := recoverLease(manager.store); err != nil {
		return fmt.Errorf("restore prior proxy lease before enabling: %w", err)
	}
	before, err := queryWinINet()
	if err != nil {
		return fmt.Errorf("read current WinINet proxy settings: %w", err)
	}

	applied := proxyOptions{
		Flags:         proxyTypeDirect | proxyTypeProxy,
		Server:        optionString{Set: true, Value: fmt.Sprintf("127.0.0.1:%d", port)},
		Bypass:        before.Bypass,
		AutoConfigURL: before.AutoConfigURL,
	}
	lease := proxyLease{
		Version:       leaseVersion,
		Before:        before,
		Applied:       applied,
		NotifyPending: true,
	}
	if err := saveLease(manager.store, lease); err != nil {
		return fmt.Errorf("persist proxy recovery state: %w", err)
	}
	if err := startWatchdogLocked(); err != nil {
		removeErr := removeLease(manager.store)
		return errors.Join(fmt.Errorf("start proxy recovery watchdog: %w", err), removeErr)
	}
	if err := setWinINet(&lease.Applied.Flags, &lease.Applied.Server); err != nil {
		return rollbackEnable(lease, fmt.Errorf("apply WinINet proxy settings: %w", err))
	}
	if err := notifyWinINet(); err != nil {
		return rollbackEnable(lease, fmt.Errorf("notify WinINet of proxy change: %w", err))
	}
	lease.NotifyPending = false
	if err := saveLease(manager.store, lease); err != nil {
		return rollbackEnable(lease, fmt.Errorf("persist active proxy lease: %w", err))
	}
	return nil
}

func rollbackEnable(lease proxyLease, cause error) error {
	if restoreErr := restoreLease(manager.store, lease); restoreErr != nil {
		return errors.Join(cause, fmt.Errorf("restore after failed enable: %w", restoreErr))
	}
	return cause
}

func recoverLease(store *leaseStore) error {
	lease, exists, err := loadLease(store)
	if err != nil || !exists {
		return err
	}
	return restoreLease(store, lease)
}

func restoreLease(store *leaseStore, lease proxyLease) error {
	current, err := queryWinINet()
	if err != nil {
		return fmt.Errorf("read WinINet settings for conditional restore: %w", err)
	}
	plan := planRestore(current, lease)
	changes := plan.flags || plan.server
	if changes && !lease.NotifyPending {
		lease.NotifyPending = true
		if err := saveLease(store, lease); err != nil {
			return fmt.Errorf("persist pending WinINet restore: %w", err)
		}
	}
	if changes {
		var flags *uint32
		var server *optionString
		if plan.flags {
			flags = &lease.Before.Flags
		}
		if plan.server {
			server = &lease.Before.Server
		}
		if err := setWinINet(flags, server); err != nil {
			return fmt.Errorf("restore owned WinINet settings: %w", err)
		}
	}
	if lease.NotifyPending {
		if err := notifyWinINet(); err != nil {
			return fmt.Errorf("notify WinINet of restored settings: %w", err)
		}
		lease.NotifyPending = false
		if err := saveLease(store, lease); err != nil {
			return fmt.Errorf("persist completed WinINet restore: %w", err)
		}
	}
	if err := removeLease(store); err != nil {
		return fmt.Errorf("remove completed proxy recovery state: %w", err)
	}
	return nil
}

func startWatchdogLocked() error {
	if manager.watcher != nil {
		return nil
	}
	pipeName, err := newWorkerPipeName()
	if err != nil {
		return err
	}
	pipeName16, err := syscall.UTF16PtrFromString(pipeName)
	if err != nil {
		return err
	}
	attrs, security, err := makeSecurityAttributes(manager.store.sid, manager.store.acl)
	if err != nil {
		return err
	}
	const pipeMode = pipeTypeByte | pipeReadModeByte | pipeNowait | pipeRejectRemoteClients
	pipe, _, callErr := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(pipeName16)),
		pipeAccessOutbound|fileFlagFirstPipeInstance,
		pipeMode,
		1,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&attrs)),
	)
	runtime.KeepAlive(security)
	runtime.KeepAlive(attrs)
	if pipe == uintptr(syscall.InvalidHandle) {
		return fmt.Errorf("create private watchdog pipe: %w", winCallError(callErr))
	}

	executable, err := os.Executable()
	if err != nil {
		closeHandle(syscall.Handle(pipe))
		return fmt.Errorf("locate client executable for watchdog: %w", err)
	}
	cmd := exec.Command(executable, workerArgument, pipeName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	if err := cmd.Start(); err != nil {
		closeHandle(syscall.Handle(pipe))
		return fmt.Errorf("launch proxy watchdog: %w", err)
	}
	if err := connectWatchdogPipe(syscall.Handle(pipe)); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Process.Release()
		closeHandle(syscall.Handle(pipe))
		return err
	}
	if err := cmd.Process.Release(); err != nil {
		closeHandle(syscall.Handle(pipe))
		return fmt.Errorf("release watchdog process handle: %w", err)
	}
	manager.watcher = &watchdog{pipe: syscall.Handle(pipe)}
	return nil
}

func connectWatchdogPipe(pipe syscall.Handle) error {
	deadline := time.Now().Add(10 * time.Second)
	for {
		ok, _, callErr := procConnectNamedPipe.Call(uintptr(pipe), 0)
		if ok != 0 {
			return nil
		}
		errno := winErrno(callErr)
		if errno == pipeConnected {
			return nil
		}
		if errno != pipeListening && errno != pipeNoData {
			return fmt.Errorf("connect private watchdog pipe: %w", syscall.Errno(errno))
		}
		if time.Now().After(deadline) {
			return errors.New("proxy watchdog did not connect in time")
		}
		procSleep.Call(50)
	}
}

func waitForOwnerExit(pipeName string) error {
	name, err := syscall.UTF16PtrFromString(pipeName)
	if err != nil {
		return err
	}
	handle, _, callErr := procCreateFileW.Call(
		uintptr(unsafe.Pointer(name)),
		genericRead,
		0,
		0,
		3, // OPEN_EXISTING
		0,
		0,
	)
	if handle == uintptr(syscall.InvalidHandle) {
		return fmt.Errorf("connect to private watchdog pipe: %w", winCallError(callErr))
	}
	defer closeHandle(syscall.Handle(handle))
	var buffer [1]byte
	for {
		var read uint32
		ok, _, callErr := procReadFile.Call(
			handle,
			uintptr(unsafe.Pointer(&buffer[0])),
			uintptr(len(buffer)),
			uintptr(unsafe.Pointer(&read)),
			0,
		)
		if ok != 0 {
			continue
		}
		errno := winErrno(callErr)
		if errno == brokenPipe || errno == handleEOF {
			return nil
		}
		return fmt.Errorf("read private watchdog pipe: %w", syscall.Errno(errno))
	}
}

func newWorkerPipeName() (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("create watchdog token: %w", err)
	}
	return workerPipePrefix + hex.EncodeToString(nonce[:]), nil
}

func validWorkerPipeName(name string) bool {
	if !strings.HasPrefix(name, workerPipePrefix) || len(name) != len(workerPipePrefix)+32 {
		return false
	}
	for _, c := range name[len(workerPipePrefix):] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func newLeaseStore() (*leaseStore, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		var err error
		base, err = os.UserCacheDir()
		if err != nil {
			return nil, fmt.Errorf("locate per-user local data directory: %w", err)
		}
	}
	if base == "" {
		return nil, errors.New("LocalAppData is unavailable")
	}
	base, err := filepath.Abs(base)
	if err != nil {
		return nil, fmt.Errorf("resolve LocalAppData path: %w", err)
	}
	dir := filepath.Join(base, filepath.FromSlash(storeDirectory))
	sid, err := currentUserSID()
	if err != nil {
		return nil, err
	}
	acl, err := makeUserACL(sid)
	if err != nil {
		return nil, err
	}
	for _, path := range []string{filepath.Dir(dir), dir} {
		if err := secureDirectory(path, sid, acl); err != nil {
			return nil, err
		}
	}
	return &leaseStore{
		directory: dir,
		leasePath: filepath.Join(dir, leaseFileName),
		lockPath:  filepath.Join(dir, lockFileName),
		sid:       sid,
		acl:       acl,
	}, nil
}

func secureDirectory(path string, sid, acl []byte) error {
	path16, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, security, err := makeSecurityAttributes(sid, acl)
	if err != nil {
		return err
	}
	created, _, callErr := procCreateDirectoryW.Call(uintptr(unsafe.Pointer(path16)), uintptr(unsafe.Pointer(&attrs)))
	runtime.KeepAlive(security)
	runtime.KeepAlive(attrs)
	if created == 0 && winErrno(callErr) != alreadyExists {
		return fmt.Errorf("create private proxy state directory: %w", winCallError(callErr))
	}
	fileAttrs, _, attrErr := procGetFileAttributesW.Call(uintptr(unsafe.Pointer(path16)))
	if fileAttrs == invalidFileAttributes {
		return fmt.Errorf("inspect private proxy state directory: %w", winCallError(attrErr))
	}
	if fileAttrs&fileAttributeDirectory == 0 || fileAttrs&fileAttributeReparsePoint != 0 {
		return errors.New("private proxy state path is not a regular directory")
	}
	if err := setPathSecurity(path, sid, acl); err != nil {
		return fmt.Errorf("secure private proxy state directory: %w", err)
	}
	return nil
}

func acquireOwnerLock(store *leaseStore) (syscall.Handle, error) {
	path16, err := syscall.UTF16PtrFromString(store.lockPath)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	attrs, security, err := makeSecurityAttributes(store.sid, store.acl)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	handle, _, callErr := procCreateFileW.Call(
		uintptr(unsafe.Pointer(path16)),
		genericRead|genericWrite,
		0,
		uintptr(unsafe.Pointer(&attrs)),
		openAlways,
		fileAttributeHidden,
		0,
	)
	runtime.KeepAlive(security)
	runtime.KeepAlive(attrs)
	if handle == uintptr(syscall.InvalidHandle) {
		errno := winErrno(callErr)
		if errno == sharingViolation || errno == lockViolation {
			return syscall.InvalidHandle, errOwnerLockBusy
		}
		return syscall.InvalidHandle, fmt.Errorf("acquire per-user proxy lease: %w", winCallError(callErr))
	}
	if err := setPathSecurity(store.lockPath, store.sid, store.acl); err != nil {
		closeHandle(syscall.Handle(handle))
		return syscall.InvalidHandle, fmt.Errorf("secure per-user proxy lock: %w", err)
	}
	return syscall.Handle(handle), nil
}

func acquireOwnerLockEventually(store *leaseStore) (syscall.Handle, error) {
	started := time.Now()
	for {
		lock, err := acquireOwnerLock(store)
		if err == nil {
			return lock, nil
		}
		if !errors.Is(err, errOwnerLockBusy) || time.Since(started) >= 5*time.Second {
			return syscall.InvalidHandle, err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func currentUserSID() ([]byte, error) {
	process, _, _ := procGetCurrentProcess.Call()
	var token syscall.Handle
	ok, _, callErr := procOpenProcessToken.Call(process, tokenQuery, uintptr(unsafe.Pointer(&token)))
	if ok == 0 {
		return nil, fmt.Errorf("open current user token: %w", winCallError(callErr))
	}
	defer closeHandle(token)
	var required uint32
	procGetTokenInformation.Call(uintptr(token), tokenUser, 0, 0, uintptr(unsafe.Pointer(&required)))
	if required == 0 {
		return nil, errors.New("query current user token size failed")
	}
	buffer := make([]byte, required)
	ok, _, callErr = procGetTokenInformation.Call(uintptr(token), tokenUser, uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)), uintptr(unsafe.Pointer(&required)))
	if ok == 0 {
		return nil, fmt.Errorf("query current user token: %w", winCallError(callErr))
	}
	if len(buffer) < int(unsafe.Sizeof(uintptr(0))) {
		return nil, errors.New("current user token did not contain a SID")
	}
	sidPointer := *(*unsafe.Pointer)(unsafe.Pointer(&buffer[0]))
	if sidPointer == nil {
		return nil, errors.New("current user token returned an empty SID")
	}
	length, _, _ := procGetLengthSid.Call(uintptr(sidPointer))
	if length == 0 || length > 1024 {
		return nil, errors.New("current user SID has an invalid length")
	}
	sid := make([]byte, int(length))
	copy(sid, unsafe.Slice((*byte)(sidPointer), int(length)))
	return sid, nil
}

func makeUserACL(sid []byte) ([]byte, error) {
	if len(sid) == 0 {
		return nil, errors.New("cannot secure proxy state without a user SID")
	}
	acl := make([]byte, 8+8+len(sid))
	ok, _, callErr := procInitializeAcl.Call(uintptr(unsafe.Pointer(&acl[0])), uintptr(len(acl)), aclRevision)
	if ok == 0 {
		return nil, fmt.Errorf("initialize private state ACL: %w", winCallError(callErr))
	}
	ok, _, callErr = procAddAccessAllowedAceEx.Call(
		uintptr(unsafe.Pointer(&acl[0])),
		aclRevision,
		objectInheritACE|containerInheritACE,
		fileAllAccess,
		uintptr(unsafe.Pointer(&sid[0])),
	)
	if ok == 0 {
		return nil, fmt.Errorf("add private state ACL entry: %w", winCallError(callErr))
	}
	return acl, nil
}

func makeSecurityAttributes(sid, acl []byte) (securityAttributes, []byte, error) {
	if len(sid) == 0 || len(acl) == 0 {
		return securityAttributes{}, nil, errors.New("cannot create private Windows security attributes")
	}
	descriptor := make([]byte, int(unsafe.Sizeof(securityDescriptor{})))
	ok, _, callErr := procInitializeSecurityDescriptor.Call(uintptr(unsafe.Pointer(&descriptor[0])), securityDescriptorRevision)
	if ok == 0 {
		return securityAttributes{}, nil, fmt.Errorf("initialize private security descriptor: %w", winCallError(callErr))
	}
	ok, _, callErr = procSetSecurityDescriptorOwner.Call(uintptr(unsafe.Pointer(&descriptor[0])), uintptr(unsafe.Pointer(&sid[0])), 0)
	if ok == 0 {
		return securityAttributes{}, nil, fmt.Errorf("set private security descriptor owner: %w", winCallError(callErr))
	}
	ok, _, callErr = procSetSecurityDescriptorDacl.Call(uintptr(unsafe.Pointer(&descriptor[0])), 1, uintptr(unsafe.Pointer(&acl[0])), 0)
	if ok == 0 {
		return securityAttributes{}, nil, fmt.Errorf("set private security descriptor DACL: %w", winCallError(callErr))
	}
	ok, _, callErr = procSetSecurityDescriptorControl.Call(uintptr(unsafe.Pointer(&descriptor[0])), seDACLProtected, seDACLProtected)
	if ok == 0 {
		return securityAttributes{}, nil, fmt.Errorf("protect private security descriptor DACL: %w", winCallError(callErr))
	}
	attrs := securityAttributes{
		length:             uint32(unsafe.Sizeof(securityAttributes{})),
		securityDescriptor: uintptr(unsafe.Pointer(&descriptor[0])),
	}
	return attrs, descriptor, nil
}

func setPathSecurity(path string, sid, acl []byte) error {
	path16, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	const securityInfo = ownerSecurityInformation | daclSecurityInformation | protectedDACL_SECURITY_INFORMATION
	result, _, _ := procSetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(path16)),
		securityObjectFile,
		securityInfo,
		uintptr(unsafe.Pointer(&sid[0])),
		0,
		uintptr(unsafe.Pointer(&acl[0])),
		0,
	)
	if result != 0 {
		return syscall.Errno(result)
	}
	return nil
}

func saveLease(store *leaseStore, lease proxyLease) error {
	data, err := json.Marshal(lease)
	if err != nil {
		return fmt.Errorf("encode proxy recovery state: %w", err)
	}
	if len(data) > maxLeaseBytes {
		return errors.New("proxy recovery state exceeds the size limit")
	}
	temp, err := os.CreateTemp(store.directory, ".lease-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary proxy recovery state: %w", err)
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := setPathSecurity(tempPath, store.sid, store.acl); err != nil {
		_ = temp.Close()
		return fmt.Errorf("secure temporary proxy recovery state: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write proxy recovery state: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("flush proxy recovery state: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close proxy recovery state: %w", err)
	}
	source, err := syscall.UTF16PtrFromString(tempPath)
	if err != nil {
		return err
	}
	destination, err := syscall.UTF16PtrFromString(store.leasePath)
	if err != nil {
		return err
	}
	moved, _, callErr := procMoveFileExW.Call(
		uintptr(unsafe.Pointer(source)),
		uintptr(unsafe.Pointer(destination)),
		moveFileReplaceExisting|moveFileWriteThrough,
	)
	if moved == 0 {
		return fmt.Errorf("atomically publish proxy recovery state: %w", winCallError(callErr))
	}
	return nil
}

func loadLease(store *leaseStore) (proxyLease, bool, error) {
	data, err := os.ReadFile(store.leasePath)
	if errors.Is(err, os.ErrNotExist) {
		return proxyLease{}, false, nil
	}
	if err != nil {
		return proxyLease{}, false, fmt.Errorf("read proxy recovery state: %w", err)
	}
	if len(data) == 0 || len(data) > maxLeaseBytes {
		return proxyLease{}, false, errors.New("proxy recovery state has an invalid size")
	}
	var lease proxyLease
	if err := json.Unmarshal(data, &lease); err != nil {
		return proxyLease{}, false, fmt.Errorf("decode proxy recovery state: %w", err)
	}
	if lease.Version != leaseVersion || !validOptionString(lease.Before.Server) || !validOptionString(lease.Before.Bypass) || !validOptionString(lease.Before.AutoConfigURL) || !validOptionString(lease.Applied.Server) || !validOptionString(lease.Applied.Bypass) || !validOptionString(lease.Applied.AutoConfigURL) {
		return proxyLease{}, false, errors.New("proxy recovery state is unsupported or invalid")
	}
	return lease, true, nil
}

func validOptionString(value optionString) bool {
	return value.Set || value.Value == ""
}

func removeLease(store *leaseStore) error {
	if err := os.Remove(store.leasePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func queryWinINet() (proxyOptions, error) {
	if err := loadWinINet(); err != nil {
		return proxyOptions{}, err
	}
	options := [4]internetConnOption{
		{option: internetPerConnFlags},
		{option: internetPerConnProxyServer},
		{option: internetPerConnProxyBypass},
		{option: internetPerConnAutoConfigURL},
	}
	list := internetConnOptionList{
		size:        uint32(unsafe.Sizeof(internetConnOptionList{})),
		optionCount: uint32(len(options)),
		options:     uintptr(unsafe.Pointer(&options[0])),
	}
	bufferLength := list.size
	ok, _, callErr := wininetQuery.Call(
		0,
		internetOptionPerConnectionOption,
		uintptr(unsafe.Pointer(&list)),
		uintptr(unsafe.Pointer(&bufferLength)),
	)
	if ok == 0 {
		freeQueriedStrings(options[:])
		return proxyOptions{}, fmt.Errorf("InternetQueryOptionW failed: %w", winCallError(callErr))
	}
	defer freeQueriedStrings(options[:])
	return proxyOptions{
		Flags:         uint32(options[0].value),
		Server:        queriedString(options[1].value),
		Bypass:        queriedString(options[2].value),
		AutoConfigURL: queriedString(options[3].value),
	}, nil
}

func freeQueriedStrings(options []internetConnOption) {
	for _, option := range options {
		if option.option == internetPerConnProxyServer || option.option == internetPerConnProxyBypass || option.option == internetPerConnAutoConfigURL {
			if option.value != 0 {
				procGlobalFree.Call(option.value)
			}
		}
	}
}

func queriedString(pointer uintptr) optionString {
	if pointer == 0 {
		return optionString{}
	}
	length, _, _ := procLstrlenW.Call(pointer)
	if length == 0 {
		return optionString{Set: true}
	}
	buf := make([]uint16, length)
	procMoveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), pointer, length*2)
	return optionString{Set: true, Value: syscall.UTF16ToString(buf)}
}

func setWinINet(flags *uint32, server *optionString) error {
	if flags == nil && server == nil {
		return nil
	}
	if err := loadWinINet(); err != nil {
		return err
	}
	options := make([]internetConnOption, 0, 2)
	var serverText []uint16
	if flags != nil {
		options = append(options, internetConnOption{option: internetPerConnFlags, value: uintptr(*flags)})
	}
	if server != nil {
		option := internetConnOption{option: internetPerConnProxyServer}
		if server.Set {
			var err error
			serverText, err = syscall.UTF16FromString(server.Value)
			if err != nil {
				return fmt.Errorf("encode WinINet proxy server option: %w", err)
			}
			option.value = uintptr(unsafe.Pointer(&serverText[0]))
		}
		options = append(options, option)
	}
	list := internetConnOptionList{
		size:        uint32(unsafe.Sizeof(internetConnOptionList{})),
		optionCount: uint32(len(options)),
		options:     uintptr(unsafe.Pointer(&options[0])),
	}
	ok, _, callErr := wininetSet.Call(
		0,
		internetOptionPerConnectionOption,
		uintptr(unsafe.Pointer(&list)),
		uintptr(list.size),
	)
	runtime.KeepAlive(options)
	runtime.KeepAlive(serverText)
	if ok == 0 {
		return fmt.Errorf("InternetSetOptionW failed: %w", winCallError(callErr))
	}
	return nil
}

func notifyWinINet() error {
	if err := loadWinINet(); err != nil {
		return err
	}
	if ok, _, e := wininetSet.Call(0, internetOptionSettingsChanged, 0, 0); ok == 0 {
		return fmt.Errorf("broadcast WinINet proxy settings change: %w", winCallError(e))
	}
	if ok, _, e := wininetSet.Call(0, internetOptionRefresh, 0, 0); ok != 0 {
		return nil
	} else if winErrno(e) != internetIncorrectHandleType {
		return fmt.Errorf("refresh WinINet proxy settings: %w", winCallError(e))
	}
	// Some implementations require a WinINet session handle for REFRESH.
	// PRECONFIG opens a session against the new settings, without a request.
	agent, _ := syscall.UTF16PtrFromString("ZXray")
	session, _, e := wininetOpen.Call(uintptr(unsafe.Pointer(agent)), 0, 0, 0, 0)
	if session == 0 {
		return fmt.Errorf("open WinINet session for refresh: %w", winCallError(e))
	}
	defer wininetClose.Call(session)
	if ok, _, e := wininetSet.Call(session, internetOptionRefresh, 0, 0); ok == 0 {
		return fmt.Errorf("refresh WinINet session proxy settings: %w", winCallError(e))
	}
	return nil
}

func loadWinINet() error {
	wininetOnce.Do(func() {
		systemDirectory, err := windowsSystemDirectory()
		if err != nil {
			wininetErr = err
			return
		}
		dll := syscall.NewLazyDLL(filepath.Join(systemDirectory, "wininet.dll"))
		if err := dll.Load(); err != nil {
			wininetErr = fmt.Errorf("load system WinINet library: %w", err)
			return
		}
		wininetQuery = dll.NewProc("InternetQueryOptionW")
		wininetSet = dll.NewProc("InternetSetOptionW")
		wininetOpen = dll.NewProc("InternetOpenW")
		wininetClose = dll.NewProc("InternetCloseHandle")
	})
	return wininetErr
}

func windowsSystemDirectory() (string, error) {
	buffer := make([]uint16, 260)
	length, _, callErr := procGetSystemDirectoryW.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
	if length == 0 {
		return "", fmt.Errorf("locate trusted Windows system directory: %w", winCallError(callErr))
	}
	if length >= uintptr(len(buffer)) {
		buffer = make([]uint16, int(length)+1)
		length, _, callErr = procGetSystemDirectoryW.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
		if length == 0 || length >= uintptr(len(buffer)) {
			return "", fmt.Errorf("read trusted Windows system directory: %w", winCallError(callErr))
		}
	}
	return syscall.UTF16ToString(buffer[:length]), nil
}

func winErrno(err error) uintptr {
	if errno, ok := err.(syscall.Errno); ok {
		return uintptr(errno)
	}
	return 0
}

func winCallError(err error) error {
	if errno := winErrno(err); errno != 0 {
		return syscall.Errno(errno)
	}
	return syscall.EINVAL
}

func closeHandle(handle syscall.Handle) {
	if handle != 0 && handle != syscall.InvalidHandle {
		procCloseHandle.Call(uintptr(handle))
	}
}
