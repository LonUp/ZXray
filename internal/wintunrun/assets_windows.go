//go:build windows

package wintunrun

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	fileCreateNew       = 1
	fileAttributeNormal = 0x80
)

func createProtectedAssetFile(path string) (*os.File, error) {
	path16, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	sddl, err := syscall.UTF16PtrFromString("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		return nil, err
	}
	var descriptor uintptr
	var descriptorSize uint32
	ok, _, callErr := procConvertSDDLToSDW.Call(
		uintptr(unsafe.Pointer(sddl)),
		1,
		uintptr(unsafe.Pointer(&descriptor)),
		uintptr(unsafe.Pointer(&descriptorSize)),
	)
	runtime.KeepAlive(sddl)
	if ok == 0 || descriptor == 0 {
		return nil, fmt.Errorf("create protected asset security descriptor: %w", winError(callErr))
	}
	defer procLocalFree.Call(descriptor)
	attrs := securityAttributes{
		length:             uint32(unsafe.Sizeof(securityAttributes{})),
		securityDescriptor: descriptor,
	}
	handle, _, callErr := procCreateFileW.Call(
		uintptr(unsafe.Pointer(path16)),
		fileGenericWrite,
		0,
		uintptr(unsafe.Pointer(&attrs)),
		fileCreateNew,
		fileAttributeNormal,
		0,
	)
	runtime.KeepAlive(path16)
	runtime.KeepAlive(attrs)
	if handle == uintptr(syscall.InvalidHandle) {
		return nil, fmt.Errorf("create admin-only staged asset: %w", winError(callErr))
	}
	return os.NewFile(handle, path), nil
}

func verifyProtectedAsset(path, expectedHash string, maxSize int64) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxSize {
		return errors.New("staged asset is not a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return verifyHash(f, expectedHash, maxSize)
}
