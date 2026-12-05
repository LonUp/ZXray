//go:build windows

package tunstate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	loadLibrarySearchDLLLoadDir = 0x00000100
	loadLibrarySearchSystem32   = 0x00000800
)

// ownedWintunLUID asks the approved, private Wintun DLL to open the adapter by
// its random alias. The GUID is system-assigned on Windows 7, so it cannot be
// inferred from the alias. Loading by absolute path also avoids searching a
// user-writable current directory.
func ownedWintunLUID(runDir, alias string) (winipcfg.LUID, error) {
	dllPath := filepath.Join(runDir, knownWintunFile)
	if err := verifyTrustedRunFile(dllPath); err != nil {
		return 0, fmt.Errorf("verify private Wintun DLL: %w", err)
	}
	module, err := windows.LoadLibraryEx(dllPath, 0, loadLibrarySearchDLLLoadDir|loadLibrarySearchSystem32)
	if err != nil {
		return 0, fmt.Errorf("load private Wintun DLL: %w", err)
	}
	defer windows.FreeLibrary(module)

	openProc, err := windows.GetProcAddress(module, "WintunOpenAdapter")
	if err != nil {
		return 0, err
	}
	closeProc, err := windows.GetProcAddress(module, "WintunCloseAdapter")
	if err != nil {
		return 0, err
	}
	getLUIDProc, err := windows.GetProcAddress(module, "WintunGetAdapterLUID")
	if err != nil {
		return 0, err
	}
	name, err := windows.UTF16PtrFromString(alias)
	if err != nil {
		return 0, err
	}
	handle, _, callErr := syscall.Syscall(openProc, 1, uintptr(unsafe.Pointer(name)), 0, 0)
	runtime.KeepAlive(name)
	if handle == 0 {
		if callErr != syscall.Errno(0) {
			return 0, fmt.Errorf("WintunOpenAdapter: %w", callErr)
		}
		return 0, errors.New("WintunOpenAdapter returned no adapter")
	}
	defer syscall.Syscall(closeProc, 1, handle, 0, 0)

	var luid uint64
	syscall.Syscall(getLUIDProc, 2, handle, uintptr(unsafe.Pointer(&luid)), 0)
	runtime.KeepAlive(&luid)
	if luid == 0 {
		return 0, errors.New("WintunGetAdapterLUID returned an empty LUID")
	}
	return winipcfg.LUID(luid), nil
}

// verifyTrustedRunFile requires an owner and DACL that exclude standard users.
// The helper must copy/hash approved binaries into the protected run directory
// and retain this owner/DACL before those binaries can be executed or loaded.
func verifyTrustedRunFile(path string) error {
	h, err := openPath(path, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, windows.FILE_SHARE_READ, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0 || info.NumberOfLinks != 1 {
		return errors.New("private Wintun DLL is not a regular single-link file")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || (!owner.Equals(administratorsSID) && !owner.Equals(systemSID)) {
		return errors.New("private Wintun DLL has an untrusted owner")
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PRESENT == 0 {
		return errors.New("private Wintun DLL has no access-control list")
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil || defaulted || dacl == nil || dacl.AceCount != 2 {
		return errors.New("private Wintun DLL has an untrusted access-control list")
	}
	seenAdministrators, seenSystem := false, false
	for i := range dacl.AceCount {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil || ace == nil {
			return errors.New("private Wintun DLL DACL contains an invalid ACE")
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Mask != fileAllAccess || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceFlags&^(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE|windows.INHERITED_ACE) != 0 {
			return errors.New("private Wintun DLL DACL grants unexpected access")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		switch {
		case sid.IsValid() && sid.Equals(administratorsSID) && !seenAdministrators:
			seenAdministrators = true
		case sid.IsValid() && sid.Equals(systemSID) && !seenSystem:
			seenSystem = true
		default:
			return errors.New("private Wintun DLL DACL grants access to an untrusted principal")
		}
	}
	if !seenAdministrators || !seenSystem {
		return errors.New("private Wintun DLL DACL omits Administrators or SYSTEM")
	}
	return nil
}

// removeOwnedTempDirectory deletes only the known TEMP/TMP child and never
// follows reparse points. It exists for transient files left by the Wintun
// installer after a forced process exit.
func removeOwnedTempDirectory(path string) error {
	h, err := openPath(path, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, nil)
	if isMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := verifyProtectedHandle(h, true); err != nil {
		_ = windows.CloseHandle(h)
		return err
	}
	if err := windows.CloseHandle(h); err != nil {
		return err
	}
	return removeOwnedTree(path)
}

func removeOwnedTree(path string) error {
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	var failures []error
	for _, entry := range entries {
		child := filepath.Join(path, entry.Name())
		h, err := openPath(child, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, nil)
		if isMissing(err) {
			continue
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("inspect temporary entry %q: %w", entry.Name(), err))
			continue
		}
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(h, &info); err != nil {
			_ = windows.CloseHandle(h)
			failures = append(failures, fmt.Errorf("inspect temporary entry %q: %w", entry.Name(), err))
			continue
		}
		isDirectory := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
		reparse := info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
		device := info.FileAttributes&windows.FILE_ATTRIBUTE_DEVICE != 0
		if err := windows.CloseHandle(h); err != nil {
			failures = append(failures, fmt.Errorf("close temporary entry %q: %w", entry.Name(), err))
			continue
		}
		if device {
			failures = append(failures, fmt.Errorf("temporary entry %q is not a regular file or directory", entry.Name()))
			continue
		}
		if reparse {
			if isDirectory {
				err = removeDirectory(child)
			} else {
				err = deleteFile(child)
			}
		} else if isDirectory {
			err = removeOwnedTree(child)
			if err == nil {
				err = removeDirectory(child)
			}
		} else {
			err = deleteFile(child)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("remove temporary entry %q: %w", entry.Name(), err))
		}
	}
	if err := errors.Join(failures...); err != nil {
		return err
	}
	return removeDirectory(path)
}

func removeDirectory(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.RemoveDirectory(name)
}

func deleteFile(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.DeleteFile(name)
}

func interfaceAliasMatches(row winipcfg.MibIfRow2, alias string) bool {
	return strings.EqualFold(row.Alias(), alias)
}
