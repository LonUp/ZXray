//go:build windows

package tunstate

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	stateDirectoryName = "ZXray"
	journalFileName    = "tunstate.json"
	lockFileName       = "tunstate.lock"
	knownCoreFile      = "xray.exe"
	knownWintunFile    = "wintun.dll"
	tempDirectoryName  = "temp"
	maxNameAttempts    = 8

	moveFileReplaceExisting = 0x00000001
	moveFileWriteThrough    = 0x00000008

	fileAllAccess = windows.ACCESS_MASK(0x001F01FF)
)

const (
	secureDirectorySDDL = "O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"
	secureFileSDDL      = "O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)"
)

var (
	shell32                  = windows.NewLazySystemDLL("shell32.dll")
	procSHGetKnownFolderPath = shell32.NewProc("SHGetKnownFolderPath")
	ole32                    = windows.NewLazySystemDLL("ole32.dll")
	procCoTaskMemFree        = ole32.NewProc("CoTaskMemFree")

	programDataID = windows.GUID{
		Data1: 0x62AB5D82,
		Data2: 0xFDC1,
		Data3: 0x4DC3,
		Data4: [8]byte{0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97},
	}

	administratorsSID = mustSID("S-1-5-32-544")
	systemSID         = mustSID("S-1-5-18")
)

// Store holds the exclusive machine-wide state lock until Close.
type Store struct {
	mu          sync.Mutex
	root        string
	journalPath string
	lock        windows.Handle
	closed      bool
	runDir      string
}

// Acquire validates/creates the protected ProgramData store, takes its
// machine-wide exclusive lock, and restores any journal left by a dead run.
func Acquire() (*Store, error) {
	programData, err := knownProgramData()
	if err != nil {
		return nil, err
	}
	if err := verifyKnownFolderDirectory(programData); err != nil {
		return nil, err
	}
	root := filepath.Join(programData, stateDirectoryName)
	if _, err := createProtectedDirectory(root); err != nil {
		return nil, fmt.Errorf("create protected TUN state directory: %w", err)
	}
	if err := verifyProtectedPath(root, true); err != nil {
		return nil, fmt.Errorf("validate protected TUN state directory: %w", err)
	}

	lock, err := acquireLock(root)
	if err != nil {
		return nil, err
	}
	store := &Store{
		root:        root,
		journalPath: filepath.Join(root, journalFileName),
		lock:        lock,
	}
	if err := store.recoverLocked(); err != nil {
		return nil, errors.Join(err, store.releaseLock())
	}
	return store, nil
}

// Prepare creates the private staging directory and durably journals all
// reverse state before returning names to the caller that starts Xray.
func (s *Store) Prepare() (Run, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Run{}, errors.New("TUN state store is closed")
	}
	if s.runDir != "" {
		return Run{}, errors.New("a TUN run is already prepared")
	}
	if _, exists, err := s.loadJournal(); err != nil {
		return Run{}, err
	} else if exists {
		return Run{}, errors.New("an earlier TUN run still needs cleanup")
	}

	egress, families, interfaces, err := inspectEgress()
	if err != nil {
		return Run{}, err
	}
	usedNames := make(map[string]struct{}, len(interfaces))
	for i := range interfaces {
		usedNames[strings.ToLower(interfaces[i].Alias())] = struct{}{}
	}

	for range maxNameAttempts {
		adapter, err := randomLeaf("ZXray-")
		if err != nil {
			return Run{}, fmt.Errorf("generate a new TUN adapter name: %w", err)
		}
		if _, exists := usedNames[strings.ToLower(adapter)]; exists {
			continue
		}
		runLeaf, err := randomLeaf("run-")
		if err != nil {
			return Run{}, fmt.Errorf("generate a private TUN run directory name: %w", err)
		}
		dir := filepath.Join(s.root, runLeaf)
		created, err := createProtectedDirectory(dir)
		if err != nil {
			return Run{}, fmt.Errorf("create private TUN run directory: %w", err)
		}
		if !created {
			continue
		}

		tempDir := filepath.Join(dir, tempDirectoryName)
		tempCreated, err := createProtectedDirectory(tempDir)
		if err != nil || !tempCreated {
			_ = removeEmptyProtectedDirectory(dir)
			if err == nil {
				err = errors.New("protected TUN temp directory already exists")
			}
			return Run{}, fmt.Errorf("create protected TUN temp directory: %w", err)
		}
		j := journal{
			Version:    journalVersion,
			RunDir:     runLeaf,
			Adapter:    adapter,
			Interface:  egress.Alias(),
			EgressGUID: guidValueFromWindows(egress.InterfaceGUID),
			Families:   families,
		}
		if err := validJournal(j); err != nil {
			return Run{}, errors.Join(err, removeEmptyProtectedDirectory(tempDir), removeEmptyProtectedDirectory(dir))
		}
		if err := s.saveJournal(j); err != nil {
			cleanupErr := errors.Join(removeEmptyProtectedDirectory(tempDir), removeEmptyProtectedDirectory(dir))
			return Run{}, errors.Join(fmt.Errorf("persist TUN recovery journal: %w", err), cleanupErr)
		}
		s.runDir = runLeaf
		return j.run(s.root), nil
	}
	return Run{}, errors.New("could not generate unused private TUN names")
}

// Cleanup restores only the WeakHostSend values still matching Xray's change,
// removes only configuration attached to the exact owned Wintun GUID, and
// deletes only known staged files. A failed operation leaves the journal for
// the next Acquire to retry.
func (s *Store) Cleanup() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("TUN state store is closed")
	}
	j, exists, err := s.loadJournal()
	if err != nil {
		return err
	}
	if !exists {
		if s.runDir != "" {
			return errors.New("prepared TUN run lost its recovery journal")
		}
		return nil
	}
	if err := validJournal(j); err != nil {
		return err
	}
	if s.runDir != "" && s.runDir != j.RunDir {
		return errors.New("TUN recovery journal does not match the prepared run")
	}
	networkErr, diskErr := s.cleanupJournal(j)
	if networkErr != nil {
		return networkErr
	}
	if err := s.removeJournal(); err != nil {
		return errors.Join(fmt.Errorf("remove completed TUN recovery journal: %w", err), diskErr)
	}
	s.runDir = ""
	return diskErr
}

// Close releases the exclusive lock. An unclean journal is intentionally kept
// so a later Acquire can recover it.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.releaseLock()
}

func (s *Store) releaseLock() error {
	if s.lock == 0 {
		return nil
	}
	h := s.lock
	s.lock = 0
	return windows.CloseHandle(h)
}

func (s *Store) recoverLocked() error {
	j, exists, err := s.loadJournal()
	if err != nil || !exists {
		return err
	}
	if err := validJournal(j); err != nil {
		return err
	}
	networkErr, diskErr := s.cleanupJournal(j)
	if networkErr != nil {
		return fmt.Errorf("recover stale TUN run %q: %w", j.Adapter, networkErr)
	}
	if err := s.removeJournal(); err != nil {
		return errors.Join(fmt.Errorf("remove recovered TUN journal: %w", err), diskErr)
	}
	if diskErr != nil {
		return fmt.Errorf("network state recovered; private run files remain: %w", diskErr)
	}
	return nil
}

func (s *Store) cleanupJournal(j journal) (error, error) {
	var failures []error
	if err := restoreEgress(j); err != nil {
		failures = append(failures, fmt.Errorf("restore physical interface settings: %w", err))
	}
	if err := cleanOwnedTun(j.Adapter, filepath.Join(s.root, j.RunDir)); err != nil {
		failures = append(failures, fmt.Errorf("clean owned Wintun configuration: %w", err))
	}
	if networkErr := errors.Join(failures...); networkErr != nil {
		return networkErr, nil
	}
	if err := s.removeRunDirectory(j.RunDir); err != nil {
		return nil, fmt.Errorf("remove private TUN run directory: %w", err)
	}
	return nil, nil
}

func (s *Store) loadJournal() (journal, bool, error) {
	data, err := readProtectedFile(s.journalPath, maxJournalBytes)
	if isMissing(err) {
		return journal{}, false, nil
	}
	if err != nil {
		return journal{}, false, fmt.Errorf("read protected TUN recovery journal: %w", err)
	}
	if len(data) == 0 || len(data) > maxJournalBytes {
		return journal{}, false, errors.New("TUN recovery journal has an invalid size")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var j journal
	if err := decoder.Decode(&j); err != nil {
		return journal{}, false, fmt.Errorf("decode TUN recovery journal: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return journal{}, false, errors.New("TUN recovery journal contains trailing data")
	}
	if err := validJournal(j); err != nil {
		return journal{}, false, err
	}
	return j, true, nil
}

func (s *Store) saveJournal(j journal) error {
	data, err := json.Marshal(j)
	if err != nil {
		return err
	}
	if len(data) == 0 || len(data) > maxJournalBytes {
		return errors.New("TUN recovery journal exceeds the size limit")
	}
	tempPath, temp, err := createJournalTemp(s.root)
	if err != nil {
		return err
	}
	defer func() {
		_ = temp.Close()
		if tempPath != "" {
			_ = windows.DeleteFile(windows.StringToUTF16Ptr(tempPath))
		}
	}()
	if n, err := temp.Write(data); err != nil {
		return fmt.Errorf("write temporary TUN journal: %w", err)
	} else if n != len(data) {
		return io.ErrShortWrite
	}
	if err := temp.Sync(); err != nil {
		return fmt.Errorf("flush temporary TUN journal: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close temporary TUN journal: %w", err)
	}
	from, err := windows.UTF16PtrFromString(tempPath)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(s.journalPath)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(from, to, moveFileReplaceExisting|moveFileWriteThrough); err != nil {
		return fmt.Errorf("atomically publish TUN journal: %w", err)
	}
	tempPath = ""
	return nil
}

func (s *Store) removeJournal() error {
	h, err := openPath(s.journalPath, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, windows.FILE_SHARE_READ, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, nil)
	if isMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := verifyProtectedHandle(h, false); err != nil {
		_ = windows.CloseHandle(h)
		return err
	}
	if err := windows.CloseHandle(h); err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(s.journalPath)
	if err != nil {
		return err
	}
	return windows.DeleteFile(path)
}

func (s *Store) removeRunDirectory(leaf string) error {
	dir := filepath.Join(s.root, leaf)
	h, err := openPath(dir, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, nil)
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

	var failures []error
	if err := removeOwnedTempDirectory(filepath.Join(dir, tempDirectoryName)); err != nil {
		failures = append(failures, fmt.Errorf("remove private TEMP/TMP tree: %w", err))
	}
	for _, name := range []string{knownCoreFile, knownWintunFile} {
		if err := removeKnownRunFile(filepath.Join(dir, name)); err != nil {
			failures = append(failures, fmt.Errorf("remove %s: %w", name, err))
		}
	}
	if err := errors.Join(failures...); err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	return windows.RemoveDirectory(path)
}

func removeKnownRunFile(path string) error {
	h, err := openPath(path, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, nil)
	if isMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.NumberOfLinks != 1 {
		_ = windows.CloseHandle(h)
		return errors.New("known run path is not a private regular file")
	}
	if err := windows.CloseHandle(h); err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.DeleteFile(name)
}

func removeEmptyProtectedDirectory(path string) error {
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
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.RemoveDirectory(name)
}

func inspectEgress() (winipcfg.MibIfRow2, []familySnapshot, []winipcfg.MibIfRow2, error) {
	interfaces, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormal)
	if err != nil {
		return winipcfg.MibIfRow2{}, nil, nil, fmt.Errorf("enumerate network interfaces: %w", err)
	}
	byIndex := make(map[uint32]winipcfg.MibIfRow2, len(interfaces))
	for i := range interfaces {
		row := interfaces[i]
		if row.InterfaceIndex == 0 {
			continue
		}
		if _, exists := byIndex[row.InterfaceIndex]; exists {
			return winipcfg.MibIfRow2{}, nil, nil, errors.New("network interface table contains duplicate indices")
		}
		byIndex[row.InterfaceIndex] = row
	}
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return winipcfg.MibIfRow2{}, nil, nil, fmt.Errorf("enumerate default routes: %w", err)
	}

	candidates := make([]defaultRouteCandidate, 0, len(routes))
	for i := range routes {
		route := routes[i]
		prefix := route.DestinationPrefix.Prefix()
		if !prefix.IsValid() || prefix.Bits() != 0 {
			continue
		}
		family := ipv6Family
		if prefix.Addr().Is4() {
			family = ipv4Family
		}
		row, ok := byIndex[route.InterfaceIndex]
		if !ok || row.InterfaceLUID != route.InterfaceLUID {
			return winipcfg.MibIfRow2{}, nil, nil, errors.New("default route refers to an unknown network interface")
		}
		if row.AdminStatus != winipcfg.NetIfAdminStatusUp || row.OperStatus == winipcfg.IfOperStatusDown || row.OperStatus == winipcfg.IfOperStatusNotPresent {
			continue
		}
		if row.OperStatus != winipcfg.IfOperStatusUp || row.MediaConnectState != winipcfg.MediaConnectStateConnected {
			return winipcfg.MibIfRow2{}, nil, nil, errUnsafeEgress
		}
		ipif, err := route.InterfaceLUID.IPInterface(winipcfg.AddressFamily(family))
		if err != nil {
			return winipcfg.MibIfRow2{}, nil, nil, fmt.Errorf("inspect default-route interface family %d: %w", family, err)
		}
		if ipif.InterfaceLUID != route.InterfaceLUID {
			return winipcfg.MibIfRow2{}, nil, nil, errors.New("default route changed while selecting its interface")
		}
		candidates = append(candidates, defaultRouteCandidate{
			Family:        family,
			Interface:     route.InterfaceIndex,
			Metric:        uint64(route.Metric) + uint64(ipif.Metric),
			KnownPhysical: knownPhysicalInterface(row),
			Forwarding:    ipif.ForwardingEnabled,
		})
	}
	index, err := selectEgress(candidates)
	if err != nil {
		return winipcfg.MibIfRow2{}, nil, nil, err
	}
	egress, ok := byIndex[index]
	if !ok || egress.InterfaceGUID == (windows.GUID{}) {
		return winipcfg.MibIfRow2{}, nil, nil, errors.New("selected physical interface has no stable GUID")
	}
	if egress.Alias() == "" {
		return winipcfg.MibIfRow2{}, nil, nil, errors.New("selected physical interface has no fixed alias")
	}
	luid := egress.InterfaceLUID
	families := make([]familySnapshot, 0, 2)
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		ipif, err := luid.IPInterface(family)
		if isMissing(err) {
			continue
		}
		if err != nil {
			return winipcfg.MibIfRow2{}, nil, nil, fmt.Errorf("snapshot interface family %d: %w", family, err)
		}
		if ipif.InterfaceLUID != luid {
			return winipcfg.MibIfRow2{}, nil, nil, errors.New("physical interface changed while snapshotting")
		}
		if ipif.ForwardingEnabled {
			return winipcfg.MibIfRow2{}, nil, nil, fmt.Errorf("refusing an egress interface with forwarding enabled for family %d", family)
		}
		families = append(families, familySnapshot{Family: uint16(family), WeakHostSend: ipif.WeakHostSend})
	}
	if len(families) == 0 {
		return winipcfg.MibIfRow2{}, nil, nil, errors.New("selected egress interface has no supported IP families")
	}
	return egress, families, interfaces, nil
}

func knownPhysicalInterface(row winipcfg.MibIfRow2) bool {
	if row.TunnelType != winipcfg.TunnelTypeNone {
		return false
	}
	switch row.Type {
	case winipcfg.IfTypeEthernetCSMACD:
		return row.PhysicalMediumType == winipcfg.NdisPhysicalMedium802_3
	case winipcfg.IfTypeIEEE80211:
		return row.PhysicalMediumType == winipcfg.NdisPhysicalMediumNative802_11 || row.PhysicalMediumType == winipcfg.NdisPhysicalMediumWirelessLan
	default:
		return false
	}
}

func restoreEgress(j journal) error {
	guid := guidValueToWindows(j.EgressGUID)
	luid, err := winipcfg.LUIDFromGUID(&guid)
	if isMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	iface, err := luid.Interface()
	if isMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if iface.InterfaceGUID != guid {
		return errors.New("physical interface GUID changed during recovery")
	}
	var failures []error
	for _, snapshot := range j.Families {
		ipif, err := luid.IPInterface(winipcfg.AddressFamily(snapshot.Family))
		if isMissing(err) {
			continue
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("query family %d: %w", snapshot.Family, err))
			continue
		}
		if ipif.InterfaceLUID != luid {
			failures = append(failures, fmt.Errorf("family %d resolved to a different interface", snapshot.Family))
			continue
		}
		if !planWeakHostRestore(snapshot.WeakHostSend, ipif.WeakHostSend) {
			continue
		}
		ipif.WeakHostSend = true
		if ipif.Family == windows.AF_INET {
			ipif.SitePrefixLength = 0
		}
		if err := ipif.Set(); err != nil {
			failures = append(failures, fmt.Errorf("restore family %d WeakHostSend: %w", snapshot.Family, err))
		}
	}
	return errors.Join(failures...)
}

func cleanOwnedTun(adapter, runDir string) error {
	interfaces, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormal)
	if err != nil {
		return err
	}
	var aliasLUID winipcfg.LUID
	foundAlias := false
	for i := range interfaces {
		row := interfaces[i]
		if !interfaceAliasMatches(row, adapter) {
			continue
		}
		if row.InterfaceLUID == 0 {
			return errors.New("owned TUN alias has an empty interface LUID")
		}
		if foundAlias && aliasLUID != row.InterfaceLUID {
			return errors.New("the owned TUN alias identifies multiple interfaces")
		}
		aliasLUID = row.InterfaceLUID
		foundAlias = true
	}
	if !foundAlias {
		return nil
	}
	owned, err := ownedWintunLUID(runDir, adapter)
	if err != nil {
		return fmt.Errorf("verify Wintun adapter ownership: %w", err)
	}
	if owned != aliasLUID {
		return errors.New("WintunOpenAdapter resolved to a different interface")
	}
	iface, err := owned.Interface()
	if err != nil {
		return err
	}
	if iface.InterfaceLUID != aliasLUID || !interfaceAliasMatches(*iface, adapter) {
		return errors.New("owned Wintun interface identity changed during cleanup")
	}

	var failures []error
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		routes, err := winipcfg.GetIPForwardTable2(family)
		if isMissing(err) {
			err = nil
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("enumerate routes for family %d: %w", family, err))
		} else {
			for i := range routes {
				if routes[i].InterfaceLUID != owned {
					continue
				}
				if err := routes[i].Delete(); err != nil && !isMissing(err) {
					failures = append(failures, fmt.Errorf("delete owned route for family %d: %w", family, err))
				}
			}
		}

		addresses, err := winipcfg.GetUnicastIPAddressTable(family)
		if isMissing(err) {
			err = nil
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("enumerate addresses for family %d: %w", family, err))
		} else {
			for i := range addresses {
				if addresses[i].InterfaceLUID != owned {
					continue
				}
				if err := addresses[i].Delete(); err != nil && !isMissing(err) {
					failures = append(failures, fmt.Errorf("delete owned address for family %d: %w", family, err))
				}
			}
		}

		if err := owned.FlushDNS(family); err != nil && !isMissing(err) {
			failures = append(failures, fmt.Errorf("clear owned DNS for family %d: %w", family, err))
		}
	}
	return errors.Join(failures...)
}

func guidValueFromWindows(g windows.GUID) guidValue {
	return guidValue{Data1: g.Data1, Data2: g.Data2, Data3: g.Data3, Data4: g.Data4}
}

func guidValueToWindows(g guidValue) windows.GUID {
	return windows.GUID{Data1: g.Data1, Data2: g.Data2, Data3: g.Data3, Data4: g.Data4}
}

func knownProgramData() (string, error) {
	var path *uint16
	hresult, _, callErr := procSHGetKnownFolderPath.Call(
		uintptr(unsafe.Pointer(&programDataID)),
		0,
		0,
		uintptr(unsafe.Pointer(&path)),
	)
	if int32(hresult) < 0 {
		return "", fmt.Errorf("SHGetKnownFolderPath(FOLDERID_ProgramData): HRESULT 0x%08x: %v", uint32(hresult), callErr)
	}
	if path == nil {
		return "", errors.New("SHGetKnownFolderPath returned an empty ProgramData path")
	}
	defer procCoTaskMemFree.Call(uintptr(unsafe.Pointer(path)))
	value := filepath.Clean(windows.UTF16PtrToString(path))
	if !filepath.IsAbs(value) || filepath.VolumeName(value) == "" || strings.HasPrefix(value, `\\`) {
		return "", errors.New("ProgramData is not a local absolute path")
	}
	return value, nil
}

func verifyKnownFolderDirectory(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(name)
	if err != nil {
		return fmt.Errorf("inspect ProgramData known folder: %w", err)
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("ProgramData known folder is not a regular directory")
	}
	return nil
}

func createProtectedDirectory(path string) (bool, error) {
	sd, err := windows.SecurityDescriptorFromString(secureDirectorySDDL)
	if err != nil {
		return false, err
	}
	attrs := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	err = windows.CreateDirectory(name, &attrs)
	runtime.KeepAlive(sd)
	runtime.KeepAlive(attrs)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	h, err := openPath(path, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, nil)
	if err != nil {
		return true, err
	}
	defer windows.CloseHandle(h)
	if err := verifyProtectedHandle(h, true); err != nil {
		return true, err
	}
	return true, nil
}

func verifyProtectedPath(path string, directory bool) error {
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
	if directory {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	h, err := openPath(path, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, share, windows.OPEN_EXISTING, flags, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return verifyProtectedHandle(h, directory)
}

func verifyProtectedHandle(handle windows.Handle, directory bool) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	isDirectory := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || isDirectory != directory {
		return errors.New("TUN state path is not the expected non-reparse object")
	}
	if !directory && info.NumberOfLinks != 1 {
		return errors.New("TUN state file has unexpected hard links")
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read TUN state security descriptor: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || (!owner.Equals(administratorsSID) && !owner.Equals(systemSID)) {
		return errors.New("TUN state object has an untrusted owner")
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	if control&windows.SE_DACL_PROTECTED == 0 || control&windows.SE_DACL_PRESENT == 0 || control&windows.SE_DACL_AUTO_INHERITED != 0 {
		return errors.New("TUN state object does not have a protected DACL")
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil || dacl == nil || defaulted || dacl.AceCount != 2 {
		return errors.New("TUN state object has an untrusted DACL")
	}
	seenAdministrators, seenSystem := false, false
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			return errors.New("TUN state DACL contains an invalid ACE")
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Mask != fileAllAccess || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			return errors.New("TUN state DACL grants unexpected access")
		}
		if directory && ace.Header.AceFlags != windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE {
			return errors.New("TUN state directory DACL has unexpected inheritance")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		switch {
		case sid.IsValid() && sid.Equals(administratorsSID) && !seenAdministrators:
			seenAdministrators = true
		case sid.IsValid() && sid.Equals(systemSID) && !seenSystem:
			seenSystem = true
		default:
			return errors.New("TUN state DACL grants access to an untrusted principal")
		}
	}
	if !seenAdministrators || !seenSystem {
		return errors.New("TUN state DACL omits Administrators or SYSTEM")
	}
	return nil
}

func acquireLock(root string) (windows.Handle, error) {
	path := filepath.Join(root, lockFileName)
	sd, err := windows.SecurityDescriptorFromString(secureFileSDDL)
	if err != nil {
		return 0, err
	}
	attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	handle, err := windows.CreateFile(name,
		windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL,
		0,
		&attrs,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	runtime.KeepAlive(sd)
	runtime.KeepAlive(attrs)
	if err != nil {
		if errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return 0, errors.New("another process owns the machine-wide TUN state lock")
		}
		return 0, fmt.Errorf("acquire machine-wide TUN state lock: %w", err)
	}
	if err := verifyProtectedHandle(handle, false); err != nil {
		_ = windows.CloseHandle(handle)
		return 0, fmt.Errorf("validate machine-wide TUN state lock: %w", err)
	}
	return handle, nil
}

func createJournalTemp(root string) (string, *os.File, error) {
	for attempt := 0; attempt < maxNameAttempts; attempt++ {
		token, err := randomLeaf("journal-")
		if err != nil {
			return "", nil, err
		}
		path := filepath.Join(root, token+".tmp")
		sd, err := windows.SecurityDescriptorFromString(secureFileSDDL)
		if err != nil {
			return "", nil, err
		}
		attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return "", nil, err
		}
		handle, err := windows.CreateFile(name,
			windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL,
			0,
			&attrs,
			windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_ATTRIBUTE_TEMPORARY|windows.FILE_FLAG_WRITE_THROUGH|windows.FILE_FLAG_OPEN_REPARSE_POINT,
			0,
		)
		runtime.KeepAlive(sd)
		runtime.KeepAlive(attrs)
		if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		if err := verifyProtectedHandle(handle, false); err != nil {
			_ = windows.CloseHandle(handle)
			_ = windows.DeleteFile(name)
			return "", nil, err
		}
		return path, os.NewFile(uintptr(handle), path), nil
	}
	return "", nil, errors.New("could not create a unique TUN journal temporary file")
}

func readProtectedFile(path string, max int) ([]byte, error) {
	handle, err := openPath(path,
		windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		nil,
	)
	if err != nil {
		return nil, err
	}
	if err := verifyProtectedHandle(handle, false); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	size := uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)
	if size == 0 || size > uint64(max) {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("TUN journal has an invalid file size")
	}
	file := os.NewFile(uintptr(handle), path)
	data, err := io.ReadAll(io.LimitReader(file, int64(max)+1))
	closeErr := file.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(data) > max || uint64(len(data)) != size {
		return nil, errors.New("TUN journal changed while being read")
	}
	return data, nil
}

func openPath(path string, access, share, creation, flags uint32, security *windows.SecurityAttributes) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(name, access, share, security, creation, flags, 0)
}

func randomLeaf(prefix string) (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(random[:]), nil
}

func isMissing(err error) bool {
	return errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) || errors.Is(err, windows.ERROR_NOT_FOUND)
}

func mustSID(value string) *windows.SID {
	sid, err := windows.StringToSid(value)
	if err != nil {
		panic(err)
	}
	return sid
}
