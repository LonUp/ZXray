//go:build windows

package wintunrun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/LonUp/ZXray/internal/engine"
	"github.com/LonUp/ZXray/internal/profile"
	"github.com/LonUp/ZXray/internal/tunstate"
)

const (
	xrayAMD64SHA256   = "08d5a0177319c9aaecd5107dfdee187b2cd036464a2a9958f740c25efcf2570c"
	xray386SHA256     = "1011d50d01e6b38bde42d49daaf4eb307ae8ff7eeee6e93a30dbe6af7fa9"
	wintunAMD64SHA256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
	wintun386SHA256   = "d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931"
	maxXrayAsset      = 128 << 20
	maxWintunAsset    = 8 << 20
)

type serializedWriter struct {
	pipe *pipeEndpoint
	mu   sync.Mutex
}

func (w *serializedWriter) send(f ipcFrame) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return writeFrame(w.pipe, f)
}

type workerControl struct {
	stop bool
	err  error
}

// Worker handles only the exact private launch shape; normal GUI arguments are
// left to the caller.
func Worker(args []string) (bool, error) {
	if len(args) == 0 || args[0] != workerArgument {
		return false, nil
	}
	if len(args) != 3 || !validPipeName(args[1]) {
		return true, errors.New("invalid private TUN worker arguments")
	}
	parentPID, err := parseWorkerPID(args[2])
	if err != nil {
		return true, err
	}
	if err := isolateWorkerEnvironment(); err != nil {
		return true, err
	}
	if err := requireElevatedToken(); err != nil {
		return true, err
	}
	pipe, handle, err := openWorkerPipe(args[1])
	if err != nil {
		return true, err
	}
	defer pipe.Close()
	serverPID, err := clientServerPID(handle)
	if err != nil {
		return true, err
	}
	if serverPID != parentPID {
		return true, errors.New("private TUN pipe server process did not match the GUI")
	}
	if err := verifyGUIImage(serverPID); err != nil {
		return true, err
	}
	request, err := readFrame(pipe)
	if err != nil {
		return true, err
	}
	if request.kind != frameRequest {
		return true, errors.New("invalid private TUN worker request")
	}
	writer := &serializedWriter{pipe: pipe}
	switch request.op {
	case opRepair:
		status, repairErr := repairState()
		responseErr := writer.send(ipcFrame{kind: frameResponse, op: opRepair, status: status})
		return true, errors.Join(repairErr, responseErr)
	case opStart:
		ctx, cancel := context.WithCancel(context.Background())
		controls := watchWorkerControl(pipe, cancel)
		response, sendResponse, runErr := runTunnelWorker(ctx, request.body, controls, writer)
		cancel()
		if sendResponse {
			runErr = errors.Join(runErr, writer.send(response))
		}
		return true, runErr
	default:
		return true, writer.send(ipcFrame{kind: frameResponse, op: request.op, status: statusInvalidRequest})
	}
}

func requireElevatedToken() error {
	process, _, _ := procGetCurrentProcess.Call()
	var token syscall.Handle
	ok, _, callErr := procOpenProcessToken.Call(process, tokenQuery, uintptr(unsafe.Pointer(&token)))
	if ok == 0 {
		return fmt.Errorf("open elevated worker token: %w", winError(callErr))
	}
	defer syscall.CloseHandle(token)
	var elevation uint32
	var returned uint32
	ok, _, callErr = procGetTokenInformation.Call(uintptr(token), tokenElevation, uintptr(unsafe.Pointer(&elevation)), uintptr(unsafe.Sizeof(elevation)), uintptr(unsafe.Pointer(&returned)))
	if ok == 0 {
		return fmt.Errorf("query elevated worker token: %w", winError(callErr))
	}
	if elevation == 0 {
		return errors.New("TUN worker did not receive administrator approval")
	}
	return nil
}

func watchWorkerControl(pipe *pipeEndpoint, cancel context.CancelFunc) <-chan workerControl {
	controls := make(chan workerControl, 1)
	go func() {
		request, err := readFrame(pipe)
		if err != nil {
			cancel()
			controls <- workerControl{err: err}
			return
		}
		if request.kind != frameRequest || request.op != opStop {
			cancel()
			controls <- workerControl{err: errors.New("invalid TUN worker control frame")}
			return
		}
		cancel()
		controls <- workerControl{stop: true}
	}()
	return controls
}

func repairState() (uint16, error) {
	store, err := tunstate.Acquire()
	if err != nil {
		return statusRecoveryFailed, err
	}
	cleanupErr := store.Cleanup()
	closeErr := store.Close()
	if cleanupErr != nil || closeErr != nil {
		return statusRecoveryFailed, errors.Join(cleanupErr, closeErr)
	}
	return statusOK, nil
}

func runTunnelWorker(ctx context.Context, rawURI []byte, controls <-chan workerControl, writer *serializedWriter) (response ipcFrame, sendResponse bool, runErr error) {
	response = ipcFrame{kind: frameResponse, op: opStart, status: statusInternal}
	store, err := tunstate.Acquire()
	if err != nil {
		response.status = statusRecoveryFailed
		return response, true, err
	}
	defer func() {
		cleanupErr := store.Cleanup()
		closeErr := store.Close()
		if cleanupErr != nil || closeErr != nil {
			response.status = statusRecoveryFailed
			runErr = errors.Join(runErr, cleanupErr, closeErr)
		}
	}()

	parsed, err := profile.Parse(string(rawURI))
	if err != nil {
		response.status = statusInvalidRequest
		return response, true, err
	}
	if ctx.Err() != nil {
		response.status = statusInternal
		return response, true, ctx.Err()
	}
	run, err := store.Prepare()
	if err != nil {
		response.status = statusRecoveryFailed
		return response, true, err
	}
	config, err := parsed.TUNConfig(run.Adapter, run.Interface)
	if err != nil {
		response.status = statusInvalidRequest
		return response, true, err
	}
	if ctx.Err() != nil {
		response.status = statusInternal
		return response, true, ctx.Err()
	}
	protectedXray, err := copyApprovedAssets(ctx, run.Dir)
	if err != nil {
		response.status = statusAssetsInvalid
		return response, true, err
	}
	if ctx.Err() != nil {
		response.status = statusInternal
		return response, true, ctx.Err()
	}
	core, err := engine.StartTUN(ctx, protectedXray, config, func(message string) {
		if code, ok := logCode(message); ok {
			_ = writer.send(ipcFrame{kind: frameLog, body: []byte{code}})
		}
	})
	if err != nil {
		response.status = statusEngineFailed
		return response, true, err
	}
	if core == nil {
		response.status = statusEngineFailed
		return response, true, errors.New("TUN engine returned no session")
	}
	if ctx.Err() != nil {
		core.Stop()
		response.status = statusInternal
		return response, true, ctx.Err()
	}
	if err := writer.send(ipcFrame{kind: frameResponse, op: opStart, status: statusOK}); err != nil {
		core.Stop()
		return response, false, err
	}

	select {
	case control := <-controls:
		core.Stop()
		if control.stop {
			response = ipcFrame{kind: frameResponse, op: opStop, status: statusOK}
			return response, true, nil
		}
		return ipcFrame{kind: frameResponse, op: opStop, status: statusInternal}, false, control.err
	case <-core.Done:
		core.Stop()
		response = ipcFrame{kind: frameResponse, op: opStop, status: statusEngineFailed}
		return response, true, errors.New("TUN core stopped unexpectedly")
	}
}

func copyApprovedAssets(ctx context.Context, runDir string) (string, error) {
	if !filepath.IsAbs(runDir) {
		return "", errors.New("protected TUN directory is not absolute")
	}
	self, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate original TUN assets: %w", err)
	}
	if !filepath.IsAbs(self) {
		return "", errors.New("GUI executable path is not absolute")
	}
	if filepath.Clean(filepath.Dir(self)) == filepath.Clean(runDir) {
		return "", errors.New("protected TUN directory must differ from the GUI installation")
	}
	xrayHash, wintunHash, err := approvedAssetHashes(runtime.GOARCH)
	if err != nil {
		return "", err
	}
	sourceDir := filepath.Dir(self)
	if err := copyVerified(ctx, filepath.Join(sourceDir, "xray.exe"), filepath.Join(runDir, "xray.exe"), xrayHash, maxXrayAsset); err != nil {
		return "", fmt.Errorf("verify pinned Xray executable: %w", err)
	}
	if err := copyVerified(ctx, filepath.Join(sourceDir, "wintun.dll"), filepath.Join(runDir, "wintun.dll"), wintunHash, maxWintunAsset); err != nil {
		return "", fmt.Errorf("verify pinned Wintun library: %w", err)
	}
	return filepath.Join(runDir, "xray.exe"), nil
}

func approvedAssetHashes(arch string) (xray, wintun string, err error) {
	switch arch {
	case "amd64":
		return xrayAMD64SHA256, wintunAMD64SHA256, nil
	case "386":
		return xray386SHA256, wintun386SHA256, nil
	default:
		return "", "", fmt.Errorf("unsupported TUN asset architecture %q", arch)
	}
}

func copyVerified(ctx context.Context, source, destination, expectedHash string, maxSize int64) (retErr error) {
	info, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxSize {
		return errors.New("asset is not a bounded regular file")
	}
	src, err := os.Open(source)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := createProtectedAssetFile(destination)
	if err != nil {
		return err
	}
	complete := false
	defer func() {
		if !complete {
			_ = dst.Close()
			retErr = errors.Join(retErr, os.Remove(destination))
		}
	}()

	hash := sha256.New()
	buffer := make([]byte, 64*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, readErr := src.Read(buffer)
		if n > 0 {
			total += int64(n)
			if total > maxSize {
				return errors.New("asset exceeds its size limit")
			}
			if _, err := hash.Write(buffer[:n]); err != nil {
				return err
			}
			if _, err := dst.Write(buffer[:n]); err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	if total == 0 || hex.EncodeToString(hash.Sum(nil)) != expectedHash {
		return errors.New("asset SHA-256 did not match the approved release")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := dst.Sync(); err != nil {
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	if err := verifyProtectedAsset(destination, expectedHash, maxSize); err != nil {
		return err
	}
	complete = true
	return nil
}

func verifyHash(reader io.Reader, expectedHash string, maxSize int64) error {
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(reader, maxSize+1))
	if err != nil {
		return err
	}
	if n <= 0 || n > maxSize || hex.EncodeToString(hash.Sum(nil)) != expectedHash {
		return errors.New("staged asset SHA-256 did not match the approved release")
	}
	return nil
}

func logCode(message string) (byte, bool) {
	switch message {
	case "Xray: پورت محلی اشغال است":
		return logPortBusy, true
	case "Xray: پارامتر رمزنگاری یا دست‌دهی ML-KEM پذیرفته نشد":
		return logEncryption, true
	case "Xray: خطای اعتبارسنجی گواهی؛ زمان سیستم و زنجیرهٔ اعتماد را بررسی کنید":
		return logCertificate, true
	case "Xray: اعمال مسیر، DNS یا فیلتر TUN ناموفق بود":
		return logRoutes, true
	case "Xray: Wintun راه نیفتاد؛ درایور امضاشده، دسترسی ادمین و پیش‌نیازهای ویندوز را بررسی کنید":
		return logWintun, true
	case "Xray: راه‌اندازی ناموفق؛ کانفیگ یا فایل‌های برنامه را بررسی کنید":
		return logStartup, true
	case "Xray: خطای یافتن نام سرور (DNS)":
		return logDNS, true
	case "Xray: مهلت اتصال پایان یافت":
		return logTimeout, true
	case "Xray: اتصال از مقصد رد شد":
		return logRefused, true
	case "Xray: هشدار هسته (جزئیات حاوی دادهٔ احتمالی حساب حذف شد)":
		return logWarning, true
	case "Xray: توقف نرم انجام نشد؛ بازیابی تنظیمات TUN لازم است":
		return logStopFallback, true
	default:
		return 0, false
	}
}

func logMessage(code byte) (string, bool) {
	switch code {
	case logPortBusy:
		return "Xray: پورت محلی اشغال است", true
	case logEncryption:
		return "Xray: پارامتر رمزنگاری یا دست‌دهی ML-KEM پذیرفته نشد", true
	case logCertificate:
		return "Xray: خطای اعتبارسنجی گواهی؛ زمان سیستم و زنجیرهٔ اعتماد را بررسی کنید", true
	case logRoutes:
		return "Xray: اعمال مسیر، DNS یا فیلتر TUN ناموفق بود", true
	case logWintun:
		return "Xray: Wintun راه نیفتاد؛ درایور امضاشده، دسترسی ادمین و پیش‌نیازهای ویندوز را بررسی کنید", true
	case logStartup:
		return "Xray: راه‌اندازی ناموفق؛ کانفیگ یا فایل‌های برنامه را بررسی کنید", true
	case logDNS:
		return "Xray: خطای یافتن نام سرور (DNS)", true
	case logTimeout:
		return "Xray: مهلت اتصال پایان یافت", true
	case logRefused:
		return "Xray: اتصال از مقصد رد شد", true
	case logWarning:
		return "Xray: هشدار هسته (جزئیات حاوی دادهٔ احتمالی حساب حذف شد)", true
	case logStopFallback:
		return "Xray: توقف نرم انجام نشد؛ بازیابی تنظیمات TUN لازم است", true
	default:
		return "", false
	}
}
