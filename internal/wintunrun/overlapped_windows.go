//go:build windows

package wintunrun

import (
	"io"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

type nativeOverlapped struct {
	internal     uintptr
	internalHigh uintptr
	offset       uint32
	offsetHigh   uint32
	event        syscall.Handle
}

func (p *pipeEndpoint) readOverlapped(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	for {
		if err := p.checkClosed(); err != nil {
			return 0, err
		}
		n, err := p.overlappedTransfer(buffer, true)
		if err == nil && n > 0 {
			return n, nil
		}
		if err == nil || isPipeWaitError(err) {
			if pauseErr := p.pause(); pauseErr != nil {
				return 0, pauseErr
			}
			continue
		}
		if err == syscall.Errno(errorBrokenPipe) || err == syscall.Errno(errorHandleEOF) {
			return 0, io.EOF
		}
		return 0, err
	}
}

func (p *pipeEndpoint) writeOverlapped(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	for {
		if err := p.checkClosed(); err != nil {
			return 0, err
		}
		if deadline := p.getWriteDeadline(); !deadline.IsZero() && time.Now().After(deadline) {
			return 0, os.ErrDeadlineExceeded
		}
		n, err := p.overlappedTransfer(buffer, false)
		if err == nil && n > 0 {
			return n, nil
		}
		if err == nil || isPipeWaitError(err) {
			if pauseErr := p.pause(); pauseErr != nil {
				return 0, pauseErr
			}
			continue
		}
		if err == syscall.Errno(errorBrokenPipe) || err == syscall.Errno(errorHandleEOF) {
			return 0, io.ErrClosedPipe
		}
		return 0, err
	}
}

func (p *pipeEndpoint) overlappedTransfer(buffer []byte, reading bool) (int, error) {
	event, _, callErr := procCreateEventW.Call(0, 1, 0, 0)
	if event == 0 {
		return 0, winError(callErr)
	}
	ov := &nativeOverlapped{event: syscall.Handle(event)}
	var transferred uint32

	p.mu.RLock()
	handle := p.handle
	if handle == 0 {
		p.mu.RUnlock()
		_ = syscall.CloseHandle(syscall.Handle(event))
		return 0, os.ErrClosed
	}
	var ok uintptr
	if reading {
		ok, _, callErr = procReadFile.Call(
			uintptr(handle),
			uintptr(unsafe.Pointer(&buffer[0])),
			uintptr(len(buffer)),
			uintptr(unsafe.Pointer(&transferred)),
			uintptr(unsafe.Pointer(ov)),
		)
	} else {
		ok, _, callErr = procWriteFile.Call(
			uintptr(handle),
			uintptr(unsafe.Pointer(&buffer[0])),
			uintptr(len(buffer)),
			uintptr(unsafe.Pointer(&transferred)),
			uintptr(unsafe.Pointer(ov)),
		)
	}
	p.mu.RUnlock()
	runtime.KeepAlive(buffer)
	runtime.KeepAlive(ov)
	if ok != 0 {
		_ = syscall.CloseHandle(syscall.Handle(event))
		return int(transferred), nil
	}
	if winError(callErr) != syscall.Errno(errorIOPending) {
		_ = syscall.CloseHandle(syscall.Handle(event))
		return 0, winError(callErr)
	}
	return p.waitOverlapped(handle, ov, syscall.Handle(event), reading)
}

func (p *pipeEndpoint) waitOverlapped(handle syscall.Handle, ov *nativeOverlapped, event syscall.Handle, reading bool) (int, error) {
	for {
		wait, _, callErr := procWaitForSingleObject.Call(uintptr(event), uintptr(pipePollInterval.Milliseconds()))
		if wait == waitObject0 {
			if err := p.checkClosed(); err != nil {
				_ = syscall.CloseHandle(event)
				return 0, err
			}
			var transferred uint32
			ok, _, resultErr := procGetOverlappedResult.Call(
				uintptr(handle),
				uintptr(unsafe.Pointer(ov)),
				uintptr(unsafe.Pointer(&transferred)),
				0,
			)
			_ = syscall.CloseHandle(event)
			runtime.KeepAlive(ov)
			if ok == 0 {
				return 0, winError(resultErr)
			}
			return int(transferred), nil
		}
		if wait == waitFailed {
			return p.cancelOverlapped(handle, ov, event, winError(callErr))
		}
		if wait != 258 { // WAIT_TIMEOUT
			return p.cancelOverlapped(handle, ov, event, syscall.EINVAL)
		}
		if err := p.checkClosed(); err != nil {
			return p.cancelOverlapped(handle, ov, event, err)
		}
		if !reading {
			if deadline := p.getWriteDeadline(); !deadline.IsZero() && time.Now().After(deadline) {
				return p.cancelOverlapped(handle, ov, event, os.ErrDeadlineExceeded)
			}
		}
	}
}

func (p *pipeEndpoint) cancelOverlapped(handle syscall.Handle, ov *nativeOverlapped, event syscall.Handle, reason error) (int, error) {
	_, _, _ = procCancelIoEx.Call(uintptr(handle), uintptr(unsafe.Pointer(ov)))
	wait, _, _ := procWaitForSingleObject.Call(uintptr(event), 100)
	if wait == waitObject0 {
		var transferred uint32
		_, _, _ = procGetOverlappedResult.Call(
			uintptr(handle),
			uintptr(unsafe.Pointer(ov)),
			uintptr(unsafe.Pointer(&transferred)),
			0,
		)
		_ = syscall.CloseHandle(event)
		return 0, reason
	}
	go reapOverlapped(handle, ov, event)
	return 0, reason
}

func reapOverlapped(handle syscall.Handle, ov *nativeOverlapped, event syscall.Handle) {
	procWaitForSingleObject.Call(uintptr(event), infinite)
	var transferred uint32
	_, _, _ = procGetOverlappedResult.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(ov)),
		uintptr(unsafe.Pointer(&transferred)),
		0,
	)
	_ = syscall.CloseHandle(event)
	runtime.KeepAlive(ov)
}
