//go:build windows

package wintunrun

import (
	"errors"
	"io"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

const pipePollInterval = 10 * time.Millisecond

func newPipeEndpoint(handle syscall.Handle, overlapped bool) *pipeEndpoint {
	return &pipeEndpoint{handle: handle, overlapped: overlapped, closed: make(chan struct{})}
}

func (p *pipeEndpoint) Read(buffer []byte) (int, error) {
	if p.overlapped {
		return p.readOverlapped(buffer)
	}
	if len(buffer) == 0 {
		return 0, nil
	}
	for {
		if err := p.checkClosed(); err != nil {
			return 0, err
		}
		var read uint32
		p.mu.RLock()
		handle := p.handle
		if handle == 0 {
			p.mu.RUnlock()
			return 0, os.ErrClosed
		}
		ok, _, callErr := procReadFile.Call(
			uintptr(handle),
			uintptr(unsafe.Pointer(&buffer[0])),
			uintptr(len(buffer)),
			uintptr(unsafe.Pointer(&read)),
			0,
		)
		p.mu.RUnlock()
		runtime.KeepAlive(buffer)
		if ok != 0 && read != 0 {
			return int(read), nil
		}
		if ok != 0 {
			if err := p.pause(); err != nil {
				return 0, err
			}
			continue
		}
		err := winError(callErr)
		if err == syscall.Errno(errorBrokenPipe) || err == syscall.Errno(errorHandleEOF) {
			return 0, io.EOF
		}
		if isPipeWaitError(err) {
			if pauseErr := p.pause(); pauseErr != nil {
				return 0, pauseErr
			}
			continue
		}
		return 0, err
	}
}

func (p *pipeEndpoint) Write(buffer []byte) (int, error) {
	if p.overlapped {
		return p.writeOverlapped(buffer)
	}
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
		var written uint32
		p.mu.RLock()
		handle := p.handle
		if handle == 0 {
			p.mu.RUnlock()
			return 0, os.ErrClosed
		}
		ok, _, callErr := procWriteFile.Call(
			uintptr(handle),
			uintptr(unsafe.Pointer(&buffer[0])),
			uintptr(len(buffer)),
			uintptr(unsafe.Pointer(&written)),
			0,
		)
		p.mu.RUnlock()
		runtime.KeepAlive(buffer)
		if ok != 0 {
			if written == 0 {
				return 0, io.ErrShortWrite
			}
			return int(written), nil
		}
		err := winError(callErr)
		if err == syscall.Errno(errorBrokenPipe) || err == syscall.Errno(errorHandleEOF) {
			return 0, io.ErrClosedPipe
		}
		if isPipeWaitError(err) {
			if pauseErr := p.pause(); pauseErr != nil {
				return 0, pauseErr
			}
			continue
		}
		return 0, err
	}
}

func (p *pipeEndpoint) Close() error {
	var closeErr error
	p.closeOnce.Do(func() {
		close(p.closed)
		p.mu.Lock()
		handle := p.handle
		p.handle = 0
		if handle != 0 {
			_, _, _ = procCancelIoEx.Call(uintptr(handle), 0)
			closeErr = syscall.CloseHandle(handle)
		}
		p.mu.Unlock()
	})
	return closeErr
}

func (p *pipeEndpoint) setWriteDeadline(deadline time.Time) {
	p.mu.Lock()
	p.writeDeadline = deadline
	p.mu.Unlock()
}

func (p *pipeEndpoint) getWriteDeadline() time.Time {
	p.mu.RLock()
	deadline := p.writeDeadline
	p.mu.RUnlock()
	return deadline
}

func (p *pipeEndpoint) checkClosed() error {
	select {
	case <-p.closed:
		return os.ErrClosed
	default:
		return nil
	}
}

func (p *pipeEndpoint) pause() error {
	timer := time.NewTimer(pipePollInterval)
	defer timer.Stop()
	select {
	case <-p.closed:
		return os.ErrClosed
	case <-timer.C:
		return nil
	}
}

func isPipeWaitError(err error) bool {
	return errors.Is(err, syscall.Errno(errorNoData)) ||
		errors.Is(err, syscall.Errno(pipeListening)) ||
		errors.Is(err, syscall.Errno(errorPipeBusy))
}
