//go:build windows

package wintunrun

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const (
	workerExitTimeout = 20 * time.Second
	stopWaitTimeout   = 20 * time.Second
)

var errStopTimeout = errors.New("TUN worker did not confirm teardown before timeout")

type Session struct {
	Done <-chan struct{}

	pipe         *pipeEndpoint
	process      syscall.Handle
	processDone  <-chan struct{}
	log          func(string)
	done         chan struct{}
	stopOnce     sync.Once
	mu           sync.Mutex
	err          error
	stopWriteErr error
}

// Start requests explicit per-session administrator approval. Only the
// private pipe name and GUI PID cross the ShellExecute command line; the URI
// is sent in one bounded authenticated IPC frame.
func Start(ctx context.Context, exe, uri string, log func(string)) (*Session, error) {
	if ctx == nil {
		return nil, errors.New("TUN startup requires a context")
	}
	if err := validateGUIExecutable(exe); err != nil {
		return nil, err
	}
	if err := checkPortableAssets(exe); err != nil {
		return nil, err
	}
	if len(uri) == 0 || len(uri) > maxFrameBody {
		return nil, errInvalidFrame
	}
	pipe, process, processDone, err := launchWorker(ctx, exe)
	if err != nil {
		return nil, err
	}
	cancelIO := context.AfterFunc(ctx, func() { closePipe(pipe) })
	defer cancelIO()
	if err := writeFrame(pipe, ipcFrame{kind: frameRequest, op: opStart, body: []byte(uri)}); err != nil {
		closePipe(pipe)
		waitAndCloseProcess(process, processDone, workerExitTimeout)
		return nil, fmt.Errorf("send TUN startup request: %w", err)
	}
	response, err := awaitResponse(ctx, pipe, processDone, opStart, log)
	if err != nil {
		closePipe(pipe)
		waitAndCloseProcess(process, processDone, workerExitTimeout)
		return nil, err
	}
	if response.status != statusOK {
		closePipe(pipe)
		waitAndCloseProcess(process, processDone, workerExitTimeout)
		return nil, responseError(response.status)
	}
	cancelIO()
	if err := ctx.Err(); err != nil {
		closePipe(pipe)
		waitAndCloseProcess(process, processDone, workerExitTimeout)
		return nil, err
	}
	done := make(chan struct{})
	s := &Session{
		Done:        done,
		pipe:        pipe,
		process:     process,
		processDone: processDone,
		log:         log,
		done:        done,
	}
	go s.supervise()
	return s, nil
}

// Repair runs the privileged recovery path without accepting a profile or
// starting Xray.
func Repair(ctx context.Context, exe string, log func(string)) error {
	if ctx == nil {
		return errors.New("TUN recovery requires a context")
	}
	if err := validateGUIExecutable(exe); err != nil {
		return err
	}
	pipe, process, processDone, err := launchWorker(ctx, exe)
	if err != nil {
		return err
	}
	cancelIO := context.AfterFunc(ctx, func() { closePipe(pipe) })
	defer cancelIO()
	if err := writeFrame(pipe, ipcFrame{kind: frameRequest, op: opRepair}); err != nil {
		closePipe(pipe)
		waitAndCloseProcess(process, processDone, workerExitTimeout)
		return fmt.Errorf("send TUN recovery request: %w", err)
	}
	response, err := awaitResponse(ctx, pipe, processDone, opRepair, log)
	cancelIO()
	closePipe(pipe)
	if err != nil {
		waitAndCloseProcess(process, processDone, workerExitTimeout)
		return err
	}
	if !waitAndCloseProcess(process, processDone, workerExitTimeout) {
		return errors.New("TUN recovery worker did not exit after restoring state")
	}
	return responseError(response.status)
}

func checkPortableAssets(exe string) error {
	for _, name := range []string{"xray.exe", "wintun.dll"} {
		path := filepath.Join(filepath.Dir(exe), name)
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("required portable asset %s is unavailable: %w", name, err)
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return fmt.Errorf("required portable asset %s is not a regular file", name)
		}
	}
	return nil
}

func launchWorker(ctx context.Context, exe string) (*pipeEndpoint, syscall.Handle, <-chan struct{}, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, nil, err
	}
	name, err := privatePipeName()
	if err != nil {
		return nil, 0, nil, err
	}
	pipe, serverHandle, err := createServerPipe(name)
	if err != nil {
		return nil, 0, nil, err
	}
	abandoned := make(chan struct{})
	launchResult := make(chan struct {
		handle syscall.Handle
		err    error
	})
	go func() {
		handle, launchErr := launchElevated(exe, name, currentPID())
		select {
		case launchResult <- struct {
			handle syscall.Handle
			err    error
		}{handle, launchErr}:
		case <-abandoned:
			if handle != 0 {
				_ = syscall.CloseHandle(handle)
			}
		}
	}()

	var process syscall.Handle
	select {
	case launched := <-launchResult:
		if launched.err != nil {
			closePipe(pipe)
			close(abandoned)
			return nil, 0, nil, launched.err
		}
		process = launched.handle
	case <-ctx.Done():
		closePipe(pipe)
		close(abandoned)
		return nil, 0, nil, ctx.Err()
	}
	processDone := watchProcess(process)
	pid, err := processID(process)
	if err != nil {
		closePipe(pipe)
		waitAndCloseProcess(process, processDone, workerExitTimeout)
		close(abandoned)
		return nil, 0, nil, err
	}
	if err := connectServerPipe(ctx, serverHandle, processDone); err != nil {
		closePipe(pipe)
		waitAndCloseProcess(process, processDone, workerExitTimeout)
		close(abandoned)
		return nil, 0, nil, err
	}
	clientPID, err := serverPeerPID(serverHandle)
	if err != nil || clientPID != pid {
		closePipe(pipe)
		waitAndCloseProcess(process, processDone, workerExitTimeout)
		close(abandoned)
		if err != nil {
			return nil, 0, nil, err
		}
		return nil, 0, nil, errors.New("private TUN pipe client did not match the elevated process")
	}
	close(abandoned)
	return pipe, process, processDone, nil
}

func awaitResponse(ctx context.Context, pipe *pipeEndpoint, processDone <-chan struct{}, expectedOp byte, log func(string)) (ipcFrame, error) {
	type result struct {
		frame ipcFrame
		err   error
	}
	resultCh := make(chan result, 1)
	go func() {
		for {
			f, err := readFrame(pipe)
			if err != nil {
				resultCh <- result{err: err}
				return
			}
			if f.kind == frameLog {
				if message, ok := logMessage(f.body[0]); ok && log != nil {
					log(message)
				}
				continue
			}
			if f.kind != frameResponse || f.op != expectedOp {
				resultCh <- result{err: errInvalidFrame}
				return
			}
			resultCh <- result{frame: f}
			return
		}
	}()
	select {
	case result := <-resultCh:
		if result.err != nil {
			return ipcFrame{}, fmt.Errorf("receive TUN worker response: %w", result.err)
		}
		return result.frame, nil
	case <-ctx.Done():
		return ipcFrame{}, ctx.Err()
	case <-processDone:
		timer := time.NewTimer(250 * time.Millisecond)
		defer timer.Stop()
		select {
		case result := <-resultCh:
			if result.err != nil {
				return ipcFrame{}, fmt.Errorf("receive TUN worker response: %w", result.err)
			}
			return result.frame, nil
		case <-timer.C:
			return ipcFrame{}, errors.New("elevated TUN worker exited without a response")
		case <-ctx.Done():
			return ipcFrame{}, ctx.Err()
		}
	}
}

func responseError(status uint16) error {
	switch status {
	case statusOK:
		return nil
	case statusInvalidRequest:
		return errors.New("the TUN worker rejected the VLESS profile")
	case statusRecoveryFailed:
		return errors.New("وضعیت محافظت‌شدهٔ شبکه برای TUN آماده یا بازیابی نشد")
	case statusAssetsInvalid:
		return errors.New("the pinned Xray or Wintun asset could not be verified")
	case statusEngineFailed:
		return errors.New("Xray TUN could not start or stopped unexpectedly")
	default:
		return errors.New("the TUN worker could not complete the request")
	}
}

func (s *Session) Stop() error {
	if s == nil {
		return nil
	}
	deadline := time.Now().Add(stopWaitTimeout)
	s.stopOnce.Do(func() {
		s.pipe.setWriteDeadline(deadline)
		err := writeFrame(s.pipe, ipcFrame{kind: frameRequest, op: opStop})
		s.pipe.setWriteDeadline(time.Time{})
		if err != nil {
			s.mu.Lock()
			s.stopWriteErr = err
			s.mu.Unlock()
			closePipe(s.pipe)
		}
	})
	remaining := time.Until(deadline)
	if remaining <= 0 {
		closePipe(s.pipe)
		return errors.Join(errStopTimeout, s.Err())
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-s.done:
		return s.Err()
	case <-timer.C:
		closePipe(s.pipe)
		return errors.Join(errStopTimeout, s.Err())
	}
}

// Err is intended to be read after Done closes.
func (s *Session) Err() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return errors.Join(s.err, s.stopWriteErr)
}

func (s *Session) supervise() {
	resultCh := make(chan struct {
		frame ipcFrame
		err   error
	}, 1)
	go func() {
		for {
			f, err := readFrame(s.pipe)
			if err != nil {
				resultCh <- struct {
					frame ipcFrame
					err   error
				}{err: err}
				return
			}
			if f.kind == frameLog {
				if message, ok := logMessage(f.body[0]); ok && s.log != nil {
					s.log(message)
				}
				continue
			}
			if f.kind != frameResponse || f.op != opStop {
				resultCh <- struct {
					frame ipcFrame
					err   error
				}{err: errInvalidFrame}
				return
			}
			resultCh <- struct {
				frame ipcFrame
				err   error
			}{frame: f}
			return
		}
	}()

	var result struct {
		frame ipcFrame
		err   error
	}
	select {
	case result = <-resultCh:
	case <-s.processDone:
		select {
		case result = <-resultCh:
		case <-time.After(250 * time.Millisecond):
			result.err = errors.New("TUN worker exited without confirming teardown")
		}
	}
	if result.err != nil {
		if !errors.Is(result.err, os.ErrClosed) {
			result.err = fmt.Errorf("TUN worker connection ended before teardown confirmation: %w", result.err)
		}
	} else if statusErr := responseError(result.frame.status); statusErr != nil {
		result.err = statusErr
	}
	<-s.processDone
	closePipe(s.pipe)
	_ = syscall.CloseHandle(s.process)
	s.mu.Lock()
	s.err = result.err
	s.mu.Unlock()
	close(s.done)
}

func closePipe(pipe *pipeEndpoint) {
	if pipe != nil {
		_ = pipe.Close()
	}
}
func waitAndCloseProcess(process syscall.Handle, processDone <-chan struct{}, timeout time.Duration) bool {
	if process == 0 {
		return true
	}
	if waitProcess(processDone, timeout) {
		_ = syscall.CloseHandle(process)
		return true
	}
	closeHandleAfterExit(process, processDone)
	return false
}

func closeHandleAfterExit(process syscall.Handle, processDone <-chan struct{}) {
	go func() {
		<-processDone
		_ = syscall.CloseHandle(process)
	}()
}
