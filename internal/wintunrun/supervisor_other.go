//go:build !windows

package wintunrun

import (
	"context"
	"errors"
)

var errWindowsOnly = errors.New("the Wintun supervisor is available only on Windows")

type Session struct {
	Done <-chan struct{}
}

func Start(context.Context, string, string, func(string)) (*Session, error) {
	return nil, errWindowsOnly
}

func Repair(context.Context, string, func(string)) error {
	return errWindowsOnly
}

func Worker([]string) (bool, error) { return false, nil }

func (*Session) Stop() error { return errWindowsOnly }

func (*Session) Err() error { return errWindowsOnly }
