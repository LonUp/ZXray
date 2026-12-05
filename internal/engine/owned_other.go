//go:build !windows

package engine

import (
	"os/exec"
	"sync"
)

func startOwned(cmd *exec.Cmd) (func(), error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return sync.OnceFunc(func() { _ = cmd.Process.Kill() }), nil
}
