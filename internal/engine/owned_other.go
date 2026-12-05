//go:build !windows

package engine

import (
	"os/exec"
	"sync"
)

func startOwned(cmd *exec.Cmd, _ bool) (ownedProcess, error) {
	if err := cmd.Start(); err != nil {
		return ownedProcess{}, err
	}
	return ownedProcess{kill: sync.OnceFunc(func() { _ = cmd.Process.Kill() })}, nil
}
