package engine

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestTUNConsoleStop launches a real Windows process in the same kind of
// console group as Xray, without a driver or administrator privileges.
func TestTUNConsoleStop(t *testing.T) {
	for i, arg := range os.Args {
		if arg == "--zxray-console-child" && i+1 < len(os.Args) {
			expectedTemp := filepath.Join(filepath.Dir(os.Args[i+1]), "temp")
			if !strings.EqualFold(filepath.Clean(os.TempDir()), expectedTemp) {
				t.Fatalf("driver scratch path is %q, want %q", os.TempDir(), expectedTemp)
			}
			interrupt := make(chan os.Signal, 1)
			signal.Notify(interrupt, os.Interrupt)
			defer signal.Stop(interrupt)
			fmt.Println("ZXray console fixture ready")
			select {
			case <-interrupt:
				if err := os.WriteFile(os.Args[i+1], []byte("terminated by console interrupt"), 0o600); err != nil {
					t.Fatal(err)
				}
			case <-time.After(12 * time.Second):
				t.Fatal("Did not receive the console interrupt")
			}
			return
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "temp"), 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "cleanup.txt")
	cmd := exec.Command(exe, "-test.run=^TestTUNConsoleStop$", "-test.timeout=20s", "--", "--zxray-console-child", marker)
	cmd.Dir = dir
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	child, err := startOwned(cmd, true)
	if err != nil {
		t.Fatal(err)
	}
	defer child.kill()
	ready := make(chan bool, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s := bufio.NewScanner(out)
		ready <- s.Scan() && s.Text() == "ZXray console fixture ready"
		for s.Scan() {
		}
		_ = cmd.Wait()
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("console fixture exited before installing its signal handler")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("console fixture startup timed out")
	}
	gracefulStop(done, child, func(msg string) { t.Log(msg) })()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("console fixture still running after stop")
	}
	data, err := os.ReadFile(marker)
	if err != nil || string(data) != "terminated by console interrupt" {
		t.Fatalf("TUN child was not allowed to perform graceful cleanup: %v", err)
	}
}
