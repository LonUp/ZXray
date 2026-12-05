package tunstate

import (
	"errors"
	"os"
	"testing"
)

// Run only in a clean disposable Windows user environment: the real machine
// store belongs to the bundled elevated supervisor, not to the test suite.
func TestProtectedStoreOnDisposableWindows(t *testing.T) {
	if os.Getenv("ZXRAY_TEST_DISPOSABLE_STORE") != "1" {
		t.Skip("requires an elevated disposable Windows environment")
	}
	s, err := Acquire()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	if next, err := Acquire(); err == nil {
		_ = next.Close()
		t.Fatal("second supervisor acquired the machine-wide lock")
	}
	if err := s.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := Acquire()
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(second.Cleanup(), second.Close()); err != nil {
		t.Fatal(err)
	}
}
