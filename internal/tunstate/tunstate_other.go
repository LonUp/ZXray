//go:build !windows

package tunstate

// Store is an unavailable placeholder on platforms without the Windows
// machine-wide network APIs; callers receive ErrUnsupported from Acquire.
type Store struct{}

func Acquire() (*Store, error) { return nil, ErrUnsupported }

func (*Store) Prepare() (Run, error) { return Run{}, ErrUnsupported }

func (*Store) Cleanup() error { return ErrUnsupported }

func (*Store) Close() error { return nil }
