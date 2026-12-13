//go:build !windows

package fsutil

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestReadRegularUTF8BoundedRejectsFIFOWithoutBlocking(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	fifoPath := filepath.Join(tmp, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := ReadRegularUTF8Bounded(fifoPath, 1024)
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegularFile) {
			t.Fatalf("ReadRegularUTF8Bounded(FIFO) err = %v, want ErrNotRegularFile", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadRegularUTF8Bounded hung on FIFO instead of opening non-blocking")
	}
}
