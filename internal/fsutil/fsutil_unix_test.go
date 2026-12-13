//go:build !windows

package fsutil

import (
	"errors"
	"os"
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

func TestOpenInRootAndReadRegularUTF8InRootRejectFIFOWithoutBlocking(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	sub := filepath.Join(root, "nested")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(sub, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}

	t.Run("OpenInRoot", func(t *testing.T) {
		done := make(chan error, 1)
		go func() {
			f, err := OpenInRoot(root, "nested/pipe.fifo")
			if f != nil {
				_ = f.Close()
			}
			done <- err
		}()

		select {
		case err := <-done:
			if !errors.Is(err, ErrNotRegularFile) {
				t.Fatalf("OpenInRoot(FIFO) err = %v, want ErrNotRegularFile", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("OpenInRoot hung on FIFO instead of rejecting non-blocking")
		}
	})

	t.Run("ReadRegularUTF8InRoot", func(t *testing.T) {
		done := make(chan error, 1)
		go func() {
			_, err := ReadRegularUTF8InRoot(root, "nested/pipe.fifo", 1024)
			done <- err
		}()

		select {
		case err := <-done:
			if !errors.Is(err, ErrNotRegularFile) {
				t.Fatalf("ReadRegularUTF8InRoot(FIFO) err = %v, want ErrNotRegularFile", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("ReadRegularUTF8InRoot hung on FIFO instead of rejecting non-blocking")
		}
	})
}
