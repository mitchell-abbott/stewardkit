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

func assertRejectsFIFOWithoutBlocking(t *testing.T, label string, fn func() error) {
	t.Helper()

	done := make(chan error, 1)
	go func() {
		done <- fn()
	}()

	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegularFile) {
			t.Fatalf("%s(FIFO) err = %v, want ErrNotRegularFile", label, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s hung on FIFO instead of rejecting non-blocking", label)
	}
}

func assertRejectsFIFOInOpenRoot(t *testing.T, root, label string, fn func(*os.Root) error) {
	t.Helper()

	rootHandle, err := os.OpenRoot(root)
	if err != nil {
		t.Fatalf("os.OpenRoot: %v", err)
	}
	defer rootHandle.Close()

	assertRejectsFIFOWithoutBlocking(t, label, func() error {
		return fn(rootHandle)
	})
}

func TestReadRegularUTF8BoundedRejectsFIFOWithoutBlocking(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	fifoPath := filepath.Join(tmp, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}

	assertRejectsFIFOWithoutBlocking(t, "ReadRegularUTF8Bounded", func() error {
		_, err := ReadRegularUTF8Bounded(fifoPath, 1024)
		return err
	})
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
		assertRejectsFIFOWithoutBlocking(t, "OpenInRoot", func() error {
			f, err := OpenInRoot(root, "nested/pipe.fifo")
			if f != nil {
				_ = f.Close()
			}
			return err
		})
	})

	t.Run("ReadRegularUTF8InRoot", func(t *testing.T) {
		assertRejectsFIFOWithoutBlocking(t, "ReadRegularUTF8InRoot", func() error {
			_, err := ReadRegularUTF8InRoot(root, "nested/pipe.fifo", 1024)
			return err
		})
	})

	t.Run("OpenRegularInOpenRoot", func(t *testing.T) {
		assertRejectsFIFOInOpenRoot(t, root, "OpenRegularInOpenRoot", func(rootHandle *os.Root) error {
			f, _, err := OpenRegularInOpenRoot(rootHandle, "nested/pipe.fifo")
			if f != nil {
				_ = f.Close()
			}
			return err
		})
	})

	t.Run("ReadRegularUTF8InOpenRoot", func(t *testing.T) {
		assertRejectsFIFOInOpenRoot(t, root, "ReadRegularUTF8InOpenRoot", func(rootHandle *os.Root) error {
			_, err := ReadRegularUTF8InOpenRoot(rootHandle, "nested/pipe.fifo", "nested/pipe.fifo", 1024)
			return err
		})
	})
}
