//go:build !windows

package scaffoldci

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

func TestScaffoldCIRejectsPOSIXFIFOWithoutBlocking(t *testing.T) {
	tmp := t.TempDir()
	cfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(tmp, "fifo_repo")
	mustWriteProjectConfig(t, repo, cfg)

	fifoPath := filepath.Join(repo, CIWorkflowRel)
	if err := os.MkdirAll(filepath.Dir(fifoPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}

	// Direct bounded reader rejects FIFO immediately without blocking
	if _, _, err := readRegularBytesInRoot(repo, CIWorkflowRel, MaxWorkflowReadBytes); !errors.Is(err, fsutil.ErrNotRegularFile) {
		t.Fatalf("expected ErrNotRegularFile on FIFO, got %v", err)
	}

	// ScaffoldCI rejects FIFO fail-closed
	var scErr *ScaffoldCIError
	if _, err := ScaffoldCI(context.Background(), repo, Options{Force: true}); !errors.As(err, &scErr) || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("expected ScaffoldCIError(not a regular file) on FIFO, got %v", err)
	}
}
