package toolio

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type failingWriter struct {
	err error
}

func (f failingWriter) Write(_ []byte) (int, error) {
	return 0, f.err
}

func TestToolIOWriteIndentedJSONAndEmitError(t *testing.T) {
	t.Run("WriteIndentedJSONNoHTMLEscapeAndIndent", func(t *testing.T) {
		var buf bytes.Buffer
		payload := map[string]any{
			"ok":   true,
			"expr": "<a & b>",
		}
		if err := WriteIndentedJSON(&buf, payload); err != nil {
			t.Fatalf("WriteIndentedJSON failed: %v", err)
		}
		out := buf.String()
		want := "{\n  \"expr\": \"<a & b>\",\n  \"ok\": true\n}\n"
		if out != want {
			t.Fatalf("WriteIndentedJSON output = %q, want %q", out, want)
		}
		for _, escaped := range []string{`\u003c`, `\u003e`, `\u0026`} {
			if strings.Contains(out, escaped) {
				t.Errorf("WriteIndentedJSON unexpectedly HTML-escaped output (%s in %q)", escaped, out)
			}
		}
	})

	t.Run("EmitErrorJSONMode", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		rc := EmitError(&stdout, &stderr, true, errors.New("bad <input> & drift"))
		if rc != 1 {
			t.Fatalf("EmitError JSON rc = %d, want 1", rc)
		}
		if stderr.Len() != 0 {
			t.Fatalf("expected empty stderr on JSON success, got %q", stderr.String())
		}
		if !strings.Contains(stdout.String(), `"bad <input> & drift"`) {
			t.Errorf("expected unescaped error text in JSON output, got %q", stdout.String())
		}
		var decoded map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
			t.Fatalf("unmarshal EmitError JSON: %v", err)
		}
		if decoded["ok"] != false || decoded["error"] != "bad <input> & drift" {
			t.Fatalf("unexpected decoded JSON: %#v", decoded)
		}
	})

	t.Run("EmitErrorJSONWriteFailureFallsBackToStderr", func(t *testing.T) {
		var stderr bytes.Buffer
		rc := EmitError(failingWriter{err: errors.New("broken pipe")}, &stderr, true, errors.New("underlying failure"))
		if rc != 1 {
			t.Fatalf("EmitError JSON fallback rc = %d, want 1", rc)
		}
		want := "error: underlying failure\n"
		if stderr.String() != want {
			t.Fatalf("EmitError fallback stderr = %q, want %q", stderr.String(), want)
		}
	})

	t.Run("EmitErrorTextMode", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		rc := EmitError(&stdout, &stderr, false, errors.New("something failed"))
		if rc != 1 {
			t.Fatalf("EmitError text rc = %d, want 1", rc)
		}
		if stdout.Len() != 0 {
			t.Fatalf("expected empty stdout in text mode, got %q", stdout.String())
		}
		want := "error: something failed\n"
		if stderr.String() != want {
			t.Fatalf("EmitError text stderr = %q, want %q", stderr.String(), want)
		}
	})
}
