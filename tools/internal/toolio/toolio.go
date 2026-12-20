// Package toolio provides shared JSON output and error emission helpers for
// pure-Go maintenance utilities under tools/.
package toolio

import (
	"encoding/json"
	"fmt"
	"io"
)

// WriteIndentedJSON encodes v as 2-space indented JSON without HTML escaping
// (including a trailing newline) to w.
func WriteIndentedJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// EmitError writes err as indented JSON (`{"ok": false, "error": ...}`) to
// stdout when asJSON is true (falling back to stderr if encoding or writing
// fails), or as `error: <msg>\n` to stderr otherwise. It always returns 1.
func EmitError(stdout, stderr io.Writer, asJSON bool, err error) int {
	if asJSON {
		if writeErr := WriteIndentedJSON(stdout, map[string]any{
			"ok":    false,
			"error": err.Error(),
		}); writeErr == nil {
			return 1
		}
	}
	fmt.Fprintf(stderr, "error: %s\n", err.Error())
	return 1
}
