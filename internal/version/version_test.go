package version

import "testing"

func TestFormatted(t *testing.T) {
	orig := Version
	t.Cleanup(func() { Version = orig })

	if got, want := Formatted(), "stewardkit "+orig; got != want {
		t.Fatalf("Formatted() = %q, want %q", got, want)
	}

	Version = "1.0.0"
	if got, want := Formatted(), "stewardkit 1.0.0"; got != want {
		t.Fatalf("Formatted() after override = %q, want %q", got, want)
	}
}
