package timeutil

import (
	"strings"
	"testing"
	"time"
)

func TestValidateTimezone(t *testing.T) {
	t.Parallel()

	valid := []string{
		"local",
		"UTC",
		"America/Chicago",
		"America/New_York",
		"Europe/London",
		"Asia/Tokyo",
	}
	for _, tz := range valid {
		if err := ValidateTimezone(tz); err != nil {
			t.Errorf("ValidateTimezone(%q) returned unexpected error: %v", tz, err)
		}
	}

	invalid := []string{
		"",
		"   ",
		"Local",
		"Mars/Olympus_Mons",
		"Not/A_Zone",
		"../UTC",
		"/UTC",
	}
	for _, tz := range invalid {
		if err := ValidateTimezone(tz); err == nil {
			t.Errorf("ValidateTimezone(%q) unexpectedly succeeded", tz)
		}
	}
}

func TestFormatTimestamp(t *testing.T) {
	t.Parallel()

	winterUTC := time.Date(2026, time.January, 5, 20, 5, 0, 0, time.UTC)   // 14:05 CST
	summerUTC := time.Date(2026, time.July, 15, 20, 5, 0, 0, time.UTC)     // 15:05 CDT
	midnightCST := time.Date(2026, time.January, 5, 6, 0, 0, 0, time.UTC)  // 00:00 CST
	noonCST := time.Date(2026, time.January, 5, 18, 0, 0, 0, time.UTC)     // 12:00 CST

	cases := []struct {
		name        string
		instant     time.Time
		tz          string
		clockFormat string
		want        string
	}{
		{
			name:        "America/Chicago winter CST 12h",
			instant:     winterUTC,
			tz:          "America/Chicago",
			clockFormat: "12h",
			want:        "Jan 5, 2026, 2:05 PM CST",
		},
		{
			name:        "America/Chicago winter CST 24h",
			instant:     winterUTC,
			tz:          "America/Chicago",
			clockFormat: "24h",
			want:        "Jan 5, 2026, 14:05 CST",
		},
		{
			name:        "America/Chicago summer CDT 12h",
			instant:     summerUTC,
			tz:          "America/Chicago",
			clockFormat: "12h",
			want:        "Jul 15, 2026, 3:05 PM CDT",
		},
		{
			name:        "America/Chicago summer CDT 24h",
			instant:     summerUTC,
			tz:          "America/Chicago",
			clockFormat: "24h",
			want:        "Jul 15, 2026, 15:05 CDT",
		},
		{
			name:        "America/Chicago midnight 12h",
			instant:     midnightCST,
			tz:          "America/Chicago",
			clockFormat: "12h",
			want:        "Jan 5, 2026, 12:00 AM CST",
		},
		{
			name:        "America/Chicago midnight 24h",
			instant:     midnightCST,
			tz:          "America/Chicago",
			clockFormat: "24h",
			want:        "Jan 5, 2026, 00:00 CST",
		},
		{
			name:        "America/Chicago noon 12h",
			instant:     noonCST,
			tz:          "America/Chicago",
			clockFormat: "12h",
			want:        "Jan 5, 2026, 12:00 PM CST",
		},
		{
			name:        "UTC 12h",
			instant:     winterUTC,
			tz:          "UTC",
			clockFormat: "12h",
			want:        "Jan 5, 2026, 8:05 PM UTC",
		},
		{
			name:        "UTC 24h",
			instant:     winterUTC,
			tz:          "UTC",
			clockFormat: "24h",
			want:        "Jan 5, 2026, 20:05 UTC",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := FormatTimestamp(tc.instant, tc.tz, tc.clockFormat)
			if err != nil {
				t.Fatalf("FormatTimestamp failed: %v", err)
			}
			if got != tc.want {
				t.Fatalf("FormatTimestamp() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFormatTimestampErrors(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.April, 1, 12, 0, 0, 0, time.UTC)

	if _, err := FormatTimestamp(now, "Invalid/Timezone", "12h"); err == nil {
		t.Fatal("expected error for invalid timezone")
	}
	if _, err := FormatTimestamp(now, "UTC", "military"); err == nil {
		t.Fatal("expected error for invalid clock_format")
	}
	if _, err := FormatTimestamp(now, "Local", "24h"); err == nil {
		t.Fatal("expected error for Go-only 'Local' timezone name")
	}
}

func TestDetectLocalTimezone(t *testing.T) {
	t.Parallel()

	if got := DetectLocalTimezone("America/Chicago", "/nonexistent/localtime"); got != "America/Chicago" {
		t.Fatalf("DetectLocalTimezone(TZ=America/Chicago) = %q, want America/Chicago", got)
	}
	if got := DetectLocalTimezone(":/usr/share/zoneinfo/America/Denver", "/nonexistent/localtime"); got != "America/Denver" {
		t.Fatalf("DetectLocalTimezone(zoneinfo path) = %q, want America/Denver", got)
	}
	if got := DetectLocalTimezone("Invalid/Zone", "/nonexistent/localtime"); got != "UTC" {
		t.Fatalf("DetectLocalTimezone(fallback) = %q, want UTC", got)
	}
}

func TestNowFormatted(t *testing.T) {
	t.Parallel()

	got, err := NowFormatted("UTC", "24h")
	if err != nil {
		t.Fatalf("NowFormatted(UTC, 24h) failed: %v", err)
	}
	if !strings.HasSuffix(got, " UTC") {
		t.Fatalf("NowFormatted(UTC, 24h) = %q, expected ' UTC' suffix", got)
	}
}
