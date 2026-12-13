// Package timeutil provides cross-platform IANA timezone validation and
// configured timestamp formatting matching StewardKit's [stewardkit.docs] contract.
package timeutil

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	_ "time/tzdata" // Embed IANA timezone database for Windows and minimal containers.

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

// ValidClockFormats lists the supported values for [stewardkit.docs].clock_format.
var ValidClockFormats = []string{"12h", "24h"}

var (
	zoneinfoSegmentRE = regexp.MustCompile(`/zoneinfo(?:\.[^/]+)?/(.+)$`)
	monthAbbr         = [...]string{
		"",
		"Jan",
		"Feb",
		"Mar",
		"Apr",
		"May",
		"Jun",
		"Jul",
		"Aug",
		"Sep",
		"Oct",
		"Nov",
		"Dec",
	}
)

func loadStrictIANA(name string) (*time.Location, error) {
	if name == "" || name == "Local" {
		return nil, fmt.Errorf("not an IANA timezone: %q", name)
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, `\`) || strings.Contains(name, "..") {
		return nil, fmt.Errorf("invalid IANA timezone: %q", name)
	}
	return time.LoadLocation(name)
}

func tryIANAZone(candidate string) (string, bool) {
	cleaned := strings.TrimSpace(candidate)
	if cleaned == "" {
		return "", false
	}
	if strings.HasPrefix(cleaned, ":") {
		cleaned = strings.TrimSpace(cleaned[1:])
	}
	slashed := strings.ReplaceAll(cleaned, `\`, "/")
	if m := zoneinfoSegmentRE.FindStringSubmatch(slashed); len(m) == 2 {
		cleaned = strings.TrimSpace(m[1])
	}
	if cleaned == "" {
		return "", false
	}
	if _, err := loadStrictIANA(cleaned); err != nil {
		return "", false
	}
	return cleaned, true
}

// ValidateTimezone verifies that tzName is either "local" or a valid IANA timezone name.
func ValidateTimezone(tzName string) error {
	tz := strings.TrimSpace(tzName)
	if tz == "" {
		return fmt.Errorf("docs.timezone must be 'local' or a valid IANA timezone (got %q)", tzName)
	}
	if tz == "local" {
		return nil
	}
	if _, err := loadStrictIANA(tz); err != nil {
		return fmt.Errorf("docs.timezone must be 'local' or a valid IANA timezone (got %q): %w", tzName, err)
	}
	return nil
}

// DetectLocalTimezone detects the host's IANA timezone from tzEnv or localtimePath
// (defaulting to /etc/localtime), falling back to "UTC".
func DetectLocalTimezone(tzEnv, localtimePath string) string {
	if tzEnv != "" {
		if detected, ok := tryIANAZone(tzEnv); ok {
			return detected
		}
	}
	ltPath := localtimePath
	if ltPath == "" {
		ltPath = "/etc/localtime"
	}
	if _, err := os.Lstat(ltPath); err == nil {
		if resolved, err := fsutil.ResolvePathStrictCycles(ltPath); err == nil {
			slashed := filepath.ToSlash(resolved)
			if m := zoneinfoSegmentRE.FindStringSubmatch(slashed); len(m) == 2 {
				if detected, ok := tryIANAZone(m[1]); ok {
					return detected
				}
			}
		}
	}
	return "UTC"
}

// ResolveTimezone validates tzName and resolves "local" to a concrete IANA timezone name.
func ResolveTimezone(tzName string) (string, error) {
	if err := ValidateTimezone(tzName); err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(tzName)
	if trimmed == "local" {
		return DetectLocalTimezone(os.Getenv("TZ"), "/etc/localtime"), nil
	}
	return trimmed, nil
}

// FormatTimestamp formats t per [stewardkit.docs].timezone and clock_format ("12h" or "24h").
func FormatTimestamp(t time.Time, tzName, clockFormat string) (string, error) {
	if clockFormat != "12h" && clockFormat != "24h" {
		return "", fmt.Errorf("invalid clock_format %q: expected one of 12h, 24h", clockFormat)
	}
	resolved, err := ResolveTimezone(tzName)
	if err != nil {
		return "", err
	}
	loc, err := loadStrictIANA(resolved)
	if err != nil {
		return "", err
	}

	dt := t.In(loc)
	mon := monthAbbr[dt.Month()]
	tzLabel, _ := dt.Zone()
	if tzLabel == "" {
		tzLabel = resolved
	}
	if tzLabel == "" {
		tzLabel = "UTC"
	}

	if clockFormat == "12h" {
		hour12 := dt.Hour() % 12
		if hour12 == 0 {
			hour12 = 12
		}
		ampm := "AM"
		if dt.Hour() >= 12 {
			ampm = "PM"
		}
		return fmt.Sprintf("%s %d, %d, %d:%02d %s %s", mon, dt.Day(), dt.Year(), hour12, dt.Minute(), ampm, tzLabel), nil
	}
	return fmt.Sprintf("%s %d, %d, %02d:%02d %s", mon, dt.Day(), dt.Year(), dt.Hour(), dt.Minute(), tzLabel), nil
}

// NowFormatted formats the current UTC instant per tzName and clockFormat.
func NowFormatted(tzName, clockFormat string) (string, error) {
	return FormatTimestamp(time.Now().UTC(), tzName, clockFormat)
}
