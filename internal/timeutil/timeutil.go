// Package timeutil provides cross-platform IANA timezone validation and
// configured timestamp formatting matching StewardKit's [stewardkit.docs] contract.
package timeutil

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // Embed IANA timezone database for Windows and minimal containers.

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// ValidClockFormats lists the supported values for [stewardkit.docs].clock_format.
var ValidClockFormats = []string{"12h", "24h"}

var (
	locationCache     sync.Map // map[string]*time.Location (only valid IANA names cached)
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
		return nil, fmt.Errorf("not an IANA timezone: %q", prescreens.RedactSecretsInText(name))
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, `\`) || strings.Contains(name, "..") {
		return nil, fmt.Errorf("invalid IANA timezone: %q", prescreens.RedactSecretsInText(name))
	}
	if cached, ok := locationCache.Load(name); ok {
		return cached.(*time.Location), nil
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, err
	}
	actual, _ := locationCache.LoadOrStore(name, loc)
	return actual.(*time.Location), nil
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
		return fmt.Errorf("docs.timezone must be 'local' or a valid IANA timezone (got %q)", prescreens.RedactSecretsInText(tzName))
	}
	if tz == "local" {
		return nil
	}
	if _, err := loadStrictIANA(tz); err != nil {
		return fmt.Errorf("docs.timezone must be 'local' or a valid IANA timezone (got %q): %w", prescreens.RedactSecretsInText(tzName), err)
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

func resolveTimezoneWithLoc(tzName string) (string, *time.Location, error) {
	trimmed := strings.TrimSpace(tzName)
	if trimmed == "" {
		return "", nil, fmt.Errorf("docs.timezone must be 'local' or a valid IANA timezone (got %q)", prescreens.RedactSecretsInText(tzName))
	}
	if trimmed == "local" {
		detected := DetectLocalTimezone(os.Getenv("TZ"), "/etc/localtime")
		loc, err := loadStrictIANA(detected)
		if err != nil {
			return "", nil, err
		}
		return detected, loc, nil
	}
	loc, err := loadStrictIANA(trimmed)
	if err != nil {
		return "", nil, fmt.Errorf("docs.timezone must be 'local' or a valid IANA timezone (got %q): %w", prescreens.RedactSecretsInText(tzName), err)
	}
	return trimmed, loc, nil
}

// ResolveTimezone validates tzName and resolves "local" to a concrete IANA timezone name.
func ResolveTimezone(tzName string) (string, error) {
	resolved, _, err := resolveTimezoneWithLoc(tzName)
	return resolved, err
}

// FormatTimestamp formats t per [stewardkit.docs].timezone and clock_format ("12h" or "24h").
func FormatTimestamp(t time.Time, tzName, clockFormat string) (string, error) {
	if clockFormat != "12h" && clockFormat != "24h" {
		return "", fmt.Errorf("invalid clock_format %q: expected one of 12h, 24h", prescreens.RedactSecretsInText(clockFormat))
	}
	resolved, loc, err := resolveTimezoneWithLoc(tzName)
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
