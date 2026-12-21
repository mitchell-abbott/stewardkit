package testutil

import (
	"math"
	"runtime"
	"testing"
	"time"
)

func TestLinearBudget(t *testing.T) {
	t.Parallel()

	const (
		halfMax    = time.Duration(math.MaxInt64/2) + time.Second
		twelfthMax = time.Duration(math.MaxInt64 / 12)
		over12th   = time.Duration(math.MaxInt64/12) + 1
		maxDur     = time.Duration(math.MaxInt64)
	)

	matrixCases := []struct {
		name           string
		in             time.Duration
		wantUnixNoRace time.Duration
		wantWinNoRace  time.Duration
		wantUnixRace   time.Duration
		wantWinRace    time.Duration
	}{
		{
			name:           "negative_clamps_to_floor",
			in:             -5 * time.Second,
			wantUnixNoRace: 2 * time.Second,
			wantWinNoRace:  10 * time.Second,
			wantUnixRace:   10 * time.Second,
			wantWinRace:    24 * time.Second,
		},
		{
			name:           "zero_clamps_to_floor",
			in:             0,
			wantUnixNoRace: 2 * time.Second,
			wantWinNoRace:  10 * time.Second,
			wantUnixRace:   10 * time.Second,
			wantWinRace:    24 * time.Second,
		},
		{
			name:           "sub_second_clamps_to_floor",
			in:             500 * time.Millisecond,
			wantUnixNoRace: 2 * time.Second,
			wantWinNoRace:  10 * time.Second,
			wantUnixRace:   10 * time.Second,
			wantWinRace:    24 * time.Second,
		},
		{
			name:           "two_seconds_hits_scaled_floor",
			in:             2 * time.Second,
			wantUnixNoRace: 2 * time.Second,
			wantWinNoRace:  10 * time.Second,
			wantUnixRace:   10 * time.Second,
			wantWinRace:    24 * time.Second,
		},
		{
			name:           "three_seconds_scales_by_mode",
			in:             3 * time.Second,
			wantUnixNoRace: 3 * time.Second,
			wantWinNoRace:  10 * time.Second,
			wantUnixRace:   12 * time.Second,
			wantWinRace:    36 * time.Second,
		},
		{
			name:           "fifteen_seconds_scales_for_windows_and_race",
			in:             15 * time.Second,
			wantUnixNoRace: 15 * time.Second,
			wantWinNoRace:  45 * time.Second,
			wantUnixRace:   60 * time.Second,
			wantWinRace:    180 * time.Second,
		},
		{
			name:           "exact_twelfth_max_does_not_overflow",
			in:             twelfthMax,
			wantUnixNoRace: twelfthMax,
			wantWinNoRace:  twelfthMax * 3,
			wantUnixRace:   twelfthMax * 4,
			wantWinRace:    twelfthMax * 12,
		},
		{
			name:           "over_twelfth_max_clamps_for_race_windows",
			in:             over12th,
			wantUnixNoRace: over12th,
			wantWinNoRace:  over12th * 3,
			wantUnixRace:   over12th * 4,
			wantWinRace:    maxDur,
		},
		{
			name:           "half_max_clamps_on_all_scaled_modes",
			in:             halfMax,
			wantUnixNoRace: halfMax,
			wantWinNoRace:  maxDur,
			wantUnixRace:   maxDur,
			wantWinRace:    maxDur,
		},
		{
			name:           "max_int64_clamps_cleanly",
			in:             maxDur,
			wantUnixNoRace: maxDur,
			wantWinNoRace:  maxDur,
			wantUnixRace:   maxDur,
			wantWinRace:    maxDur,
		},
	}

	for _, tc := range matrixCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			checks := []struct {
				label string
				race  bool
				goos  string
				want  time.Duration
			}{
				{"norace_linux", false, "linux", tc.wantUnixNoRace},
				{"norace_windows", false, "windows", tc.wantWinNoRace},
				{"race_linux", true, "linux", tc.wantUnixRace},
				{"race_windows", true, "windows", tc.wantWinRace},
			}
			for _, c := range checks {
				got := linearBudgetFor(tc.in, c.race, c.goos)
				if got != c.want {
					t.Errorf("%s: linearBudgetFor(%v, %v, %q) = %v, want %v", c.label, tc.in, c.race, c.goos, got, c.want)
				}
				if got <= 0 {
					t.Errorf("%s: linearBudgetFor(%v, %v, %q) returned non-positive %v", c.label, tc.in, c.race, c.goos, got)
				}
			}

			gotLive := LinearBudget(tc.in)
			wantLive := linearBudgetFor(tc.in, RaceEnabled, runtime.GOOS)
			if gotLive != wantLive {
				t.Errorf("LinearBudget(%v) [RaceEnabled=%v, GOOS=%q] = %v, want %v", tc.in, RaceEnabled, runtime.GOOS, gotLive, wantLive)
			}
		})
	}
}
