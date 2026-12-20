package testutil

import (
	"math"
	"testing"
	"time"
)

func TestLinearBudget(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		in         time.Duration
		wantNoRace time.Duration
		wantRace   time.Duration
	}{
		{
			name:       "negative_clamps_to_floor",
			in:         -5 * time.Second,
			wantNoRace: 2 * time.Second,
			wantRace:   10 * time.Second,
		},
		{
			name:       "zero_clamps_to_floor",
			in:         0,
			wantNoRace: 2 * time.Second,
			wantRace:   10 * time.Second,
		},
		{
			name:       "sub_second_clamps_to_floor",
			in:         50 * time.Millisecond,
			wantNoRace: 2 * time.Second,
			wantRace:   10 * time.Second,
		},
		{
			name:       "two_seconds_hits_race_floor",
			in:         2 * time.Second,
			wantNoRace: 2 * time.Second,
			wantRace:   10 * time.Second,
		},
		{
			name:       "three_seconds_scales_4x_under_race",
			in:         3 * time.Second,
			wantNoRace: 3 * time.Second,
			wantRace:   12 * time.Second,
		},
		{
			name:       "ten_seconds_scales_4x_under_race",
			in:         10 * time.Second,
			wantNoRace: 10 * time.Second,
			wantRace:   40 * time.Second,
		},
		{
			name:       "overflow_guard_clamps_to_max_int64",
			in:         time.Duration(math.MaxInt64/2) + time.Second,
			wantNoRace: time.Duration(math.MaxInt64/2) + time.Second,
			wantRace:   time.Duration(math.MaxInt64),
		},
		{
			name:       "max_int64_clamps_cleanly",
			in:         time.Duration(math.MaxInt64),
			wantNoRace: time.Duration(math.MaxInt64),
			wantRace:   time.Duration(math.MaxInt64),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := LinearBudget(tc.in)
			want := tc.wantNoRace
			if RaceEnabled {
				want = tc.wantRace
			}
			if got != want {
				t.Errorf("LinearBudget(%v) [RaceEnabled=%v] = %v, want %v", tc.in, RaceEnabled, got, want)
			}
			if got <= 0 {
				t.Errorf("LinearBudget(%v) returned non-positive duration %v", tc.in, got)
			}
		})
	}
}
