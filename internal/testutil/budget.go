package testutil

import (
	"math"
	"runtime"
	"time"
)

const (
	minNonRaceLinearBudget    = 2 * time.Second
	minScaledLinearBudget     = 10 * time.Second
	raceLinearBudgetFactor    = 4
	windowsLinearBudgetFactor = 3
)

func linearBudgetFor(base time.Duration, raceEnabled bool, goos string) time.Duration {
	if base < minNonRaceLinearBudget {
		base = minNonRaceLinearBudget
	}
	factor := int64(1)
	if raceEnabled {
		factor *= raceLinearBudgetFactor
	}
	if goos == "windows" {
		factor *= windowsLinearBudgetFactor
	}
	if factor == 1 {
		return base
	}
	if base > time.Duration(math.MaxInt64/factor) {
		return time.Duration(math.MaxInt64)
	}
	scaled := base * time.Duration(factor)
	if scaled < minScaledLinearBudget {
		return minScaledLinearBudget
	}
	return scaled
}

// LinearBudget returns a race- and OS-aware wall-clock ceiling for linear-time
// and ReDoS regression tests. It enforces a 2s floor on non-race Unix runs,
// scales by 4x under -race and 3x on Windows (12x when both apply, with
// overflow clamping to math.MaxInt64), and enforces a 10s minimum floor
// whenever scaling applies.
func LinearBudget(base time.Duration) time.Duration {
	return linearBudgetFor(base, RaceEnabled, runtime.GOOS)
}
