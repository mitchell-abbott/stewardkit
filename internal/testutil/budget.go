package testutil

import (
	"math"
	"time"
)

const (
	minNonRaceLinearBudget = 2 * time.Second
	minRaceLinearBudget    = 10 * time.Second
	raceLinearBudgetFactor = 4
)

// LinearBudget returns a race-aware wall-clock ceiling for linear-time and
// ReDoS regression tests. It enforces a 2s floor in non-race runs, and under
// -race scales base by 4x (with overflow clamping) with a 10s minimum floor.
func LinearBudget(base time.Duration) time.Duration {
	if base < minNonRaceLinearBudget {
		base = minNonRaceLinearBudget
	}
	if !RaceEnabled {
		return base
	}
	if base > time.Duration(math.MaxInt64/raceLinearBudgetFactor) {
		return time.Duration(math.MaxInt64)
	}
	scaled := base * raceLinearBudgetFactor
	if scaled < minRaceLinearBudget {
		return minRaceLinearBudget
	}
	return scaled
}
