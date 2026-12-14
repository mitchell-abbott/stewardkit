package checks

import (
	"encoding/json"
	"testing"
)

func TestHasFailures(t *testing.T) {
	tests := []struct {
		name    string
		results []CheckResult
		want    bool
	}{
		{
			name:    "nil slice",
			results: nil,
			want:    false,
		},
		{
			name:    "empty slice",
			results: []CheckResult{},
			want:    false,
		},
		{
			name: "only pass",
			results: []CheckResult{
				{Name: "a", Status: StatusPass, Detail: "ok"},
			},
			want: false,
		},
		{
			name: "pass and warn",
			results: []CheckResult{
				{Name: "a", Status: StatusPass, Detail: "ok"},
				{Name: "b", Status: StatusWarn, Detail: "advisory"},
			},
			want: false,
		},
		{
			name: "contains fail",
			results: []CheckResult{
				{Name: "a", Status: StatusPass, Detail: "ok"},
				{Name: "b", Status: StatusWarn, Detail: "advisory"},
				{Name: "c", Status: StatusFail, Detail: "broken"},
			},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasFailures(tc.results); got != tc.want {
				t.Fatalf("HasFailures(%v) = %v, want %v", tc.results, got, tc.want)
			}
		})
	}
}

func TestCheckResultJSON(t *testing.T) {
	r := CheckResult{
		Name:   "secret_scan",
		Status: StatusPass,
		Detail: "0 potential secret(s) detected",
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	const want = `{"name":"secret_scan","status":"PASS","detail":"0 potential secret(s) detected"}`
	if string(raw) != want {
		t.Fatalf("json.Marshal = %s, want %s", raw, want)
	}

	var decoded CheckResult
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	if decoded != r {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", decoded, r)
	}
}
