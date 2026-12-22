package engine

import (
	"strings"
	"testing"

	"luminate/internal/store"
)

func TestLazyPreviewOnlyRunsWhenRetained(test *testing.T) {
	for _, scenario := range []struct {
		name        string
		storageMode RedactMode
		trafficMode RedactTrafficMode
		wantCalls   int
	}{
		{"readable", RedactNone, RedactTrafficNone, 1},
		{"masked", RedactMask, RedactTrafficNone, 0},
		{"hashed", RedactHash, RedactTrafficNone, 0},
		{"traffic_redacted", RedactNone, RedactTrafficRule, 0},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			storage, err := store.New(test.TempDir())
			if err != nil {
				test.Fatal(err)
			}
			test.Cleanup(func() { _ = storage.Close() })
			if err := storage.SeedBuiltinRules([]store.Rule{{Name: "secret", Pattern: "SENSITIVE", Action: "redact"}}); err != nil {
				test.Fatal(err)
			}
			detector := New(storage)
			detector.SetRedactMode(scenario.storageMode)
			detector.SetRedactTrafficMode(scenario.trafficMode)
			calls := 0
			result, err := detector.InspectWithOptions("SENSITIVE", "test", InspectOptions{
				PreviewFunc:      func() string { calls++; return "formatted SENSITIVE preview" },
				CaptureTruncated: true,
			})
			if err != nil || calls != scenario.wantCalls || len(result.Matches) != 1 {
				test.Fatalf("lazy preview changed inspection: calls=%d result=%+v err=%v", calls, result, err)
			}
			requests, err := storage.GetRequests(store.RequestFilter{})
			if err != nil || len(requests) != 1 || !requests[0].InspectionTruncated {
				test.Fatalf("inspection metadata lost: %+v, %v", requests, err)
			}
			if scenario.wantCalls == 1 && requests[0].DataPreview != "formatted SENSITIVE preview" {
				test.Fatal("readable preview was not retained")
			}
			if scenario.wantCalls == 0 && strings.Contains(requests[0].DataPreview, "SENSITIVE") {
				test.Fatal("plaintext preview stored under redaction policy")
			}
		})
	}
}
