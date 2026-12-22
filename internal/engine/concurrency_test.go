package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"luminate/internal/store"
)

func TestInspectionAdmissionCancellationAndPermitRelease(test *testing.T) {
	dir := test.TempDir()
	storage, err := store.New(dir)
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { _ = storage.Close() })
	detector := New(storage)
	detector.inspectionSlots = make(chan struct{}, 1)
	detector.inspectionSlots <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := detector.InspectWithOptions("safe", "test", InspectOptions{Context: ctx})
		done <- err
	}()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			test.Fatalf("canceled admission = %v", err)
		}
	case <-time.After(time.Second):
		test.Fatal("canceled admission did not return")
	}
	<-detector.inspectionSlots
	if _, err := detector.InspectWithOptions("safe", "test", InspectOptions{Context: ctx}); !errors.Is(err, context.Canceled) || len(detector.inspectionSlots) != 0 {
		test.Fatalf("canceled request leaked an available permit: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rules.json"), []byte("{"), 0600); err != nil {
		test.Fatal(err)
	}
	if _, err := detector.Inspect("safe", "test"); err == nil || len(detector.inspectionSlots) != 0 {
		test.Fatal("policy error leaked an inspection permit")
	}
}

func TestInspectionConcurrencyIsBounded(test *testing.T) {
	storage, err := store.New(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { _ = storage.Close() })
	detector := New(storage)
	detector.inspectionSlots = make(chan struct{}, 2)
	entered := make(chan struct{}, 8)
	release := make(chan struct{})
	results := make(chan error, 8)
	for worker := 0; worker < 8; worker++ {
		go func() {
			_, err := detector.InspectWithOptions("safe", "test", InspectOptions{PreviewFunc: func() string {
				entered <- struct{}{}
				<-release
				return "safe"
			}})
			results <- err
		}()
	}
	for admitted := 0; admitted < 2; admitted++ {
		select {
		case <-entered:
		case <-time.After(time.Second):
			close(release)
			test.Fatal("inspection did not start")
		}
	}
	select {
	case <-entered:
		close(release)
		test.Fatal("inspection concurrency limit exceeded")
	case <-time.After(10 * time.Millisecond):
	}
	close(release)
	for completed := 0; completed < 8; completed++ {
		if err := <-results; err != nil {
			test.Fatal(err)
		}
	}
	if len(detector.inspectionSlots) != 0 {
		test.Fatal("completed inspections leaked permits")
	}
}
