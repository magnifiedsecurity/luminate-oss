package store

import (
	"errors"
	"os"
	"testing"
	"time"
)

func awaitStoreCondition(test *testing.T, condition func() bool) {
	test.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			test.Fatal("timed out waiting for store condition")
		}
		time.Sleep(time.Millisecond)
	}
}

func queuedWrites(test *testing.T, storage *Store, count int) <-chan error {
	test.Helper()
	storage.mu.Lock()
	defer storage.mu.Unlock()
	results := make(chan error, count)
	for index := 0; index < count; index++ {
		go func() {
			results <- storage.AddFindingsAndRequest([]Finding{{RuleName: "test"}}, Request{FindingCount: 1})
		}()
	}
	awaitStoreCondition(test, func() bool { return storage.TrafficStats().PendingInspections == count })
	return results
}

func TestConcurrentTrafficUsesDurableBatches(test *testing.T) {
	storage, err := New(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	const inspections = 96
	results := queuedWrites(test, storage, inspections)
	for index := 0; index < inspections; index++ {
		if err := <-results; err != nil {
			test.Fatal(err)
		}
	}
	stats := storage.TrafficStats()
	if stats.CommittedInspections != inspections || stats.CommitBatches >= inspections/2 || stats.PendingInspections != 0 || stats.PendingBytes != 0 {
		test.Fatalf("unexpected batching: %+v", stats)
	}
	findings, requests, err := LoadTraffic(storage.dir)
	if err != nil || len(findings) != inspections || len(requests) != inspections {
		test.Fatalf("acknowledged inspections missing: %d, %d, %v", len(findings), len(requests), err)
	}
	for index, request := range requests {
		if request.Sequence != uint64(inspections-index) || findings[index].RequestID != request.ID {
			test.Fatalf("ordering or linkage lost: %+v", request)
		}
	}
}

func TestTrafficAcknowledgementAndCloseWaitForSync(test *testing.T) {
	storage, err := New(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	storage.syncTraffic = func(file *os.File) error {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return file.Sync()
	}
	results := queuedWrites(test, storage, 8)
	<-entered
	select {
	case err := <-results:
		test.Fatalf("acknowledged before durable sync: %v", err)
	default:
	}
	if err := storage.ClearTraffic(); err == nil {
		test.Fatal("cleared traffic while writes were pending")
	}
	closed := make(chan error, 1)
	go func() { closed <- storage.Close() }()
	awaitStoreCondition(test, func() bool {
		storage.queueMu.Lock()
		defer storage.queueMu.Unlock()
		return storage.closed
	})
	if err := storage.AddFindingsAndRequest(nil, Request{}); !errors.Is(err, ErrStoreClosed) {
		test.Fatalf("write after close = %v", err)
	}
	select {
	case err := <-closed:
		test.Fatalf("Close returned before accepted writes finished: %v", err)
	default:
	}
	close(release)
	for index := 0; index < 8; index++ {
		if err := <-results; err != nil {
			test.Fatal(err)
		}
	}
	if err := <-closed; err != nil {
		test.Fatal(err)
	}
	if err := storage.Close(); err != nil {
		test.Fatal(err)
	}
}

func TestBatchSyncFailureRollsBackAllAffectedWrites(test *testing.T) {
	storage, err := New(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	if err := storage.AddFindingsAndRequest(nil, Request{Source: "committed"}); err != nil {
		test.Fatal(err)
	}
	syncErr := errors.New("injected sync failure")
	storage.syncTraffic = func(file *os.File) error { return syncErr }
	results := queuedWrites(test, storage, 64)
	for index := 0; index < 64; index++ {
		if err := <-results; !errors.Is(err, syncErr) {
			test.Fatalf("failed sync acknowledged as success: %v", err)
		}
	}
	_, requests, err := LoadTraffic(storage.dir)
	if err != nil || len(requests) != 1 || requests[0].Source != "committed" || len(storage.entries) != 1 {
		test.Fatalf("failed batch changed durable or in-memory history: %v, %v", requests, err)
	}
	storage.syncTraffic = nil
	if err := storage.AddFindingsAndRequest(nil, Request{Source: "recovered"}); err != nil {
		test.Fatal(err)
	}
}

func TestTrafficQueueAdmissionIsBounded(test *testing.T) {
	storage, err := New(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	storage.mu.Lock()
	results := make(chan error, maxPendingTraffic)
	for index := 0; index < maxPendingTraffic; index++ {
		go func() { results <- storage.AddFindingsAndRequest(nil, Request{}) }()
	}
	awaitStoreCondition(test, func() bool { return storage.TrafficStats().PendingInspections == maxPendingTraffic })
	if err := storage.AddFindingsAndRequest(nil, Request{}); !errors.Is(err, ErrTrafficQueueFull) {
		test.Fatalf("queue overflow = %v", err)
	}
	storage.mu.Unlock()
	for index := 0; index < maxPendingTraffic; index++ {
		if err := <-results; err != nil {
			test.Fatal(err)
		}
	}
	stats := storage.TrafficStats()
	if stats.PeakPending != maxPendingTraffic || stats.PeakPendingBytes > maxPendingBytes || stats.RejectedInspections != 1 {
		test.Fatalf("admission limits not respected: %+v", stats)
	}
	storage.queueMu.Lock()
	storage.trafficStats.PendingBytes = maxPendingBytes
	storage.queueMu.Unlock()
	if err := storage.AddFindingsAndRequest(nil, Request{}); !errors.Is(err, ErrTrafficQueueFull) {
		test.Fatalf("byte limit overflow = %v", err)
	}
	storage.queueMu.Lock()
	storage.trafficStats.PendingBytes = 0
	storage.queueMu.Unlock()
}
