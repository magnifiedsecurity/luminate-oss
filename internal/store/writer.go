package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	maxPendingTraffic = 256
	maxPendingBytes   = 16 << 20
	maxBatchEntries   = 32
	maxBatchBytes     = 8 << 20
)

var (
	ErrTrafficQueueFull = errors.New("traffic persistence queue is full")
	ErrStoreClosed      = errors.New("traffic store is closed")
)

type pendingTraffic struct {
	entry trafficEntry
	data  []byte
	done  chan error
}

type TrafficStats struct {
	PendingInspections   int
	PendingBytes         int
	PeakPending          int
	PeakPendingBytes     int
	CommittedInspections uint64
	CommitBatches        uint64
	RejectedInspections  uint64
	FailedBatches        uint64
}

func (storage *Store) TrafficStats() TrafficStats {
	storage.queueMu.Lock()
	defer storage.queueMu.Unlock()
	return storage.trafficStats
}

func (storage *Store) enqueueTraffic(findings []Finding, request Request) error {
	storage.queueMu.Lock()
	if storage.closed {
		storage.queueMu.Unlock()
		return ErrStoreClosed
	}
	if storage.trafficStats.PendingInspections >= maxPendingTraffic {
		storage.trafficStats.RejectedInspections++
		storage.queueMu.Unlock()
		return ErrTrafficQueueFull
	}
	if storage.nextSequence == ^uint64(0) {
		storage.queueMu.Unlock()
		return fmt.Errorf("traffic sequence exhausted")
	}
	entry, data, err := prepareTraffic(findings, request, storage.nextSequence+1)
	if err != nil {
		storage.queueMu.Unlock()
		return err
	}
	if len(data) > maxPendingBytes-storage.trafficStats.PendingBytes {
		storage.trafficStats.RejectedInspections++
		storage.queueMu.Unlock()
		return ErrTrafficQueueFull
	}
	storage.nextSequence++
	pending := &pendingTraffic{entry: entry, data: data, done: make(chan error, 1)}
	storage.queue = append(storage.queue, pending)
	storage.trafficStats.PendingInspections++
	storage.trafficStats.PendingBytes += len(data)
	storage.trafficStats.PeakPending = max(storage.trafficStats.PeakPending, storage.trafficStats.PendingInspections)
	storage.trafficStats.PeakPendingBytes = max(storage.trafficStats.PeakPendingBytes, storage.trafficStats.PendingBytes)
	if !storage.writerRunning {
		storage.writerRunning = true
		storage.writerDone = make(chan struct{})
		go storage.drainTraffic()
	}
	storage.queueMu.Unlock()
	return <-pending.done
}

func prepareTraffic(findings []Finding, request Request, sequence uint64) (trafficEntry, []byte, error) {
	if len(findings) > maxFindings {
		return trafficEntry{}, nil, fmt.Errorf("inspection exceeds finding retention limit")
	}
	request.ID = newID()
	request.CreatedAt = now()
	request.Sequence = sequence
	request.StoredFindingCount = 0
	request.DuplicateFindingCount = 0
	// A small substring can otherwise retain an entire multi-MiB model
	// payload for the lifetime of the journal's in-memory history.
	if request.Truncated {
		request.DataPreview = strings.Clone(request.DataPreview)
	}
	var occurrences []Finding
	fingerprints := make(map[string]bool, len(findings))
	for _, finding := range findings {
		occurrence := fmt.Sprintf("%s|%s|%d|%d", finding.Fingerprint, finding.ActivityPath, finding.EvidenceStart, finding.EvidenceEnd)
		if finding.Fingerprint != "" && fingerprints[occurrence] {
			request.DuplicateFindingCount++
			continue
		}
		finding.ID = newID()
		finding.RequestID = request.ID
		finding.Attribution = request.Attribution
		finding.CreatedAt = request.CreatedAt
		finding.Snippet = strings.Clone(finding.Snippet)
		finding.EvidenceBefore = strings.Clone(finding.EvidenceBefore)
		finding.EvidenceMatch = strings.Clone(finding.EvidenceMatch)
		finding.EvidenceAfter = strings.Clone(finding.EvidenceAfter)
		occurrences = append(occurrences, finding)
		if finding.Fingerprint != "" {
			fingerprints[occurrence] = true
		}
	}
	request.StoredFindingCount = len(occurrences)
	entry := trafficEntry{Version: 1, Request: request, Findings: occurrences}
	data, err := json.Marshal(entry)
	if err != nil {
		return trafficEntry{}, nil, err
	}
	data = append(data, '\n')
	if len(data) > maxTrafficEntryBytes {
		return trafficEntry{}, nil, fmt.Errorf("inspection exceeds traffic entry byte limit")
	}
	entry.bytes = len(data)
	return entry, data, nil
}

func (storage *Store) drainTraffic() {
	// Commit immediately. Arrivals during sync form the next batch.
	for {
		storage.queueMu.Lock()
		var batch []*pendingTraffic
		batchBytes := 0
		for _, pending := range storage.queue {
			if len(batch) >= maxBatchEntries || len(pending.data) > maxBatchBytes-batchBytes {
				break
			}
			batch = append(batch, pending)
			batchBytes += len(pending.data)
		}
		clear(storage.queue[:len(batch)])
		storage.queue = storage.queue[len(batch):]
		storage.queueMu.Unlock()

		storage.mu.Lock()
		err := storage.commitTrafficBatch(batch, batchBytes)
		storage.mu.Unlock()

		storage.queueMu.Lock()
		storage.trafficStats.PendingInspections -= len(batch)
		storage.trafficStats.PendingBytes -= batchBytes
		if err != nil {
			storage.trafficStats.FailedBatches++
		} else {
			storage.trafficStats.CommitBatches++
			storage.trafficStats.CommittedInspections += uint64(len(batch))
		}
		idle := len(storage.queue) == 0
		if idle {
			storage.queue = nil
			storage.writerRunning = false
			close(storage.writerDone)
		}
		for _, pending := range batch {
			pending.done <- err
		}
		storage.queueMu.Unlock()
		if idle {
			return
		}
	}
}
