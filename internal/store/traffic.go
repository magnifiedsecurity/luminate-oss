package store

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	maxTrafficBytes      = 64 << 20
	maxJournalBytes      = 80 << 20
	maxTrafficEntryBytes = 8 << 20
)

type trafficEntry struct {
	Version  int       `json:"version"`
	Request  Request   `json:"request"`
	Findings []Finding `json:"findings"`
	bytes    int
}

// Keep one chronological copy. Evict each entry once instead of rebuilding
// two newest-first views of the entire journal on every durable commit.
type trafficWindow struct {
	entries         []trafficEntry
	bytes, findings int
}

func (w *trafficWindow) push(entry trafficEntry) {
	w.entries = append(w.entries, entry)
	w.bytes += entry.bytes
	w.findings += len(entry.Findings)
	for w.bytes > maxTrafficBytes || len(w.entries) > maxRequests || w.findings > maxFindings {
		w.bytes -= w.entries[0].bytes
		w.findings -= len(w.entries[0].Findings)
		w.entries[0] = trafficEntry{}
		w.entries = w.entries[1:]
	}
}

func trafficRows(entries []trafficEntry) ([]Finding, []Request) {
	var findings []Finding
	var requests []Request
	for index := len(entries) - 1; index >= 0; index-- {
		entry := entries[index]
		findings = append(findings, entry.Findings...)
		if entry.Request.ID != "" {
			requests = append(requests, entry.Request)
		}
	}
	return findings, requests
}

func readTrafficJournal(dir string) ([]trafficEntry, int64, error) {
	file, err := os.Open(filepath.Join(dir, "traffic.jsonl"))
	if err != nil {
		return nil, 0, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, 0, err
	}
	if info.Size() > maxJournalBytes {
		return nil, 0, fmt.Errorf("traffic journal exceeds byte limit")
	}
	scanner := bufio.NewScanner(io.LimitReader(file, info.Size()))
	scanner.Buffer(make([]byte, 64*1024), maxTrafficEntryBytes+1)
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if end := bytes.IndexByte(data, '\n'); end >= 0 {
			return end + 1, data[:end], nil
		}
		if atEOF && len(data) > 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})
	var retained trafficWindow
	var offset int64
	for scanner.Scan() {
		line := scanner.Bytes()
		if offset+int64(len(line))+1 > info.Size() {
			break
		}
		var entry trafficEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			return nil, offset, fmt.Errorf("parse traffic journal: %w", err)
		}
		if entry.Version != 1 {
			return nil, offset, fmt.Errorf("unsupported traffic journal version %d", entry.Version)
		}
		entry.bytes = len(line) + 1
		offset += int64(entry.bytes)
		retained.push(entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, offset, fmt.Errorf("read traffic journal: %w", err)
	}
	return retained.entries, offset, nil
}

func LoadTraffic(dir string) ([]Finding, []Request, error) {
	entries, _, err := readTrafficJournal(dir)
	if err == nil {
		findings, requests := trafficRows(entries)
		return findings, requests, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	legacy := &Store{dir: dir}
	var findings []Finding
	var requests []Request
	if err := legacy.loadJSONOptional("findings.json", &findings); err != nil {
		return nil, nil, err
	}
	if err := legacy.loadJSONOptional("requests.json", &requests); err != nil {
		return nil, nil, err
	}
	return findings, requests, nil
}

func (s *Store) loadTraffic() error {
	entries, offset, err := readTrafficJournal(s.dir)
	if err == nil {
		if err := os.Truncate(filepath.Join(s.dir, "traffic.jsonl"), offset); err != nil {
			return err
		}
		for _, entry := range entries {
			s.push(entry)
		}
		s.journalBytes = offset

		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	findings, requests, err := LoadTraffic(s.dir)
	if err != nil {
		return err
	}
	byRequest := make(map[string][]Finding)
	for _, finding := range findings {
		byRequest[finding.RequestID] = append(byRequest[finding.RequestID], finding)
	}
	for index := len(requests) - 1; index >= 0; index-- {
		request := requests[index]
		request.Sequence = uint64(len(requests) - index)
		entry := trafficEntry{Version: 1, Request: request, Findings: byRequest[request.ID]}
		data, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		if len(data)+1 > maxTrafficEntryBytes {
			return fmt.Errorf("legacy inspection exceeds traffic entry byte limit")
		}
		entry.bytes = len(data) + 1
		s.push(entry)
		delete(byRequest, request.ID)
	}
	for _, orphaned := range byRequest {
		for _, finding := range orphaned {
			entry := trafficEntry{Version: 1, Findings: []Finding{finding}}
			data, err := json.Marshal(entry)
			if err != nil {
				return err
			}
			if len(data)+1 > maxTrafficEntryBytes {
				return fmt.Errorf("legacy finding exceeds traffic entry byte limit")
			}
			entry.bytes = len(data) + 1
			s.push(entry)
		}
	}
	if err := s.replaceJournal(s.entries); err != nil {
		return err
	}

	return s.removeLegacyTraffic()
}

func (s *Store) replaceJournal(entries []trafficEntry) error {
	file, err := os.CreateTemp(s.dir, ".traffic-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	writer := bufio.NewWriter(file)
	encoder := json.NewEncoder(writer)
	for _, entry := range entries {
		if err := encoder.Encode(entry); err != nil {
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), filepath.Join(s.dir, "traffic.jsonl")); err != nil {
		return err
	}
	s.journalBytes = info.Size()
	s.compactionDrops = 0
	s.writeErr = syncDirectory(s.dir)
	return s.writeErr
}

func syncDirectory(dir string) error {
	file, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}

func (s *Store) commitTrafficBatch(batch []*pendingTraffic, batchBytes int) error {
	if s.writeErr != nil {
		return fmt.Errorf("traffic store requires recovery: %w", s.writeErr)
	}
	if s.journalBytes+int64(batchBytes) > maxJournalBytes || s.compactionDrops >= 128 {
		if err := s.replaceJournal(s.entries); err != nil {
			return err
		}
	}
	if err := s.appendTrafficBatch(batch, batchBytes); err != nil {
		return err
	}
	before := len(s.entries)
	for _, pending := range batch {
		s.push(pending.entry)
	}
	s.journalBytes += int64(batchBytes)
	s.compactionDrops += before + len(batch) - len(s.entries)
	return nil
}

func (s *Store) appendTrafficBatch(batch []*pendingTraffic, batchBytes int) error {
	file, err := os.OpenFile(filepath.Join(s.dir, "traffic.jsonl"), os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Seek(s.journalBytes, io.SeekStart); err != nil {
		return err
	}
	writer := bufio.NewWriterSize(file, min(64*1024, batchBytes))
	for _, pending := range batch {
		if _, err = writer.Write(pending.data); err != nil {
			break
		}
	}
	if err == nil {
		err = writer.Flush()
	}
	if err == nil {
		if s.syncTraffic != nil {
			err = s.syncTraffic(file)
		} else {
			err = file.Sync()
		}
	}
	if err != nil {
		s.writeErr = file.Truncate(s.journalBytes)
		if s.writeErr == nil {
			s.writeErr = file.Sync()
		}
	}
	return err
}

func (s *Store) removeLegacyTraffic() error {
	for _, name := range []string{"findings.json", "requests.json"} {
		if err := os.Remove(filepath.Join(s.dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
