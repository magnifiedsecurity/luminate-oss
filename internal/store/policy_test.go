package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

func replacePolicyFile(test *testing.T, dir, name string, value any) {
	test.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		test.Fatal(err)
	}
	temporary, err := os.CreateTemp(dir, ".policy-test-*")
	if err != nil {
		test.Fatal(err)
	}
	if _, err := temporary.Write(data); err != nil {
		test.Fatal(err)
	}
	if err := temporary.Close(); err != nil {
		test.Fatal(err)
	}
	if err := os.Rename(temporary.Name(), filepath.Join(dir, name)); err != nil {
		test.Fatal(err)
	}
}

func TestPolicySnapshotReuseReloadAndImmutability(test *testing.T) {
	storage, err := New(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	if err := storage.SeedBuiltinRules([]Rule{{Name: "policy", Pattern: "first", Action: "block"}}); err != nil {
		test.Fatal(err)
	}
	first, err := storage.Policy()
	if err != nil {
		test.Fatal(err)
	}
	again, err := storage.Policy()
	if err != nil || again != first {
		test.Fatalf("unchanged policy was not reused: %v", err)
	}
	returned, err := storage.EnabledRules()
	if err != nil {
		test.Fatal(err)
	}
	returned[0].Pattern = "modified copy"
	if slices.Collect(first.Rules())[0].Pattern != "first" {
		test.Fatal("caller mutated cached policy")
	}
	before, err := os.Stat(filepath.Join(storage.dir, "rules.json"))
	if err != nil {
		test.Fatal(err)
	}
	replacement := slices.Collect(first.Rules())
	replacement[0].Pattern = "other"
	replacePolicyFile(test, storage.dir, "rules.json", replacement)
	if err := os.Chtimes(filepath.Join(storage.dir, "rules.json"), before.ModTime(), before.ModTime()); err != nil {
		test.Fatal(err)
	}
	second, err := storage.Policy()
	if err != nil || second == first || slices.Collect(second.Rules())[0].Pattern != "other" {
		test.Fatalf("replacement not reloaded: %v", err)
	}
	if slices.Collect(first.Rules())[0].Pattern != "first" {
		test.Fatal("reload mutated an in-flight snapshot")
	}
	replacePolicyFile(test, storage.dir, "finding_reviews.json", []FindingReview{{Fingerprint: "signal", Status: "false_positive"}})
	feedback, err := storage.Policy()
	if err != nil || feedback.Feedback("signal") != "false_positive" || second.Feedback("signal") != "" {
		test.Fatalf("feedback snapshot was not refreshed independently: %v", err)
	}
	feedbackCopy, err := storage.FindingFeedback()
	if err != nil {
		test.Fatal(err)
	}
	feedbackCopy["signal"] = "confirmed"
	if feedback.Feedback("signal") != "false_positive" {
		test.Fatal("caller mutated cached feedback")
	}
	if err := os.Remove(filepath.Join(storage.dir, "finding_reviews.json")); err != nil {
		test.Fatal(err)
	}
	withoutFeedback, err := storage.Policy()
	if err != nil || withoutFeedback.Feedback("signal") != "" {
		test.Fatalf("deleted feedback remained cached: %v", err)
	}
}

func TestPolicyReloadFailsClosedAndRecovers(test *testing.T) {
	storage, err := New(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	validRules := []Rule{{Name: "policy", Pattern: "blocked", Enabled: true, Action: "block"}}
	replacePolicyFile(test, storage.dir, "rules.json", validRules)
	if _, err := storage.Policy(); err != nil {
		test.Fatal(err)
	}
	replacePolicyFile(test, storage.dir, "rules.json", []Rule{{Name: "policy", Pattern: "(", Enabled: true, Action: "block"}})
	for attempt := 0; attempt < 2; attempt++ {
		if snapshot, err := storage.Policy(); err == nil || snapshot != nil {
			test.Fatal("invalid replacement reused last valid policy")
		}
	}
	replacePolicyFile(test, storage.dir, "rules.json", validRules)
	if _, err := storage.Policy(); err != nil {
		test.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(storage.dir, "finding_reviews.json"), []byte("{"), 0600); err != nil {
		test.Fatal(err)
	}
	if snapshot, err := storage.Policy(); err == nil || snapshot != nil {
		test.Fatal("corrupt feedback reused last valid policy")
	}
	if err := os.Remove(filepath.Join(storage.dir, "finding_reviews.json")); err != nil {
		test.Fatal(err)
	}
	if err := os.Remove(filepath.Join(storage.dir, "rules.json")); err != nil {
		test.Fatal(err)
	}
	if snapshot, err := storage.Policy(); err == nil || snapshot != nil {
		test.Fatal("deleted configured rules reused last valid policy")
	}
	replacePolicyFile(test, storage.dir, "rules.json", validRules)
	if _, err := storage.Policy(); err != nil {
		test.Fatal(err)
	}
}

func TestPolicyReadsDoNotWaitForTrafficMutex(test *testing.T) {
	storage, err := New(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	storage.mu.Lock()
	defer storage.mu.Unlock()
	done := make(chan error, 1)
	go func() { _, err := storage.Policy(); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			test.Fatal(err)
		}
	case <-time.After(time.Second):
		test.Fatal("policy read waited for traffic persistence")
	}
}

func TestConcurrentPolicyReadersAndAtomicUpdates(test *testing.T) {
	storage, err := New(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	configured := []Rule{{Name: "one", Pattern: "one", Enabled: true}, {Name: "two", Pattern: "two", Enabled: true}}
	replacePolicyFile(test, storage.dir, "rules.json", configured)
	var readers sync.WaitGroup
	for reader := 0; reader < 16; reader++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for attempt := 0; attempt < 50; attempt++ {
				snapshot, err := storage.Policy()
				if err != nil {
					continue
				}
				if len(slices.Collect(snapshot.Rules())) != 2 {
					test.Error("partial policy published")
				}
			}
		}()
	}
	for update := 0; update < 20; update++ {
		replacePolicyFile(test, storage.dir, "rules.json", configured)
	}
	readers.Wait()
}
