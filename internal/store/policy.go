package store

import (
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"sort"
)

type PolicySnapshot struct {
	rules    []Rule
	feedback map[string]string
}

func (snapshot *PolicySnapshot) Rules() iter.Seq[Rule] {
	return slices.Values(snapshot.rules)
}

func (snapshot *PolicySnapshot) Feedback(fingerprint string) string {
	return snapshot.feedback[fingerprint]
}

type policyFiles struct {
	rules    os.FileInfo
	feedback os.FileInfo
}

type cachedPolicy struct {
	files    policyFiles
	snapshot *PolicySnapshot
	err      error
}

func policyFile(path string) (os.FileInfo, error) {
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	return info, err
}

func inspectPolicyFiles(dir string) (policyFiles, error) {
	rules, err := policyFile(filepath.Join(dir, "rules.json"))
	if err != nil {
		return policyFiles{}, err
	}
	feedback, err := policyFile(filepath.Join(dir, "finding_reviews.json"))
	return policyFiles{rules: rules, feedback: feedback}, err
}

func samePolicyFile(left, right os.FileInfo) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return os.SameFile(left, right) && left.Size() == right.Size() && left.ModTime().Equal(right.ModTime()) && left.Mode() == right.Mode()
}

func (files policyFiles) equal(other policyFiles) bool {
	return samePolicyFile(files.rules, other.rules) && samePolicyFile(files.feedback, other.feedback)
}

func (storage *Store) Policy() (*PolicySnapshot, error) {
	files, err := inspectPolicyFiles(storage.dir)
	if err != nil {
		return nil, fmt.Errorf("stat policy: %w", err)
	}
	if cached := storage.policy.Load(); cached != nil && cached.files.equal(files) {
		return cached.snapshot, cached.err
	}
	storage.policyMu.Lock()
	defer storage.policyMu.Unlock()
	for attempt := 0; attempt < 3; attempt++ {
		files, err = inspectPolicyFiles(storage.dir)
		if err != nil {
			return nil, fmt.Errorf("stat policy: %w", err)
		}
		if cached := storage.policy.Load(); cached != nil && cached.files.equal(files) {
			return cached.snapshot, cached.err
		}
		snapshot, loadErr := storage.loadPolicy(files)
		after, err := inspectPolicyFiles(storage.dir)
		if err != nil {
			return nil, fmt.Errorf("stat policy: %w", err)
		}
		if files.equal(after) {
			storage.policy.Store(&cachedPolicy{files: files, snapshot: snapshot, err: loadErr})
			return snapshot, loadErr
		}
	}
	return nil, fmt.Errorf("policy files changed repeatedly during reload")
}

func (storage *Store) loadPolicy(files policyFiles) (*PolicySnapshot, error) {
	if files.rules == nil && storage.rulesRequired {
		return nil, fmt.Errorf("configured rules.json is missing")
	}
	if err := storage.loadRules(); err != nil {
		return nil, fmt.Errorf("load rules: %w", err)
	}
	var reviews []FindingReview
	if err := storage.loadJSONOptional("finding_reviews.json", &reviews); err != nil {
		return nil, fmt.Errorf("load finding feedback: %w", err)
	}
	snapshot := &PolicySnapshot{feedback: make(map[string]string)}
	for _, rule := range storage.rules {
		if rule.Enabled {
			snapshot.rules = append(snapshot.rules, rule)
		}
	}
	sort.Slice(snapshot.rules, func(left, right int) bool { return snapshot.rules[left].CreatedAt < snapshot.rules[right].CreatedAt })
	for _, review := range reviews {
		if review.Fingerprint == "" {
			continue
		}
		switch review.Status {
		case "confirmed":
			snapshot.feedback[review.Fingerprint] = "confirmed"
		case "false_positive":
			if snapshot.feedback[review.Fingerprint] != "confirmed" {
				snapshot.feedback[review.Fingerprint] = "false_positive"
			}
		}
	}
	return snapshot, nil
}
