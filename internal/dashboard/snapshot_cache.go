package dashboard

import (
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Cache only the latest read-only view. Filters and HTML (including session
// tokens) are still computed for each request. Serialize rebuilds so that
// several open tabs do not all decode the same journals at once.
type snapshotCache struct {
	mu    sync.Mutex
	files []os.FileInfo
	view  Snapshot
}

func (s *server) snapshot() Snapshot {
	cache := &s.snapshots
	cache.mu.Lock()
	defer cache.mu.Unlock()

	before, ok := snapshotFiles(s.opts.Stores)
	if ok && cache.files != nil && sameSnapshotFiles(before, cache.files) {
		view := cache.view
		// Timeline buckets roll over at UTC midnight even without new traffic.
		now := time.Now().UTC().Format(time.RFC3339)
		if now[:10] == view.GeneratedAt[:10] {
			view.GeneratedAt = now
			return view
		}
	}
	cache.files = nil
	cache.view = Snapshot{}
	view := s.loadSnapshot()
	if ok && len(view.Errors) == 0 {
		// A writer may have appended or replaced a file during the read.
		if after, ok := snapshotFiles(s.opts.Stores); ok && sameSnapshotFiles(before, after) {
			cache.files = after
			cache.view = view
		}
	}
	return view
}

func snapshotFiles(stores []StoreRef) ([]os.FileInfo, bool) {
	files := make([]os.FileInfo, 0, len(stores)*5)
	for _, ref := range stores {
		for _, name := range []string{"rules.json", "finding_reviews.json", "traffic.jsonl", "findings.json", "requests.json"} {
			info, err := os.Stat(filepath.Join(ref.Path, name))
			if err != nil && !os.IsNotExist(err) {
				return nil, false
			}
			files = append(files, info)
		}
	}
	return files, true
}

func sameSnapshotFiles(a, b []os.FileInfo) bool {
	if len(a) != len(b) {
		return false
	}
	for i, left := range a {
		right := b[i]
		if left == nil || right == nil {
			if left != right {
				return false
			}
			continue
		}
		if !os.SameFile(left, right) || left.Size() != right.Size() || !left.ModTime().Equal(right.ModTime()) || left.Mode() != right.Mode() {
			return false
		}
	}
	return true
}
