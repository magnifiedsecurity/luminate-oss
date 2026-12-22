package engine

import (
	"context"
	"iter"
	"sync"
	"sync/atomic"
)

// Each regexp sees the entire inspection text. Parallelize across rules only,
// then consume matches in policy order so offsets, limits and actions agree
// with the serial path. Bound intermediate results even for large policies.
const (
	parallelScanThreshold = 32 << 10
	scanBatchSize         = 128
)

func (e *Engine) matchRules(ctx context.Context, data string, rules []compiledRule) iter.Seq2[compiledRule, [][]int] {
	return func(yield func(compiledRule, [][]int) bool) {
		text := prepareText(data)
		if len(data) < parallelScanThreshold || cap(e.scanSlots) == 0 {
			for _, c := range rules {
				if ctx.Err() != nil {
					return
				}
				if c.filter != nil && !c.filter(&text) {
					continue
				}
				if !yield(c, c.re.FindAllStringIndex(data, maxMatchesPerRule+1)) {
					return
				}
			}
			return
		}

		for len(rules) > 0 {
			batch := rules[:min(len(rules), scanBatchSize)]
			rules = rules[len(batch):]
			// The prefilter lazily constructs folded text. Finish this pass
			// on the caller before sharing the read-only candidate list.
			var candidates []int
			for i := range batch {
				if ctx.Err() != nil {
					return
				}
				if check := batch[i].filter; check == nil || check(&text) {
					candidates = append(candidates, i)
				}
			}
			if len(candidates) == 0 {
				continue
			}
			matches := e.scanBatch(ctx, data, batch, candidates)
			for i, index := range candidates {
				if ctx.Err() != nil || !yield(batch[index], matches[i]) {
					return
				}
			}
		}
	}
}

func (e *Engine) scanBatch(ctx context.Context, data string, rules []compiledRule, candidates []int) [][][]int {
	matches := make([][][]int, len(candidates))
	var next atomic.Int32
	scan := func() {
		for ctx.Err() == nil {
			i := int(next.Add(1)) - 1
			if i >= len(candidates) {
				return
			}
			matches[i] = rules[candidates[i]].re.FindAllStringIndex(data, maxMatchesPerRule+1)
		}
	}
	// Concurrent inspections share the helper budget. Never wait for a
	// permit: the caller can always make progress on its own.
	var workers sync.WaitGroup
helpers:
	for range min(cap(e.scanSlots), len(candidates)-1) {
		select {
		case e.scanSlots <- struct{}{}:
			workers.Go(func() {
				defer func() { <-e.scanSlots }()
				scan()
			})
		default:
			break helpers
		}
	}
	scan()
	workers.Wait()
	return matches
}
