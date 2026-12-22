package engine

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"

	"luminate/internal/rules"
	"luminate/internal/store"
)

func codeSample(tb testing.TB) string {
	var data string
	for _, file := range []string{"../../main.go", "../dashboard/handlers.go", "../proxy/proxy.go", "../proxy/inspection_view.go", "../proxy/server.go", "../dashboard/dashboard.go"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			tb.Fatal(err)
		}
		data += string(raw) + "\n"
	}
	return strings.Repeat(data, (1<<20)/len(data)+1)[:1<<20]
}

func BenchmarkFullInspection(b *testing.B) {
	st, err := store.New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	if err := st.SeedBuiltinRules(rules.Builtin()); err != nil {
		b.Fatal(err)
	}
	e := New(st)
	e.SetProfile("prod")
	if err := e.Prepare(); err != nil {
		b.Fatal(err)
	}
	data := codeSample(b)
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		_, err := e.Inspect(data, "proxy:req:/v1/test")
		if err != nil {
			b.Fatal(err)
		}
	}
}

func TestParallelScanMatchesSerial(t *testing.T) {
	// Cross the batch boundary, include non-candidates, and match across
	// the input size threshold to verify original byte offsets.
	text := strings.Repeat("a", parallelScanThreshold-3) + "END\nBEGIN Élan"
	var plan []compiledRule
	for i := range scanBatchSize + 5 {
		pattern := []string{`END\s+BEGIN`, `(?i)élan`, `\BBEGIN`, `missing term`, `^a+`, `BEGIN.*$`}[i%6]
		plan = append(plan, compiledRule{rule: store.Rule{Name: fmt.Sprint(i)}, re: regexp.MustCompile(pattern), filter: compileFilter(pattern)})
	}
	type hit struct {
		name string
		locs [][]int
	}
	collect := func(e *Engine) []hit {
		var result []hit
		for c, locs := range e.matchRules(t.Context(), text, plan) {
			if len(locs) > 0 {
				result = append(result, hit{c.rule.Name, locs})
			}
		}
		return result
	}
	want := collect(&Engine{})
	if len(want) == 0 {
		t.Fatal("missing serial matches")
	}
	e := &Engine{scanSlots: make(chan struct{}, 3)}
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			if got := collect(e); !reflect.DeepEqual(got, want) {
				t.Error("parallel matches differ from serial")
			}
		})
	}
	workers.Wait()
	if len(e.scanSlots) != 0 {
		t.Fatal("worker permits leaked")
	}
}

func TestParallelScanMatchLimit(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SeedBuiltinRules([]store.Rule{{Name: "limit", Pattern: "a", Action: "block"}}); err != nil {
		t.Fatal(err)
	}
	e := New(st)
	e.scanSlots = make(chan struct{}, 1)
	if _, err := e.Inspect(strings.Repeat("a", parallelScanThreshold), "test"); err == nil || !strings.Contains(err.Error(), "match limit") {
		t.Fatalf("scan error = %v", err)
	}
}
