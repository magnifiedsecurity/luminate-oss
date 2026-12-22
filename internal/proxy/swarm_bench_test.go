package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"luminate/internal/engine"
	"luminate/internal/rules"
	"luminate/internal/store"
)

func BenchmarkSwarmGateway(benchmark *testing.B) {
	for _, clients := range []int{10, 50, 100, 250} {
		benchmark.Run(fmt.Sprintf("clients_%d", clients), func(benchmark *testing.B) {
			storage, err := store.New(benchmark.TempDir())
			if err != nil {
				benchmark.Fatal(err)
			}
			benchmark.Cleanup(func() { _ = storage.Close() })
			if err := storage.SeedBuiltinRules(rules.Builtin()); err != nil {
				benchmark.Fatal(err)
			}
			detector := engine.New(storage)
			detector.SetRedactMode(engine.RedactMask)
			upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				_, _ = io.Copy(io.Discard, request.Body)
				writer.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(writer, `{"choices":[{"message":{"role":"assistant","content":"Meeting notes summarized."}}]}`)
			}))
			benchmark.Cleanup(upstream.Close)
			gateway, err := New(detector, nil, Config{UpstreamBaseURL: upstream.URL, Enforce: true})
			if err != nil {
				benchmark.Fatal(err)
			}
			benchmark.Cleanup(gateway.rp.Transport.(*http.Transport).CloseIdleConnections)
			server := httptest.NewServer(gateway)
			benchmark.Cleanup(server.Close)
			transport := &http.Transport{MaxIdleConns: clients, MaxIdleConnsPerHost: clients}
			benchmark.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Transport: transport, Timeout: 60 * time.Second}
			payload := `{"model":"benchmark","messages":[{"role":"user","content":"` + strings.Repeat("Summarize the meeting notes. ", 146) + `"}]}`
			warmup := httptest.NewRecorder()
			warmRequest := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
			warmRequest.Header.Set("Content-Type", "application/json")
			gateway.ServeHTTP(warmup, warmRequest)
			if warmup.Code != http.StatusOK {
				benchmark.Fatalf("warmup status = %d", warmup.Code)
			}
			latencies := make([]time.Duration, benchmark.N)
			var next atomic.Int64
			var failures atomic.Int64
			var workers sync.WaitGroup
			beforeStats := storage.TrafficStats()
			benchmark.ReportAllocs()
			benchmark.SetBytes(int64(len(payload)))
			benchmark.ResetTimer()
			started := time.Now()
			for worker := 0; worker < clients; worker++ {
				workers.Add(1)
				go func() {
					defer workers.Done()
					for {
						index := int(next.Add(1)) - 1
						if index >= benchmark.N {
							return
						}
						requestStarted := time.Now()
						response, err := client.Post(server.URL+"/v1/chat/completions", "application/json", strings.NewReader(payload))
						if err != nil {
							failures.Add(1)
						} else {
							_, readErr := io.Copy(io.Discard, response.Body)
							_ = response.Body.Close()
							if response.StatusCode != http.StatusOK || readErr != nil {
								failures.Add(1)
							}
						}
						latencies[index] = time.Since(requestStarted)
					}
				}()
			}
			workers.Wait()
			elapsed := time.Since(started)
			benchmark.StopTimer()
			afterStats := storage.TrafficStats()
			if failures.Load() != 0 {
				benchmark.Fatalf("%d requests failed", failures.Load())
			}
			sort.Slice(latencies, func(left, right int) bool { return latencies[left] < latencies[right] })
			benchmark.ReportMetric(float64(benchmark.N)/elapsed.Seconds(), "requests/s")
			benchmark.ReportMetric(float64(latencies[(len(latencies)-1)*50/100])/float64(time.Millisecond), "p50-ms")
			benchmark.ReportMetric(float64(latencies[(len(latencies)-1)*95/100])/float64(time.Millisecond), "p95-ms")
			benchmark.ReportMetric(float64(afterStats.PeakPending), "peak-pending")
			benchmark.ReportMetric(float64(afterStats.PeakPendingBytes), "peak-queued-B")
			benchmark.ReportMetric(float64(afterStats.CommittedInspections-beforeStats.CommittedInspections)/float64(afterStats.CommitBatches-beforeStats.CommitBatches), "inspections/commit")
			benchmark.ReportMetric(float64(afterStats.RejectedInspections-beforeStats.RejectedInspections), "queue-rejections")
		})
	}
}
