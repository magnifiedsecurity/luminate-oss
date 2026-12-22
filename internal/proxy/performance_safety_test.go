package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"luminate/internal/engine"
	"luminate/internal/store"
)

func TestWarmedPolicyAndWriterFailuresDoNotForward(test *testing.T) {
	for _, failure := range []string{"invalid_rules", "missing_rules", "invalid_feedback", "missing_journal", "closed_writer"} {
		test.Run(failure, func(test *testing.T) {
			dir := test.TempDir()
			storage, err := store.New(dir)
			if err != nil {
				test.Fatal(err)
			}
			test.Cleanup(func() { _ = storage.Close() })
			if err := storage.SeedBuiltinRules([]store.Rule{{Name: "policy", Pattern: "BLOCKED", Action: "block"}}); err != nil {
				test.Fatal(err)
			}
			var calls atomic.Int64
			upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				calls.Add(1)
				_, _ = writer.Write([]byte("ok"))
			}))
			defer upstream.Close()
			gateway, err := New(engine.New(storage), nil, Config{UpstreamBaseURL: upstream.URL, Enforce: true})
			if err != nil {
				test.Fatal(err)
			}
			warmup := httptest.NewRecorder()
			gateway.ServeHTTP(warmup, httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader("safe")))
			if warmup.Code != http.StatusOK || calls.Load() != 1 {
				test.Fatalf("warmup status=%d calls=%d", warmup.Code, calls.Load())
			}
			switch failure {
			case "invalid_rules":
				err = os.WriteFile(filepath.Join(dir, "rules.json"), []byte(`[{"name":"policy","pattern":"(","enabled":true,"action":"block"}]`), 0600)
			case "missing_rules":
				err = os.Remove(filepath.Join(dir, "rules.json"))
			case "invalid_feedback":
				err = os.WriteFile(filepath.Join(dir, "finding_reviews.json"), []byte("{"), 0600)
			case "missing_journal":
				err = os.Remove(filepath.Join(dir, "traffic.jsonl"))
			case "closed_writer":
				err = storage.Close()
			}
			if err != nil {
				test.Fatal(err)
			}
			response := httptest.NewRecorder()
			gateway.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader("safe")))
			if response.Code != http.StatusServiceUnavailable || calls.Load() != 1 {
				test.Fatalf("failure forwarded: status=%d calls=%d", response.Code, calls.Load())
			}
		})
	}
}

func TestInspectionAdmissionDoesNotLimitUpstreamWaits(test *testing.T) {
	storage, err := store.New(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { _ = storage.Close() })
	clients := 2*runtime.GOMAXPROCS(0) + 2
	entered := make(chan struct{}, clients)
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		entered <- struct{}{}
		<-release
		_, _ = writer.Write([]byte("ok"))
	}))
	test.Cleanup(upstream.Close)
	defer close(release)
	gateway, err := New(engine.New(storage), nil, Config{UpstreamBaseURL: upstream.URL, Enforce: true})
	if err != nil {
		test.Fatal(err)
	}
	results := make(chan int, clients)
	for client := 0; client < clients; client++ {
		go func() {
			response := httptest.NewRecorder()
			gateway.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader("safe")))
			results <- response.Code
		}()
	}
	deadline := time.After(5 * time.Second)
	for client := 0; client < clients; client++ {
		select {
		case <-entered:
		case <-deadline:
			test.Fatal("upstream waiting held inspection permits")
		}
	}
	test.Cleanup(func() {
		for client := 0; client < clients; client++ {
			if status := <-results; status != http.StatusOK {
				test.Errorf("concurrent upstream status = %d", status)
			}
		}
	})
}

func TestCanceledTeeStillInspectsCapturedTraffic(test *testing.T) {
	storage, err := store.New(test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { _ = storage.Close() })
	if err := storage.SeedBuiltinRules([]store.Rule{{Name: "secret", Pattern: "SENSITIVE", Action: "log"}}); err != nil {
		test.Fatal(err)
	}
	gateway, err := New(engine.New(storage), nil, Config{UpstreamBaseURL: "http://127.0.0.1", StreamMode: "tee"})
	if err != nil {
		test.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	response := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"text/plain"}},
		Body:       io.NopCloser(strings.NewReader("SENSITIVE")),
		Request:    httptest.NewRequest(http.MethodPost, "/v1/test", nil).WithContext(ctx),
	}
	if err := gateway.modifyResponse(response); err != nil {
		test.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		test.Fatal(err)
	}
	if err := response.Body.Close(); err != nil {
		test.Fatal(err)
	}
	findings, err := storage.GetFindings(store.FindingFilter{})
	if err != nil || len(findings) != 1 {
		test.Fatalf("client cancellation discarded captured evidence: %+v, %v", findings, err)
	}
}
