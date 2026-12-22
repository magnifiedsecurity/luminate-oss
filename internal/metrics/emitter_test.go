package metrics

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestConfigFromEnvValidatesFormatAndURL(t *testing.T) {
	t.Setenv("LUMINATE_METRICS_FORMAT", "xml")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("ConfigFromEnv() error = nil, want format error")
	}

	t.Setenv("LUMINATE_METRICS_FORMAT", "json")
	t.Setenv("LUMINATE_METRICS_URL", "http://example.com/events")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("ConfigFromEnv() error = nil, want insecure URL error")
	}
}

func TestEmitterDeliversQueuedEvent(t *testing.T) {
	received := make(chan struct{}, 1)
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		received <- struct{}{}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer endpoint.Close()

	emitter := New(Config{URL: endpoint.URL, Format: "json", Service: "test"})
	emitter.Emit(Event{Type: "request"})
	emitter.Close()

	select {
	case <-received:
	case <-time.After(time.Second):
		t.Fatal("metrics event was not delivered")
	}
}

func TestDisabledEmitterCanCloseMoreThanOnce(t *testing.T) {
	emitter := New(Config{})
	emitter.Emit(Event{Type: "request"})
	emitter.Close()
	emitter.Close()
}

func TestEmitterRejectsRedirects(t *testing.T) {
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("metrics client followed a redirect")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer destination.Close()
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", destination.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer endpoint.Close()
	for _, format := range []string{"json", "datadog"} {
		t.Run(format, func(t *testing.T) {
			emitter := New(Config{URL: endpoint.URL, APIKey: "test-key", Format: format})
			defer emitter.Close()
			if err := emitter.send(Event{Type: "finding"}); err == nil {
				t.Error("redirect reported as successful delivery")
			}
		})
	}
}
