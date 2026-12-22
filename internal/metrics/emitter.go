// Package metrics emits security events to a configured HTTP endpoint.
// Supports a generic JSON/SIEM format and Datadog Logs API.
// Configure via environment variables — if LUMINATE_METRICS_URL is unset,
// the emitter is a no-op.
package metrics

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Config holds emitter configuration read from environment variables.
type Config struct {
	URL     string // LUMINATE_METRICS_URL
	APIKey  string // LUMINATE_METRICS_API_KEY
	Format  string // LUMINATE_METRICS_FORMAT: "json" (default) or "datadog"
	Service string // LUMINATE_METRICS_SERVICE: service tag (default "luminate")
}

// ConfigFromEnv reads and validates emitter configuration from environment variables.
func ConfigFromEnv() (Config, error) {
	svc := strings.TrimSpace(os.Getenv("LUMINATE_METRICS_SERVICE"))
	if svc == "" {
		svc = "luminate"
	}
	format := strings.ToLower(strings.TrimSpace(os.Getenv("LUMINATE_METRICS_FORMAT")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "datadog" {
		return Config{}, fmt.Errorf("LUMINATE_METRICS_FORMAT must be json or datadog, got %q", format)
	}
	rawURL := strings.TrimSpace(os.Getenv("LUMINATE_METRICS_URL"))
	if rawURL != "" {
		parsed, err := url.Parse(rawURL)
		if err != nil || parsed.Hostname() == "" {
			return Config{}, fmt.Errorf("LUMINATE_METRICS_URL must be an absolute URL")
		}
		if parsed.User != nil {
			return Config{}, fmt.Errorf("LUMINATE_METRICS_URL must not contain credentials")
		}
		if parsed.Scheme != "https" && !(parsed.Scheme == "http" && localHost(parsed.Hostname())) {
			return Config{}, fmt.Errorf("LUMINATE_METRICS_URL must use https (http is allowed only for local/private hosts)")
		}
	}
	return Config{
		URL:     rawURL,
		APIKey:  os.Getenv("LUMINATE_METRICS_API_KEY"),
		Format:  format,
		Service: svc,
	}, nil
}

// Event is a security event emitted to the metrics endpoint.
type Event struct {
	Type         string `json:"event"` // "finding" | "request" | "blocked" | "redacted" | "heartbeat"
	Timestamp    string `json:"timestamp"`
	Host         string `json:"host"`
	Service      string `json:"service"`
	Source       string `json:"source,omitempty"`
	RuleName     string `json:"rule_name,omitempty"`
	Severity     string `json:"severity,omitempty"`
	Action       string `json:"action,omitempty"`
	Snippet      string `json:"snippet,omitempty"`
	FindingID    string `json:"finding_id,omitempty"`
	DataSize     int    `json:"data_size,omitempty"`
	FindingCount int    `json:"finding_count,omitempty"`
	Blocked      bool   `json:"blocked,omitempty"`
}

// Emitter sends events to a remote endpoint asynchronously.
type Emitter struct {
	cfg    Config
	host   string
	client *http.Client
	ch     chan Event
	done   chan struct{}
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.RWMutex
	closed bool
}

// New creates an Emitter. If cfg.URL is empty the emitter is disabled.
func New(cfg Config) *Emitter {
	host, _ := os.Hostname()
	if cfg.URL == "" {
		return &Emitter{cfg: cfg, host: host}
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &Emitter{
		cfg:  cfg,
		host: host,
		client: &http.Client{
			Timeout: 10 * time.Second,
			// Events and API keys belong only at the configured endpoint.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		ch:     make(chan Event, 512),
		done:   make(chan struct{}),
		ctx:    ctx,
		cancel: cancel,
	}
	go e.loop()
	return e
}

// Enabled reports whether the emitter has a destination configured.
func (e *Emitter) Enabled() bool { return e.cfg.URL != "" }

// Emit queues an event for delivery. Drops if queue is full.
func (e *Emitter) Emit(ev Event) {
	if !e.Enabled() {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	if ev.Host == "" {
		ev.Host = e.host
	}
	if ev.Service == "" {
		ev.Service = e.cfg.Service
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return
	}
	select {
	case e.ch <- ev:
	default:
		slog.Warn("[security] metrics queue full, dropping event", "rule", ev.RuleName)
	}
}

// Close drains queued events for up to five seconds, then cancels delivery.
func (e *Emitter) Close() {
	if !e.Enabled() {
		return
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	close(e.ch)
	e.mu.Unlock()

	select {
	case <-e.done:
		return
	case <-time.After(5 * time.Second):
		e.cancel()
		<-e.done
	}
}

func (e *Emitter) loop() {
	defer close(e.done)
	for {
		select {
		case <-e.ctx.Done():
			return
		case ev, ok := <-e.ch:
			if !ok {
				return
			}
			if err := e.send(ev); err != nil {
				slog.Warn("[security] metrics emit failed", "err", err)
			}
		}
	}
}

func (e *Emitter) send(ev Event) error {
	var body []byte
	var contentType string
	var err error

	if e.cfg.Format == "datadog" {
		body, err = e.datadogPayload(ev)
		contentType = "application/json"
	} else {
		body, err = json.Marshal(ev)
		contentType = "application/json"
	}
	if err != nil {
		return fmt.Errorf("marshal event: %w", err)
	}

	// e.cfg.URL is operator-supplied via LUMINATE_METRICS_URL (env var), not user input.
	req, err := http.NewRequestWithContext(e.ctx, http.MethodPost, e.cfg.URL, bytes.NewReader(body)) //nolint:gosec
	if err != nil {
		return errors.New("invalid metrics request")
	}
	req.Header.Set("Content-Type", contentType)
	if e.cfg.APIKey != "" {
		if e.cfg.Format == "datadog" {
			req.Header.Set("DD-API-KEY", e.cfg.APIKey)
		} else {
			req.Header.Set("Authorization", "Bearer "+e.cfg.APIKey)
		}
	}

	resp, err := e.client.Do(req)
	if err != nil {
		// The URL in a transport error may include a private webhook token.
		if errors.Is(err, context.DeadlineExceeded) {
			return errors.New("metrics HTTP request timed out")
		}
		return errors.New("metrics HTTP request failed")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("endpoint returned %d", resp.StatusCode)
	}
	return nil
}

// datadogPayload formats the event for the Datadog Logs Intake API.
func (e *Emitter) datadogPayload(ev Event) ([]byte, error) {
	tags := fmt.Sprintf("service:%s", ev.Service)
	if ev.RuleName != "" {
		tags += ",rule:" + ev.RuleName
	}
	if ev.Severity != "" {
		tags += ",severity:" + ev.Severity
	}
	msg := ev.Type
	if ev.RuleName != "" {
		msg = ev.Type + ": " + ev.RuleName
		if ev.Source != "" {
			msg += " in " + ev.Source
		}
	}

	// Datadog Logs HTTP API expects an array of log entries.
	payload := []map[string]any{
		{
			"ddsource":  "luminate",
			"ddtags":    tags,
			"hostname":  ev.Host,
			"service":   ev.Service,
			"message":   msg,
			"timestamp": eventTimestamp(ev.Timestamp),
			// Forward all fields for search/facet.
			"rule_name":     ev.RuleName,
			"severity":      ev.Severity,
			"action":        ev.Action,
			"source":        ev.Source,
			"event_type":    ev.Type,
			"finding_count": ev.FindingCount,
			"blocked":       ev.Blocked,
		},
	}
	return json.Marshal(payload)
}

func eventTimestamp(value string) int64 {
	if parsed, err := time.Parse(time.RFC3339, value); err == nil {
		return parsed.UnixMilli()
	}
	return time.Now().UnixMilli()
}

func localHost(host string) bool {
	if host == "localhost" || host == "host.docker.internal" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate())
}
