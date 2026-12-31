package caddyhttp

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type hostBudget struct {
	ConsecutiveFailures int
	LastUpdated         time.Time
}

// UpstreamBudgetTracker records recent upstream probe outcomes per host.
type UpstreamBudgetTracker struct {
	mu      sync.RWMutex
	entries map[string]*hostBudget
}

// NewUpstreamBudgetTracker creates an initialized tracker.
func NewUpstreamBudgetTracker() *UpstreamBudgetTracker {
	return &UpstreamBudgetTracker{
		entries: make(map[string]*hostBudget),
	}
}

// RecordOutcome updates the consecutive failure counter for host.
func (t *UpstreamBudgetTracker) RecordOutcome(host string, failed bool) int {
	t.mu.RLock()
	defer t.mu.RUnlock()

	entry, ok := t.entries[host]
	if !ok {
		entry = &hostBudget{}
		t.entries[host] = entry
	}
	if failed {
		entry.ConsecutiveFailures++
	} else {
		entry.ConsecutiveFailures = 0
	}
	entry.LastUpdated = time.Now()
	return entry.ConsecutiveFailures
}

// FailureCount returns the current consecutive failure count for host.
func (t *UpstreamBudgetTracker) FailureCount(host string) int {
	t.mu.RLock()
	defer t.mu.RUnlock()

	if entry, ok := t.entries[host]; ok {
		return entry.ConsecutiveFailures
	}
	return 0
}

// IsAllowedCallbackURL reports whether rawURL targets a host within allowedSuffix.
func IsAllowedCallbackURL(rawURL string, allowedSuffix string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	suffix := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(allowedSuffix), "."))
	if host == "" || suffix == "" {
		return false
	}
	return strings.HasSuffix(host, suffix)
}

// DrainHealthChecks runs probe concurrently for each target and collects errors
// until all targets finish or ctx is canceled.
func DrainHealthChecks(ctx context.Context, targets []string, probe func(context.Context, string) error) []error {
	if len(targets) == 0 {
		return nil
	}

	errCh := make(chan error)
	for _, target := range targets {
		go func(addr string) {
			errCh <- probe(ctx, addr)
		}(target)
	}

	var errs []error
	for range targets {
		select {
		case <-ctx.Done():
			return append(errs, ctx.Err())
		case err := <-errCh:
			if err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errs
}

// ClampRetryBackoff computes an exponential backoff capped at max.
func ClampRetryBackoff(attempt int, base, max time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	if max > 0 && base >= max {
		return max
	}
	if attempt <= 0 {
		return base
	}
	delay := base
	for i := 0; i < attempt; i++ {
		if max > 0 && delay >= max/2 {
			return max
		}
		if delay > (1<<62)/2 {
			if max > 0 {
				return max
			}
			return delay
		}
		delay *= 2
	}
	if max > 0 && delay > max {
		return max
	}
	return delay
}

// CopySafeHeaders copies allowlisted headers from src into dst without aliasing slices.
func CopySafeHeaders(dst, src http.Header, allowlist []string) {
	if dst == nil || src == nil || len(allowlist) == 0 {
		return
	}
	for _, key := range allowlist {
		canonical := http.CanonicalHeaderKey(strings.TrimSpace(key))
		if canonical == "" {
			continue
		}
		vals, ok := src[canonical]
		if !ok || len(vals) == 0 {
			continue
		}
		dst[canonical] = append([]string(nil), vals...)
	}
}
