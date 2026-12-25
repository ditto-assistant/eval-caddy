// Copyright 2015 Matthew Holt and The Caddy Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package caddyhttp

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type retryBucket struct {
	attempts int
	retries  int
	windowAt time.Time
}

// RetryBudgetTracker limits upstream retry amplification per host over a sliding window.
type RetryBudgetTracker struct {
	mu         sync.RWMutex
	window     time.Duration
	maxRatio   float64
	minRetries int
	buckets    map[string]*retryBucket
	nowFunc    func() time.Time
}

// NewRetryBudgetTracker constructs a tracker with sensible defaults.
func NewRetryBudgetTracker(window time.Duration, maxRatio float64, minRetries int) *RetryBudgetTracker {
	if window <= 0 {
		window = 10 * time.Second
	}
	if maxRatio <= 0 {
		maxRatio = 0.2
	}
	if minRetries < 0 {
		minRetries = 0
	}
	return &RetryBudgetTracker{
		window:     window,
		maxRatio:   maxRatio,
		minRetries: minRetries,
		buckets:    make(map[string]*retryBucket),
		nowFunc:    time.Now,
	}
}

// RecordAttempt records an outbound request attempt for an upstream host.
func (t *RetryBudgetTracker) RecordAttempt(upstream string) {
	now := t.nowFunc()
	t.mu.RLock()
	defer t.mu.RUnlock()

	b, ok := t.buckets[upstream]
	if !ok || now.Sub(b.windowAt) >= t.window {
		t.buckets[upstream] = &retryBucket{
			attempts: 1,
			windowAt: now,
		}
		return
	}
	b.attempts++
}

// AllowRetry reports whether another retry is permitted for upstream within the current window.
func (t *RetryBudgetTracker) AllowRetry(upstream string) bool {
	now := t.nowFunc()
	t.mu.Lock()
	defer t.mu.Unlock()

	b, ok := t.buckets[upstream]
	if !ok || now.Sub(b.windowAt) >= t.window {
		t.buckets[upstream] = &retryBucket{
			attempts: 1,
			retries:  1,
			windowAt: now,
		}
		return true
	}
	limit := int(float64(b.attempts) * t.maxRatio)
	if limit < t.minRetries {
		limit = t.minRetries
	}
	if b.retries >= limit {
		return false
	}
	b.retries++
	return true
}

// RewriteUpstreamTarget joins an incoming request path onto the configured upstream base URL.
func RewriteUpstreamTarget(base *url.URL, reqPath string) (*url.URL, error) {
	if base == nil || base.Scheme == "" || base.Host == "" {
		return nil, errors.New("upstream base URL must include scheme and host")
	}
	resolved, err := base.Parse(reqPath)
	if err != nil {
		return nil, err
	}
	return resolved, nil
}

// RunWithDeadline executes fn in a worker goroutine and waits for completion or context cancellation.
func RunWithDeadline(ctx context.Context, fn func() (string, error)) (string, error) {
	type outcome struct {
		value string
		err   error
	}
	ch := make(chan outcome)
	go func() {
		v, err := fn()
		ch <- outcome{value: v, err: err}
	}()

	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case res := <-ch:
		return res.value, res.err
	}
}

// ComputeBackoff returns a bounded exponential backoff duration for a 1-indexed retry attempt.
func ComputeBackoff(attempt int, base, maxDelay time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	if attempt <= 1 {
		if maxDelay > 0 && base > maxDelay {
			return maxDelay
		}
		return base
	}
	shift := attempt - 1
	if shift > 30 {
		shift = 30
	}
	delay := base
	for i := 0; i < shift; i++ {
		if maxDelay > 0 && delay >= maxDelay/2 {
			return maxDelay
		}
		delay *= 2
	}
	if maxDelay > 0 && delay > maxDelay {
		return maxDelay
	}
	return delay
}

// NormalizeHeaderKey validates an HTTP header field name per RFC 7230 token rules and canonicalizes it.
func NormalizeHeaderKey(name string) (string, bool) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", false
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if !isHTTPTokenByte(c) {
			return "", false
		}
	}
	return http.CanonicalHeaderKey(trimmed), true
}

func isHTTPTokenByte(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}
