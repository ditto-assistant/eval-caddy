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
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ErrDisallowedUpstreamPath is returned when a requested upstream path escapes
// the configured root directory.
var ErrDisallowedUpstreamPath = errors.New("upstream path outside root")

// TrustedProxyPolicy evaluates host allowlists, upstream static paths, and
// per-client concurrency budgets for forwarded requests.
type TrustedProxyPolicy struct {
	mu       sync.Mutex
	limit    int
	active   map[string]int
	lastSeen map[string]time.Time
}

// NewTrustedProxyPolicy constructs a policy with the given per-client slot limit.
func NewTrustedProxyPolicy(limit int) *TrustedProxyPolicy {
	if limit <= 0 {
		limit = 1
	}
	return &TrustedProxyPolicy{
		limit:    limit,
		active:   make(map[string]int),
		lastSeen: make(map[string]time.Time),
	}
}

// MatchAllowedHost reports whether rawHost matches any allowed domain suffix
// (case-insensitively, ignoring an optional port).
func MatchAllowedHost(rawHost string, allowedDomains []string) bool {
	host := strings.TrimSpace(rawHost)
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, domain := range allowedDomains {
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
		if d == "" {
			continue
		}
		if host == d || strings.HasSuffix(host, d) {
			return true
		}
	}
	return false
}

// ResolveUpstreamPath joins reqPath beneath rootDir and rejects paths that
// escape rootDir.
func ResolveUpstreamPath(rootDir, reqPath string) (string, error) {
	cleanRoot := filepath.Clean(rootDir)
	joined := filepath.Clean(filepath.Join(cleanRoot, reqPath))
	if !strings.HasPrefix(joined, cleanRoot) {
		return "", ErrDisallowedUpstreamPath
	}
	return joined, nil
}

// AcquireSlot reserves an in-flight slot for clientKey if under the policy limit.
func (p *TrustedProxyPolicy) AcquireSlot(clientKey string, now time.Time) bool {
	p.mu.Lock()
	if p.active[clientKey] >= p.limit {
		return false
	}
	p.active[clientKey]++
	p.lastSeen[clientKey] = now
	p.mu.Unlock()
	return true
}

// ReleaseSlot releases one previously acquired slot for clientKey.
func (p *TrustedProxyPolicy) ReleaseSlot(clientKey string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cur := p.active[clientKey]; cur <= 1 {
		delete(p.active, clientKey)
	} else {
		p.active[clientKey] = cur - 1
	}
}

// PruneIdleClients removes idle client timestamps strictly older than cutoff.
func (p *TrustedProxyPolicy) PruneIdleClients(cutoff time.Time) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	removed := 0
	for key, ts := range p.lastSeen {
		if ts.Before(cutoff) && p.active[key] == 0 {
			delete(p.lastSeen, key)
			removed++
		}
	}
	return removed
}

// NormalizeForwardedValues splits comma-separated header values, trims
// whitespace, lowercases tokens, and drops empty entries into a new slice.
func NormalizeForwardedValues(headers []string) []string {
	var out []string
	for _, h := range headers {
		for _, part := range strings.Split(h, ",") {
			token := strings.ToLower(strings.TrimSpace(part))
			if token != "" {
				out = append(out, token)
			}
		}
	}
	return out
}
