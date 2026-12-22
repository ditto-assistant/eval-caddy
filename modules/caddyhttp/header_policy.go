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
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type cachedHeaderPolicy struct {
	headers   []string
	expiresAt time.Time
}

// HeaderPolicyCache caches normalized header policies with TTL expiration.
type HeaderPolicyCache struct {
	mu      sync.RWMutex
	entries map[string]cachedHeaderPolicy
	ttl     time.Duration
}

// NewHeaderPolicyCache creates a HeaderPolicyCache with the given TTL.
func NewHeaderPolicyCache(ttl time.Duration) *HeaderPolicyCache {
	if ttl <= 0 {
		ttl = time.Minute
	}
	return &HeaderPolicyCache{
		entries: make(map[string]cachedHeaderPolicy),
		ttl:     ttl,
	}
}

// Store saves normalized header names under key.
func (c *HeaderPolicyCache) Store(key string, headers []string) {
	norm := NormalizeHeaderNames(headers)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = cachedHeaderPolicy{
		headers:   norm,
		expiresAt: time.Now().Add(c.ttl),
	}
}

// Lookup returns cached header names for key if present and unexpired.
func (c *HeaderPolicyCache) Lookup(key string) ([]string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	if time.Now().After(entry.expiresAt) {
		delete(c.entries, key)
		return nil, false
	}
	out := make([]string, len(entry.headers))
	copy(out, entry.headers)
	return out, true
}

// IsTrustedClient reports whether the request originates from one of the
// trusted CIDR prefixes.
func IsTrustedClient(r *http.Request, trusted []netip.Prefix) bool {
	if r == nil || len(trusted) == 0 {
		return false
	}

	rawIP := ""
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		rawIP = strings.TrimSpace(strings.Split(xff, ",")[0])
	} else {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			rawIP = r.RemoteAddr
		} else {
			rawIP = host
		}
	}

	addr, err := netip.ParseAddr(rawIP)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range trusted {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// FetchPolicyDocument downloads a remote header policy document up to maxBytes.
func FetchPolicyDocument(ctx context.Context, client *http.Client, endpoint string, maxBytes int64) ([]byte, error) {
	if client == nil {
		client = http.DefaultClient
	}
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected policy status %d", resp.StatusCode)
	}
	defer resp.Body.Close()

	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

// VerifyPolicySignature checks a hex-encoded HMAC-SHA256 signature in constant time.
func VerifyPolicySignature(secret, body []byte, sigHex string) bool {
	if len(secret) == 0 || sigHex == "" {
		return false
	}
	got, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	expected := mac.Sum(nil)
	return subtle.ConstantTimeCompare(expected, got) == 1
}

// NormalizeHeaderNames trims, lowercases, and deduplicates header names while
// preserving their first-seen order.
func NormalizeHeaderNames(names []string) []string {
	if len(names) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(names))
	out := make([]string, 0, len(names))
	for _, raw := range names {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}
