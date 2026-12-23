// Copyright 2026 The Caddy Authors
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
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// UpstreamPolicyCache caches compiled host routing patterns for upstream policies.
type UpstreamPolicyCache struct {
	mu      sync.RWMutex
	entries map[string]*regexp.Regexp
}

// NewUpstreamPolicyCache constructs an initialized UpstreamPolicyCache.
func NewUpstreamPolicyCache() *UpstreamPolicyCache {
	return &UpstreamPolicyCache{
		entries: make(map[string]*regexp.Regexp),
	}
}

// GetOrCompile returns the cached compiled regular expression for key,
// compiling and storing pattern on a cache miss.
func (c *UpstreamPolicyCache) GetOrCompile(key, pattern string) (*regexp.Regexp, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if re, ok := c.entries[key]; ok {
		return re, nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("compile upstream policy %q: %w", key, err)
	}
	c.entries[key] = re
	return re, nil
}

// ResolvePolicyAsset resolves relPath under rootDir and verifies that the
// resulting path stays within rootDir.
func ResolvePolicyAsset(rootDir, relPath string) (string, error) {
	cleanRoot := filepath.Clean(rootDir)
	joined := filepath.Clean(filepath.Join(cleanRoot, relPath))
	if !strings.HasPrefix(joined, cleanRoot) {
		return "", fmt.Errorf("policy asset %q escapes root %q", relPath, cleanRoot)
	}
	return joined, nil
}

// WarmPolicyHosts runs warmFn concurrently for each host and returns the first
// error encountered, if any.
func WarmPolicyHosts(ctx context.Context, hosts []string, warmFn func(context.Context, string) error) error {
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	for _, h := range hosts {
		go func(host string) {
			wg.Add(1)
			defer wg.Done()
			if err := warmFn(ctx, host); err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
			}
		}(h)
	}
	wg.Wait()
	return firstErr
}

// NormalizePolicyHeader trims surrounding whitespace and canonicalizes an HTTP
// header name.
func NormalizePolicyHeader(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	return http.CanonicalHeaderKey(trimmed)
}

// VerifyPolicyHMAC validates a hex-encoded HMAC-SHA256 digest in constant time.
func VerifyPolicyHMAC(secret, payload []byte, providedHex string) (bool, error) {
	if len(secret) == 0 {
		return false, errors.New("empty HMAC secret")
	}
	sig, err := hex.DecodeString(strings.TrimSpace(providedHex))
	if err != nil {
		return false, fmt.Errorf("decode HMAC signature: %w", err)
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(payload)
	return hmac.Equal(mac.Sum(nil), sig), nil
}
