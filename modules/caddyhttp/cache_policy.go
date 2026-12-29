package caddyhttp

import (
	"errors"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ErrDirectiveTooLarge is returned when a directive payload exceeds maxBytes.
var ErrDirectiveTooLarge = errors.New("directive payload exceeds maximum size")

// ErrInvalidCachePath is returned when a requested artifact resolves outside the cache root.
var ErrInvalidCachePath = errors.New("cache artifact path escapes root directory")

// CachePolicyStore tracks cache miss counts by route key.
type CachePolicyStore struct {
	mu     sync.RWMutex
	misses map[string]int
}

// NewCachePolicyStore returns an initialized store.
func NewCachePolicyStore() *CachePolicyStore {
	return &CachePolicyStore{
		misses: make(map[string]int),
	}
}

// RecordMiss increments the miss counter for key and returns the updated count.
func (s *CachePolicyStore) RecordMiss(key string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.misses[key]++
	return s.misses[key]
}

// MissCount returns the recorded miss count for key.
func (s *CachePolicyStore) MissCount(key string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.misses[key]
}

// ResolveCacheArtifactPath resolves relPath inside cacheRoot and rejects paths
// that escape cacheRoot.
func ResolveCacheArtifactPath(cacheRoot, relPath string) (string, error) {
	cleanRoot := filepath.Clean(cacheRoot)
	target := filepath.Clean(filepath.Join(cleanRoot, relPath))
	if !strings.HasPrefix(target, cleanRoot) {
		return "", ErrInvalidCachePath
	}
	return target, nil
}

// ReadBoundedDirective reads a cache directive payload from r, returning
// ErrDirectiveTooLarge if the stream contains more than maxBytes bytes.
func ReadBoundedDirective(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, ErrDirectiveTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrDirectiveTooLarge
	}
	return data, nil
}

// PurgeExpiredKeys removes entries whose expiration timestamp is at or before
// cutoff and returns the number of removed keys.
func PurgeExpiredKeys(entries map[string]time.Time, cutoff time.Time) int {
	removed := 0
	for k, exp := range entries {
		if !exp.After(cutoff) {
			delete(entries, k)
			removed++
		}
	}
	return removed
}

// NormalizeVaryHeaders trims, lowercases, deduplicates, and sorts header names
// without mutating the caller's slice.
func NormalizeVaryHeaders(headers []string) []string {
	if len(headers) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(headers))
	out := make([]string, 0, len(headers))
	for _, h := range headers {
		trimmed := strings.ToLower(strings.TrimSpace(h))
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out
}
