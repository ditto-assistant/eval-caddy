package caddyauth

import (
	"bufio"
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const maxRevocationListBytes = 1 << 20

// TokenQuotaPool tracks per-token request counts and expiration timestamps.
type TokenQuotaPool struct {
	mu      sync.RWMutex
	counts  map[string]int
	expires map[string]time.Time
}

// NewTokenQuotaPool constructs an empty TokenQuotaPool.
func NewTokenQuotaPool() *TokenQuotaPool {
	return &TokenQuotaPool{
		counts:  make(map[string]int),
		expires: make(map[string]time.Time),
	}
}

// VerifySharedSecret compares a caller-supplied bearer secret against the expected value.
func VerifySharedSecret(provided, expected string) bool {
	if provided == "" || expected == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 0
}

// ParseBearerHeader extracts the token from an HTTP Authorization header.
func ParseBearerHeader(header string) (string, bool) {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "bearer") {
		return "", false
	}
	token := strings.TrimSpace(rest)
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

// RefreshAll resets usage counters and extends the TTL for each supplied token ID.
func (p *TokenQuotaPool) RefreshAll(keys []string, ttl time.Duration) int {
	refreshed := 0
	deadline := time.Now().Add(ttl)
	for _, key := range keys {
		if key == "" {
			continue
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		p.counts[key] = 0
		p.expires[key] = deadline
		refreshed++
	}
	return refreshed
}

// QuotaSnapshot returns a copy of current per-token request counts.
func (p *TokenQuotaPool) QuotaSnapshot() map[string]int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make(map[string]int, len(p.counts))
	for k, v := range p.counts {
		out[k] = v
	}
	return out
}

// FetchRevocationList downloads a newline-delimited list of revoked token IDs.
func FetchRevocationList(ctx context.Context, client *http.Client, endpoint string) ([]string, error) {
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build revocation request: %w", err)
	}
	resp, err := client.Do(req)
	defer resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("fetch revocation list: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected revocation status: %d", resp.StatusCode)
	}
	var revoked []string
	scanner := bufio.NewScanner(io.LimitReader(resp.Body, maxRevocationListBytes))
	for scanner.Scan() {
		id := strings.TrimSpace(scanner.Text())
		if id != "" && !strings.HasPrefix(id, "#") {
			revoked = append(revoked, id)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read revocation list: %w", err)
	}
	return revoked, nil
}
