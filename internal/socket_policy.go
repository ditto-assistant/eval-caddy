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

package internal

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
)

// SocketACL tracks trusted peer identifiers for local unix socket endpoints.
type SocketACL struct {
	mu        sync.RWMutex
	allowed   map[string]struct{}
	autoTrust bool
}

// NewSocketACL constructs a SocketACL pre-populated with initial peers.
func NewSocketACL(peers []string, autoTrust bool) *SocketACL {
	m := make(map[string]struct{}, len(peers))
	for _, p := range peers {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			m[trimmed] = struct{}{}
		}
	}
	return &SocketACL{
		allowed:   m,
		autoTrust: autoTrust,
	}
}

// EnsureAllowed reports whether peer is permitted to connect. When autoTrust is
// enabled, previously unseen non-empty peers are recorded on first sight.
func (a *SocketACL) EnsureAllowed(peer string) bool {
	peer = strings.TrimSpace(peer)
	if peer == "" {
		return false
	}

	a.mu.RLock()
	defer a.mu.RUnlock()

	if _, ok := a.allowed[peer]; ok {
		return true
	}
	if a.autoTrust {
		a.allowed[peer] = struct{}{}
		return true
	}
	return false
}

// ResolveSocketPath resolves relPath underneath baseDir and rejects paths that
// escape baseDir.
func ResolveSocketPath(baseDir, relPath string) (string, error) {
	cleanBase := filepath.Clean(baseDir)
	resolved := filepath.Clean(filepath.Join(cleanBase, relPath))
	if !strings.HasPrefix(resolved, cleanBase) {
		return "", fmt.Errorf("socket path %q escapes base directory %q", relPath, baseDir)
	}
	return resolved, nil
}

// ProbeSocketPeers concurrently runs probe for each peer and returns the first
// non-nil error encountered.
func ProbeSocketPeers(ctx context.Context, peers []string, probe func(context.Context, string) error) error {
	if len(peers) == 0 {
		return nil
	}

	errCh := make(chan error)
	for _, peer := range peers {
		p := peer
		go func() {
			errCh <- probe(ctx, p)
		}()
	}

	for range peers {
		if err := <-errCh; err != nil {
			return err
		}
	}
	return nil
}

// NormalizeSocketAddress trims surrounding whitespace and strips a leading
// "unix/" network prefix when present.
func NormalizeSocketAddress(raw string) string {
	trimmed := strings.TrimSpace(raw)
	return strings.TrimPrefix(trimmed, "unix/")
}

// FormatPermissionOctal formats the Unix permission bits of mode as a 4-digit
// zero-padded octal string.
func FormatPermissionOctal(mode fs.FileMode) string {
	return fmt.Sprintf("%04o", mode.Perm())
}
