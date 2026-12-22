package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Attribution is derived from gateway authentication, never client metadata.
// TokenID is a public identifier independent of the secret and its digest.
type Attribution struct {
	GatewayUser string `json:"gateway_user,omitempty"`
	TokenID     string `json:"gateway_token_id,omitempty"`
}

// Scope separates personal credentials, shared access, anonymous traffic and
// historical records even when clients reuse the same session or response ID.
func (a Attribution) Scope() string {
	if a.TokenID != "" {
		return a.TokenID
	}
	return a.GatewayUser
}

type GatewayToken struct {
	Attribution
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
}

const GatewayTokenPrefix = "lum_pat_"
const maxPersonalTokens = 20

var ErrTokenLimit = errors.New("revoke an existing token before creating another (limit 20)")

type tokenIndex struct {
	file    os.FileInfo
	entries map[string]GatewayToken // SHA-256 digest of a random 256-bit bearer secret
}

// GatewayTokens has one writer (the dashboard). The gateway checks the file
// identity before each personal-token lookup, reloading only on replacement.
type GatewayTokens struct {
	path   string
	mu     sync.Mutex
	cached atomic.Pointer[tokenIndex]
}

func NewGatewayTokens(root string) *GatewayTokens {
	return &GatewayTokens{path: filepath.Join(root, "gateway_tokens.json")}
}

func (g *GatewayTokens) read() (*tokenIndex, error) {
	f, err := os.Open(g.path)
	if errors.Is(err, os.ErrNotExist) {
		return &tokenIndex{entries: make(map[string]GatewayToken)}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	var entries map[string]GatewayToken
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	if entries == nil {
		return nil, errors.New("invalid gateway token registry")
	}
	return &tokenIndex{file: info, entries: entries}, nil
}

func (g *GatewayTokens) index() (*tokenIndex, error) {
	info, err := os.Stat(g.path)
	if err != nil {
		return nil, err
	}
	matches := func(idx *tokenIndex) bool {
		return idx != nil && idx.file != nil && os.SameFile(info, idx.file) && info.ModTime().Equal(idx.file.ModTime()) && info.Size() == idx.file.Size()
	}
	if idx := g.cached.Load(); matches(idx) {
		return idx, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if idx := g.cached.Load(); matches(idx) {
		return idx, nil
	}
	idx, err := g.read()
	if err == nil {
		g.cached.Store(idx)
	}
	return idx, err
}

func digest(secret string) string {
	hash := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(hash[:])
}

func (g *GatewayTokens) Authenticate(secret string) (Attribution, bool) {
	if g == nil || len(secret) != len(GatewayTokenPrefix)+43 || !strings.HasPrefix(secret, GatewayTokenPrefix) {
		return Attribution{}, false
	}
	idx, err := g.index()
	if err != nil {
		return Attribution{}, false
	}
	token, ok := idx.entries[digest(secret)]
	if !ok || token.TokenID == "" || token.GatewayUser == "" || !time.Now().Before(token.Expires) {
		return Attribution{}, false
	}
	return token.Attribution, true
}

func (g *GatewayTokens) List(owner string) ([]GatewayToken, error) {
	return g.list(owner, false)
}

// ListAll returns active metadata for administrator oversight, never hashes or secrets.
func (g *GatewayTokens) ListAll() ([]GatewayToken, error) {
	return g.list("", true)
}

func (g *GatewayTokens) list(owner string, all bool) ([]GatewayToken, error) {
	idx, err := g.read()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var tokens []GatewayToken
	for _, entry := range idx.entries {
		if (all || entry.GatewayUser == owner) && now.Before(entry.Expires) {
			tokens = append(tokens, entry)
		}
	}
	sort.Slice(tokens, func(i, j int) bool { return tokens[i].Created.After(tokens[j].Created) })
	return tokens, nil
}

func (g *GatewayTokens) Issue(owner, name string) (string, error) {
	name = strings.TrimSpace(name)
	if owner == "" || len(name) == 0 || len(name) > 64 || strings.ContainsAny(name, "\r\n\x00") {
		return "", errors.New("invalid token name or owner")
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return "", err
	}
	secret := GatewayTokenPrefix + base64.RawURLEncoding.EncodeToString(key[:])
	err := g.update(func(entries map[string]GatewayToken) error {
		count := 0
		for _, t := range entries {
			if t.GatewayUser == owner {
				count++
			}
		}
		if count >= maxPersonalTokens {
			return ErrTokenLimit
		}
		now := time.Now().UTC()
		entries[digest(secret)] = GatewayToken{Attribution: Attribution{GatewayUser: owner, TokenID: rand.Text()}, Name: name, Created: now, Expires: now.Add(90 * 24 * time.Hour)}
		return nil
	})
	if err != nil {
		return "", err
	}
	return secret, nil
}

func (g *GatewayTokens) Revoke(owner, id string) error {
	return g.revoke(owner, id, false)
}

// RevokeAsAdmin removes a single token by its public ID across all accounts.
func (g *GatewayTokens) RevokeAsAdmin(id string) error {
	return g.revoke("", id, true)
}

func (g *GatewayTokens) revoke(owner, id string, admin bool) error {
	return g.update(func(entries map[string]GatewayToken) error {
		maps.DeleteFunc(entries, func(_ string, t GatewayToken) bool {
			return id != "" && t.TokenID == id && (admin || t.GatewayUser == owner)
		})
		return nil
	})
}

// Restrict revokes tokens for identities removed from the dashboard's
// configuration. Re-adding the identity does not reactivate old credentials.
func (g *GatewayTokens) Restrict(allowed map[string]bool) error {
	return g.update(func(entries map[string]GatewayToken) error {
		maps.DeleteFunc(entries, func(_ string, t GatewayToken) bool { return !allowed[t.GatewayUser] })
		return nil
	})
}

func (g *GatewayTokens) update(edit func(map[string]GatewayToken) error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	idx, err := g.read()
	if err != nil {
		return err
	}
	now := time.Now()
	before := maps.Clone(idx.entries)
	maps.DeleteFunc(idx.entries, func(_ string, t GatewayToken) bool { return !now.Before(t.Expires) })

	if err := edit(idx.entries); err != nil {
		return err
	}
	if maps.Equal(before, idx.entries) {
		return nil
	}
	dir := filepath.Dir(g.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".gateway-tokens-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := json.NewEncoder(tmp).Encode(idx.entries); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), g.path); err != nil {
		return err
	}
	g.cached.Store(nil)
	return syncDirectory(dir)
}
