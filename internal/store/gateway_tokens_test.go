package store

import (
	"bytes"
	"errors"
	"os"
	"sync"
	"testing"
	"time"
)

func TestGatewayTokensAcrossProcesses(t *testing.T) {
	dir := t.TempDir()
	writer, reader := NewGatewayTokens(dir), NewGatewayTokens(dir)
	const owner = "github:101"
	secret, err := writer.Issue(owner, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	actor, ok := reader.Authenticate(secret)
	if !ok || actor.GatewayUser != owner || actor.TokenID == "" {
		t.Fatal("missing token attribution")
	}
	if _, ok := reader.Authenticate(secret + "x"); ok {
		t.Fatal("invalid credential accepted")
	}
	raw, err := os.ReadFile(writer.path)
	if err != nil || bytes.Contains(raw, []byte(secret)) || !bytes.Contains(raw, []byte(digest(secret))) {
		t.Fatal("expected only token digest and metadata")
	}
	info, err := os.Stat(writer.path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("registry must be private")
	}
	other, err := writer.Issue("google:101", "desktop")
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Revoke("google:101", actor.TokenID); err != nil {
		t.Fatal(err)
	}
	if _, ok := reader.Authenticate(secret); !ok {
		t.Fatal("another owner revoked token")
	}
	if err := writer.Restrict(map[string]bool{owner: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := reader.Authenticate(other); ok {
		t.Fatal("removed account still authorized")
	}
	if err := writer.Revoke(owner, actor.TokenID); err != nil {
		t.Fatal(err)
	}
	if _, ok := reader.Authenticate(secret); ok {
		t.Fatal("cached token survived revocation")
	}
}

func TestGatewayTokensExpireAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	g := NewGatewayTokens(dir)
	key, err := g.Issue("google:123", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := g.Authenticate(key); !ok {
		t.Fatal("new token failed")
	}
	if err := g.update(func(entries map[string]GatewayToken) error {
		entry := entries[digest(key)]
		entry.Expires = time.Now().Add(-time.Hour)
		entries[digest(key)] = entry
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok := g.Authenticate(key); ok {
		t.Fatal("expired token accepted")
	}
	key, err = g.Issue("google:123", "test 2")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := g.Authenticate(key); !ok {
		t.Fatal("new token failed")
	}
	if err := os.WriteFile(g.path, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := g.Authenticate(key); ok {
		t.Fatal("corrupt registry served cached credentials")
	}
	if _, err := g.Issue("local:admin", "test"); err == nil {
		t.Fatal("overwrote unreadable registry")
	}
}

func TestGatewayTokenLimitAndConcurrentCreation(t *testing.T) {
	g := NewGatewayTokens(t.TempDir())
	var wg sync.WaitGroup
	for range maxPersonalTokens {
		wg.Go(func() {
			if _, err := g.Issue("local:admin", "work"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if _, err := g.Issue("local:admin", "extra"); !errors.Is(err, ErrTokenLimit) {
		t.Fatal("expected per-user limit")
	}
	if _, err := g.Issue("github:100", "device"); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkGatewayTokenLookup(b *testing.B) {
	g := NewGatewayTokens(b.TempDir())
	secret, err := g.Issue("github:7", "benchmark")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := g.Authenticate(secret); !ok {
			b.Fatal("personal token lookup failed")
		}
	}
}
