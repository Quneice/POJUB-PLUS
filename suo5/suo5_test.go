package suo5

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAssetsMatchV220(t *testing.T) {
	cases := []struct {
		lang    string
		name    string
		marker  string
		wantSHA string
	}{
		{"php", "suo5.php", "<?php", phpAssetSHA256},
		{"jsp", "suo5.jsp", "<%@ page", jspAssetSHA256},
		{"aspx", "suo5.aspx", "<%@ Page", aspxAssetSHA256},
	}
	for _, c := range cases {
		name, data, err := Asset(c.lang)
		if err != nil {
			t.Fatalf("Asset(%q): %v", c.lang, err)
		}
		if name != c.name || !strings.HasPrefix(strings.TrimSpace(string(data)), c.marker) {
			t.Fatalf("Asset(%q) name=%q", c.lang, name)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != c.wantSHA {
			t.Fatalf("Asset(%q) hash mismatch", c.lang)
		}
	}
	if _, _, err := Asset("ruby"); err == nil {
		t.Fatal("unsupported lang should error")
	}
	lic, err := License()
	if err != nil || !strings.Contains(string(lic), "MIT License") {
		t.Fatalf("license missing: %v", err)
	}
}

func TestClientBinaryEnvOverride(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "fake-suo5")
	if err := os.WriteFile(fake, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envSuo5Bin, fake)
	got, err := ClientBinary(dir)
	if err != nil || got != fake {
		t.Fatalf("ClientBinary override = %q, %v", got, err)
	}
	t.Setenv(envSuo5Bin, filepath.Join(dir, "missing"))
	if _, err := ClientBinary(dir); err == nil || !strings.Contains(err.Error(), envSuo5Bin) {
		t.Fatalf("missing env binary should error readably: %v", err)
	}
}

func TestEnsureClientBinaryDownloadsOnDemand(t *testing.T) {
	payload := []byte("#!/bin/sh\necho suo5-stub\n")
	sum := sha256.Sum256(payload)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	t.Setenv(envSuo5Bin, "")
	t.Setenv(envSuo5DownloadURL, srv.URL+"/{bin}")
	t.Setenv(envSuo5SHA256, hex.EncodeToString(sum[:]))
	dir := t.TempDir()
	got, err := EnsureClientBinary(context.Background(), dir)
	if err != nil {
		t.Fatalf("EnsureClientBinary: %v", err)
	}
	data, err := os.ReadFile(got)
	if err != nil || string(data) != string(payload) {
		t.Fatalf("downloaded content mismatch: %v", err)
	}
	if hits != 1 {
		t.Fatalf("expected 1 download, got %d", hits)
	}
	// Cached second call must not hit the network.
	again, err := EnsureClientBinary(context.Background(), dir)
	if err != nil || again != got || hits != 1 {
		t.Fatalf("cache reuse failed: got=%q err=%v hits=%d", again, err, hits)
	}

	// Hash mismatch is rejected.
	t.Setenv(envSuo5SHA256, strings.Repeat("0", 64))
	dir2 := t.TempDir()
	if _, err := EnsureClientBinary(context.Background(), dir2); err == nil || !strings.Contains(err.Error(), "校验失败") {
		t.Fatalf("hash mismatch should fail: %v", err)
	}
}
