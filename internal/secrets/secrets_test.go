package secrets

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSealOpen(t *testing.T) {
	b, err := Load("", filepath.Join(t.TempDir(), "k", "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := b.Seal([]byte("p8 key"), []byte("app_store"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := b.Open(sealed, []byte("app_store"))
	if err != nil || string(got) != "p8 key" {
		t.Fatalf("open: %q %v", got, err)
	}
	if _, err := b.Open(sealed, []byte("google_play")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong aad accepted: %v", err)
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := b.Open(sealed, []byte("app_store")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered data accepted: %v", err)
	}
}

func TestKeyFileCreatedOnceWith0600(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret.key")
	a, err := Load("", p)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	sealed, _ := a.Seal([]byte("x"), nil)
	b, err := Load("", p) // reload uses the same key
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(sealed, nil); err != nil {
		t.Fatalf("reloaded key cannot open: %v", err)
	}
}

func TestEnvKey(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := Load(key, "/nonexistent/should-not-be-created"); err != nil {
		t.Fatal(err)
	}
	if _, err := Load("c2hvcnQ=", ""); err == nil {
		t.Fatal("short key accepted")
	}
}
