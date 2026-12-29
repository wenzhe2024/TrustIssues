package vault

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSealUnsealAndWrongPass(t *testing.T) {
	root := t.TempDir()
	boxDir := filepath.Join(root, "box")
	vaultPath := filepath.Join(root, "box.vault")
	if err := os.MkdirAll(boxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(boxDir, "notes.txt")
	if err := os.WriteFile(secret, []byte("top-secret-data"), 0o600); err != nil {
		t.Fatal(err)
	}

	pass := []byte("my-strong-access-pass")
	if err := Seal(boxDir, vaultPath, pass); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := os.Stat(secret); !os.IsNotExist(err) {
		t.Fatalf("plaintext file must be wiped after Seal")
	}

	if err := Unseal(vaultPath, boxDir, []byte("wrong-pass")); err == nil {
		t.Fatalf("Unseal with wrong pass must fail")
	}

	if err := Unseal(vaultPath, boxDir, pass); err != nil {
		t.Fatalf("Unseal: %v", err)
	}
	got, err := os.ReadFile(secret)
	if err != nil {
		t.Fatalf("read unsealed secret: %v", err)
	}
	if string(got) != "top-secret-data" {
		t.Fatalf("got %q, want %q", string(got), "top-secret-data")
	}
}
