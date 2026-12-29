package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateHashVerifyAndZero(t *testing.T) {
	pass, err := GeneratePass()
	if err != nil {
		t.Fatalf("GeneratePass: %v", err)
	}
	if len(pass) < 24 {
		t.Fatalf("pass too short: %d", len(pass))
	}
	hash, err := HashPass(pass)
	if err != nil {
		t.Fatalf("HashPass: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected hash prefix: %s", hash)
	}
	if strings.Contains(hash, string(pass)) {
		t.Fatalf("hash must not contain plaintext pass")
	}

	ok, err := VerifyHash(hash, pass)
	if err != nil || !ok {
		t.Fatalf("VerifyHash valid pass failed: ok=%v err=%v", ok, err)
	}

	ok, err = VerifyHash(hash, []byte("wrong-pass"))
	if err != nil || ok {
		t.Fatalf("VerifyHash wrong pass must fail: ok=%v err=%v", ok, err)
	}

	clear(pass)
	for i, b := range pass {
		if b != 0 {
			t.Fatalf("byte %d not zeroed: %d", i, b)
		}
	}

	dir := t.TempDir()
	hp := filepath.Join(dir, "pass.hash")
	if err := StoreHash(hp, hash); err != nil {
		t.Fatalf("StoreHash: %v", err)
	}
	st, err := os.Stat(hp)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", st.Mode().Perm())
	}
}
