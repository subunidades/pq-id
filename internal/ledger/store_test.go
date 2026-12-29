package ledger

import (
	"bytes"
	"crypto/mldsa"
	"os"
	"path/filepath"
	"testing"
)

func TestStore(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "log")
	l, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(Issue, "emp-001"); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, key); err == nil {
		t.Fatal("opened twice")
	}
	l.Close()
	if l.Append(Revoke, "emp-001") == nil {
		t.Fatal("appended after close")
	}

	l, err = Open(path, key)
	if err != nil || !l.Active("emp-001") {
		t.Fatalf("not restored: %v", err)
	}
	if err := l.Append(Revoke, "emp-001"); err != nil {
		t.Fatal(err)
	}
	l.Close()

	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{
		"edited":    bytes.Replace(good, []byte("emp-001"), []byte("emp-999"), 1),
		"cut short": good[:len(good)-10],
	} {
		if err := os.WriteFile(path, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path, key); err == nil {
			t.Fatalf("%s file accepted", name)
		}
	}
}
