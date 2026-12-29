package ledger

import (
	"crypto/mldsa"
	"testing"
)

func TestLedger(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	l := New(key)
	for _, s := range []struct {
		action, id string
		ok         bool
	}{
		{Issue, "emp-001", true}, {Issue, "emp-001", false}, {Revoke, "emp-002", false},
		{Issue, "emp-002", true}, {Revoke, "emp-001", true}, {Issue, "emp-001", false}, {"delete", "emp-002", false},
	} {
		if err := l.Append(s.action, s.id); (err == nil) != s.ok {
			t.Fatalf("%s %s: %v", s.action, s.id, err)
		}
	}
	if l.Active("emp-001") || !l.Active("emp-002") {
		t.Fatal("wrong state")
	}
	pub := key.PublicKey()
	if err := Verify(pub, l.Entries()); err != nil {
		t.Fatal(err)
	}
	edited := l.Entries()
	edited[0].ID = "emp-999"
	removed := l.Entries()[1:]
	for name, bad := range map[string][]Entry{"edited": edited, "removed": removed} {
		if Verify(pub, bad) == nil {
			t.Fatalf("%s log accepted", name)
		}
	}
}
