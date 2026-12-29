// Package ledger is a signed, hash-linked log of internal identities.
// It has one writer (the registrar). It is not a distributed blockchain.
package ledger

import (
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"unicode/utf8"
)

const (
	Issue  = "issue"
	Revoke = "revoke"
)

// ErrRejected marks a change that the ledger rules do not allow.
var ErrRejected = errors.New("rejected")

var opts = &mldsa.Options{Context: "pq-id-ledger-v1"}

// Entry is one signed event. ID must be an opaque internal ID, never personal data.
type Entry struct {
	Seq    int
	Prev   []byte
	Action string
	ID     string
	Sig    []byte
}

func (e Entry) body() []byte {
	e.Sig = nil
	b, err := json.Marshal(e)
	if err != nil {
		panic(err) // cannot happen for these field types
	}
	return b
}

func (e Entry) hash() []byte {
	h := sha512.Sum384(append(e.body(), e.Sig...))
	return h[:]
}

// apply enforces the rules: an ID is issued once and revoked at most once.
func apply(active map[string]bool, action, id string) error {
	if id == "" || !utf8.ValidString(id) {
		return fmt.Errorf("%w: invalid ID", ErrRejected)
	}
	on, seen := active[id]
	switch {
	case action == Issue && !seen:
		active[id] = true
	case action == Revoke && on:
		active[id] = false
	default:
		return fmt.Errorf("%w: cannot %s ID %s", ErrRejected, action, id)
	}
	return nil
}

// Ledger is safe for concurrent use.
type Ledger struct {
	mu      sync.Mutex
	key     *mldsa.PrivateKey
	entries []Entry
	active  map[string]bool

	file   *os.File // nil for an in-memory ledger
	size   int64
	broken error // set when the file may no longer match memory
}

// New starts an empty ledger signed with key.
func New(key *mldsa.PrivateKey) *Ledger {
	return &Ledger{key: key, active: map[string]bool{}}
}

// Append checks, signs and records an event.
func (l *Ledger) Append(action, id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	next := map[string]bool{}
	if on, ok := l.active[id]; ok {
		next[id] = on
	}
	if err := apply(next, action, id); err != nil {
		return err
	}
	e := Entry{Seq: len(l.entries), Action: action, ID: id}
	if e.Seq > 0 {
		e.Prev = l.entries[e.Seq-1].hash()
	}
	sig, err := l.key.Sign(nil, e.body(), opts)
	if err != nil {
		return err
	}
	e.Sig = sig
	if err := l.save(e); err != nil {
		return err
	}
	l.entries = append(l.entries, e)
	l.active[id] = next[id]
	return nil
}

// Active reports whether id is issued and not revoked.
func (l *Ledger) Active(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.active[id]
}

// Revoked reports whether id was issued and then revoked.
func (l *Ledger) Revoked(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	on, seen := l.active[id]
	return seen && !on
}

// Entries returns a copy of the log.
func (l *Ledger) Entries() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := slices.Clone(l.entries)
	for i := range out {
		out[i].Prev = slices.Clone(out[i].Prev)
		out[i].Sig = slices.Clone(out[i].Sig)
	}
	return out
}

// Verify checks order, links, signatures and rules. It cannot detect entries
// cut from the end: compare the length with one you recorded elsewhere.
func Verify(pub *mldsa.PublicKey, entries []Entry) error {
	active := map[string]bool{}
	var prev []byte
	for i, e := range entries {
		if e.Seq != i || !slices.Equal(e.Prev, prev) {
			return fmt.Errorf("entry %d: broken chain", i)
		}
		if err := mldsa.Verify(pub, e.body(), e.Sig, opts); err != nil {
			return fmt.Errorf("entry %d: %w", i, err)
		}
		if err := apply(active, e.Action, e.ID); err != nil {
			return fmt.Errorf("entry %d: %w", i, err)
		}
		prev = e.hash()
	}
	return nil
}
