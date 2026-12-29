package ledger

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// Open loads the ledger at path, creating it if needed, and verifies it.
// Only one process can hold a ledger open at a time.
func Open(path string, key *mldsa.PrivateKey) (*Ledger, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	l := New(key)
	if err := l.load(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return l, nil
}

func (l *Ledger) load(f *os.File) error {
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("ledger is in use: %w", err)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		return errors.New("last entry is incomplete")
	}
	for _, line := range bytes.SplitAfter(data, []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return fmt.Errorf("entry %d: %w", len(l.entries), err)
		}
		l.entries = append(l.entries, e)
	}
	if err := Verify(l.key.PublicKey(), l.entries); err != nil {
		return err
	}
	for _, e := range l.entries {
		l.active[e.ID] = e.Action == Issue
	}
	l.file, l.size = f, int64(len(data))
	return nil
}

// save writes one entry and waits until it is on disk. The caller holds l.mu.
func (l *Ledger) save(e Entry) error {
	if l.broken != nil {
		return l.broken
	}
	if l.file == nil {
		return nil
	}
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if _, err = l.file.Write(line); err == nil {
		err = l.file.Sync()
	}
	if err != nil {
		l.broken = fmt.Errorf("ledger write failed, reopen it: %w", err)
		return errors.Join(l.broken, l.file.Truncate(l.size))
	}
	l.size += int64(len(line))
	return nil
}

// Close releases the file. The ledger cannot be appended to afterwards.
func (l *Ledger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	l.broken = errors.New("ledger is closed")
	return l.file.Close()
}
