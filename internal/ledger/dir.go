package ledger

import (
	"crypto/mldsa"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// OpenDir opens the ledger and registrar key kept in dir.
// It creates a key only for a brand new ledger.
func OpenDir(dir string) (*Ledger, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	logPath := filepath.Join(dir, "ledger.jsonl")
	key, err := loadKey(filepath.Join(dir, "registrar.key"), logPath)
	if err != nil {
		return nil, err
	}
	return Open(logPath, key)
}

func loadKey(keyPath, logPath string) (*mldsa.PrivateKey, error) {
	seed, err := os.ReadFile(keyPath)
	if err == nil {
		return mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if _, err := os.Stat(logPath); !errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("ledger exists but its registrar key is missing")
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(key.Bytes())
	return key, errors.Join(err, f.Sync(), f.Close())
}
