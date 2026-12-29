// pqid issues and revokes internal IDs in a signed ledger on this machine.
package main

import (
	"crypto/mldsa"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"

	"github.com/subunidades/pq-id/internal/ledger"
)

const usage = "usage: pqid issue ID | revoke ID | status ID | verify"

// loadKey reads the registrar key. It creates one only for a brand new ledger.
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

func run(dir string, args []string) (string, error) {
	verify := len(args) == 1 && args[0] == "verify"
	withID := len(args) == 2 && (args[0] == ledger.Issue || args[0] == ledger.Revoke || args[0] == "status")
	if !verify && !withID {
		return "", errors.New(usage)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	logPath := filepath.Join(dir, "ledger.jsonl")
	key, err := loadKey(filepath.Join(dir, "registrar.key"), logPath)
	if err != nil {
		return "", err
	}
	l, err := ledger.Open(logPath, key)
	if err != nil {
		return "", err
	}
	defer l.Close()
	switch {
	case verify:
		return fmt.Sprintf("OK: %d entries verified", len(l.Entries())), nil
	case args[0] == "status":
		if l.Active(args[1]) {
			return args[1] + " is active", nil
		}
		return args[1] + " is NOT active", nil
	}
	if err := l.Append(args[0], args[1]); err != nil {
		return "", err
	}
	return "done: " + args[0] + " " + args[1], nil
}

func main() {
	out, err := run("ledger-data", os.Args[1:])
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(out)
}
