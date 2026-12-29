// pqid issues and revokes internal IDs in a signed ledger on this machine.
package main

import (
	"errors"
	"fmt"
	"log"
	"os"

	"github.com/subunidades/pq-id/internal/ledger"
)

const usage = "usage: pqid issue ID | revoke ID | status ID | verify"

func run(dir string, args []string) (string, error) {
	verify := len(args) == 1 && args[0] == "verify"
	withID := len(args) == 2 && (args[0] == ledger.Issue || args[0] == ledger.Revoke || args[0] == "status")
	if !verify && !withID {
		return "", errors.New(usage)
	}
	l, err := ledger.OpenDir(dir)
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
