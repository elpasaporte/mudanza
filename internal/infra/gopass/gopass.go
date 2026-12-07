// Package gopass writes entries through the gopass binary. mudanza does no
// cryptography of its own: gopass encrypts every entry for all the recipients
// of its folder, commits it, and pushes it.
package gopass

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// ErrGopass is returned when gopass exits with an error.
var ErrGopass = errors.New("gopass failed")

// Runner runs gopass with args, with stdin on its standard input, and returns
// what it wrote to stdout.
type Runner interface {
	Run(ctx context.Context, stdin []byte, args ...string) ([]byte, error)
}

// Store lists and writes entries with a Runner.
type Store struct {
	runner Runner
}

// New returns a Store that runs gopass through runner.
func New(runner Runner) *Store {
	return &Store{runner: runner}
}

// List returns every entry name, as `gopass ls --flat` prints them.
func (s *Store) List(ctx context.Context) ([]string, error) {
	out, err := s.runner.Run(ctx, nil, "ls", "--flat")
	if err != nil {
		return nil, fmt.Errorf("listing the store: %w", err)
	}

	var names []string

	for line := range strings.Lines(string(out)) {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}

	return names, nil
}

// Insert writes body to the entry name with `gopass insert --multiline`.
// The body goes to gopass on stdin, never in an argument, where other users
// of the machine could read it. gopass refuses to write over an entry that
// exists unless force is true. The write is committed but not pushed: Sync
// pushes once at the end.
func (s *Store) Insert(ctx context.Context, name string, body []byte, force bool) error {
	args := []string{"--nosync", "insert", "--multiline"}
	if force {
		args = append(args, "--force")
	}

	args = append(args, "--", name)

	if _, err := s.runner.Run(ctx, body, args...); err != nil {
		return fmt.Errorf("inserting: %w", err)
	}

	return nil
}

// Sync pulls the store's remote and pushes to it, with `gopass sync`.
func (s *Store) Sync(ctx context.Context) error {
	if _, err := s.runner.Run(ctx, nil, "sync"); err != nil {
		return fmt.Errorf("syncing the store: %w", err)
	}

	return nil
}

// Exec runs the gopass binary.
type Exec struct {
	// Binary is the gopass executable, a name on PATH or a path.
	Binary string
}

// maxStderr bounds how much of gopass's error output is kept for a message.
const maxStderr = 512

// Run starts gopass, feeds it stdin, and returns its output. gopass's error
// output goes into the error.
func (e Exec) Run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(ctx, e.Binary, args...) //nolint:gosec // runs the gopass the user chose, never a shell
	cmd.Stdin = bytes.NewReader(stdin)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		message := strings.TrimSpace(stderr.String())
		if len(message) > maxStderr {
			message = message[:maxStderr]
		}

		return nil, fmt.Errorf("%w: %s: %w", ErrGopass, message, err)
	}

	return stdout.Bytes(), nil
}
