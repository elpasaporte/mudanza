package gopass_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/elpasaporte/mudanza/internal/infra/gopass"
)

// runner answers from a map of joined arguments and records every call.
type runner struct {
	answers map[string]string
	calls   []string
	stdin   []string
}

var errUnknown = errors.New("unknown command")

func (r *runner) Run(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
	call := strings.Join(args, " ")
	r.calls = append(r.calls, call)
	r.stdin = append(r.stdin, string(stdin))

	answer, ok := r.answers[call]
	if !ok {
		return nil, errUnknown
	}

	return []byte(answer), nil
}

func TestStore(t *testing.T) {
	t.Parallel()

	r := &runner{answers: map[string]string{
		"ls --flat": "websites/example.com/alice\n\npasskeys/example.com/alice\n",
		"--nosync insert --multiline -- websites/a.com/bob":         "",
		"--nosync insert --multiline --force -- websites/a.com/bob": "",
		"sync": "",
	}}
	store := gopass.New(r)

	names, err := store.List(t.Context())
	if err != nil || !slices.Equal(names, []string{"websites/example.com/alice", "passkeys/example.com/alice"}) {
		t.Errorf("List = %v, %v", names, err)
	}

	for _, force := range []bool{false, true} {
		if err := store.Insert(t.Context(), "websites/a.com/bob", []byte("pw\n"), force); err != nil {
			t.Errorf("Insert(force=%v) = %v", force, err)
		}
	}

	if err := store.Sync(t.Context()); err != nil {
		t.Errorf("Sync = %v", err)
	}

	if r.stdin[1] != "pw\n" || r.stdin[0] != "" {
		t.Errorf("stdin = %q", r.stdin)
	}

	for _, call := range r.calls {
		if strings.Contains(call, "pw") {
			t.Errorf("a secret went into the arguments: %q", call)
		}
	}
}

func TestStoreFails(t *testing.T) {
	t.Parallel()

	store := gopass.New(&runner{})

	if err := store.Insert(t.Context(), "-x", nil, false); !errors.Is(err, errUnknown) {
		t.Errorf("Insert = %v", err)
	}

	if _, err := store.List(t.Context()); !errors.Is(err, errUnknown) {
		t.Errorf("List = %v", err)
	}

	if err := store.Sync(t.Context()); !errors.Is(err, errUnknown) {
		t.Errorf("Sync = %v", err)
	}
}

func fakeGopass(t *testing.T, script string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "gopass")

	err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700) //nolint:gosec // the fake must be executable
	if err != nil {
		t.Fatal(err)
	}

	return path
}

func TestExec(t *testing.T) {
	t.Parallel()

	bin := fakeGopass(t, `printf '%s|' "$@"; cat`)

	out, err := gopass.Exec{Binary: bin}.Run(t.Context(), []byte("secret\n"), "insert", "--", "a b")
	if err != nil || string(out) != "insert|--|a b|secret\n" {
		t.Errorf("Run = %q, %v", out, err)
	}
}

func TestExecFails(t *testing.T) {
	t.Parallel()

	bin := fakeGopass(t, "echo half; echo 'not overwriting your current secret' >&2; exit 3")

	out, err := gopass.Exec{Binary: bin}.Run(t.Context(), nil, "insert", "x")
	if !errors.Is(err, gopass.ErrGopass) || !strings.Contains(err.Error(), "not overwriting") || out != nil {
		t.Errorf("Run = %q, %v", out, err)
	}
}
