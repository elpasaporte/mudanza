package importcmd_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/elpasaporte/mudanza/internal/cmd/importcmd"
	"github.com/elpasaporte/mudanza/internal/domain/plan"
	"github.com/elpasaporte/mudanza/internal/infra/importer"
)

// export is a made-up Apple Passwords CSV; its passwords contain "SECRET".
const export = "Title,URL,Username,Password,Notes,OTPAuth\n" +
	"Example,https://example.com,alice,SECRET-1,SECRET note,\n" +
	"Shop,https://shop.example,bob,SECRET-2,,JBSWY3DPEHPK3PXP\n" +
	"Empty,https://empty.example,,,,\n"

// fake is a gopass that has one entry and records what it is asked.
type fake struct {
	calls   []string
	inserts map[string]string
	fail    string
}

var errFake = errors.New("gopass failed")

func (f *fake) Run(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
	call := strings.Join(args, " ")
	f.calls = append(f.calls, call)

	switch {
	case call == "ls --flat":
		return []byte("websites/shop.example/bob\n"), nil
	case call == "sync":
		return nil, nil
	case f.fail != "" && strings.HasSuffix(call, f.fail):
		return nil, errFake
	case strings.Contains(call, " insert "):
		if f.inserts == nil {
			f.inserts = map[string]string{}
		}

		f.inserts[args[len(args)-1]] = string(stdin)

		return nil, nil
	default:
		return nil, errFake
	}
}

func options(t *testing.T, policy plan.Policy, dryRun bool) importcmd.Options {
	t.Helper()

	file := filepath.Join(t.TempDir(), "export.csv")
	if err := os.WriteFile(file, []byte(export), 0o600); err != nil {
		t.Fatal(err)
	}

	format, err := importer.Lookup("apple")
	if err != nil {
		t.Fatal(err)
	}

	return importcmd.Options{Format: format, File: file, Prefix: "websites", Policy: policy, DryRun: dryRun}
}

func TestDryRun(t *testing.T) {
	t.Parallel()

	f := &fake{}

	var out bytes.Buffer
	if err := importcmd.Run(t.Context(), options(t, plan.Suffix, true), f, &out); err != nil {
		t.Fatal(err)
	}

	want := "create    websites/example.com/alice\n" +
		"create    websites/shop.example/bob-2 (instead of websites/shop.example/bob: " +
		"the store has the entry websites/shop.example/bob)\n" +
		"not imported: \"Empty\": it holds no password, username, one-time code or notes\n" +
		"2 to create, 0 to overwrite, 0 skipped, 1 items not imported\n"
	if out.String() != want {
		t.Errorf("output:\n%s\nwant\n%s", out.String(), want)
	}

	if strings.Join(f.calls, ";") != "ls --flat" {
		t.Errorf("a dry run ran %q", f.calls)
	}
}

func TestWrite(t *testing.T) {
	t.Parallel()

	f := &fake{}

	var out bytes.Buffer
	if err := importcmd.Run(t.Context(), options(t, plan.Overwrite, false), f, &out); err != nil {
		t.Fatal(err)
	}

	want := "sync;ls --flat;" +
		"--nosync insert --multiline -- websites/example.com/alice;" +
		"--nosync insert --multiline --force -- websites/shop.example/bob;sync"
	if got := strings.Join(f.calls, ";"); got != want {
		t.Errorf("calls\n got %q\nwant %q", got, want)
	}

	if f.inserts["websites/example.com/alice"] != "SECRET-1\nurl: https://example.com\nusername: alice\nSECRET note\n" {
		t.Errorf("inserted %q", f.inserts)
	}

	if strings.Contains(out.String(), "SECRET") || strings.Contains(out.String(), "JBSW") {
		t.Errorf("the report shows a secret:\n%s", out.String())
	}

	if !strings.HasSuffix(out.String(), "1 created, 1 overwritten, 0 skipped, 1 items not imported\n") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestSkipAndFail(t *testing.T) {
	t.Parallel()

	f := &fake{fail: "websites/example.com/alice"}
	opts := options(t, plan.Skip, false)
	opts.SkipSync = true

	var out bytes.Buffer

	err := importcmd.Run(t.Context(), opts, f, &out)
	if !errors.Is(err, importcmd.ErrWrites) || !errors.Is(err, errFake) {
		t.Errorf("err = %v", err)
	}

	if slices.Contains(f.calls, "sync") {
		t.Errorf("--no-sync ran %q", f.calls)
	}

	for _, want := range []string{
		"failed    websites/example.com/alice: ",
		"skip      websites/shop.example/bob (the store has this entry",
		"0 created, 0 overwritten, 1 skipped, 1 items not imported, 1 failed\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestBadInput(t *testing.T) {
	t.Parallel()

	opts := options(t, plan.Skip, true)
	opts.File = filepath.Join(t.TempDir(), "missing.csv")

	if err := importcmd.Run(t.Context(), opts, &fake{}, &bytes.Buffer{}); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: err = %v", err)
	}

	opts = options(t, plan.Skip, true)
	opts.Format, _ = importer.Lookup("cxf")

	if err := importcmd.Run(t.Context(), opts, &fake{}, &bytes.Buffer{}); !errors.Is(err, importer.ErrNotExport) {
		t.Errorf("wrong format: err = %v", err)
	}
}
