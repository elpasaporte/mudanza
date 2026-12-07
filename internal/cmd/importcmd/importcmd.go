// Package importcmd is the import command: it reads an export, plans the
// entries against the store, and writes them through gopass.
package importcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/elpasaporte/mudanza/internal/domain/entry"
	"github.com/elpasaporte/mudanza/internal/domain/naming"
	"github.com/elpasaporte/mudanza/internal/domain/plan"
	"github.com/elpasaporte/mudanza/internal/infra/gopass"
	"github.com/elpasaporte/mudanza/internal/infra/importer"
)

// Name is the name of the command.
const Name = "import"

// ErrArgs is returned when the command does not get exactly one file.
var ErrArgs = errors.New("give the export file as the one argument")

// ErrWrites is returned when some entries could not be written.
var ErrWrites = errors.New("some entries were not written")

// Options are what the flags set.
type Options struct {
	Format   importer.Format
	File     string
	Prefix   string
	Policy   plan.Policy
	DryRun   bool
	SkipSync bool
}

// Command returns the import command.
func Command() *cli.Command {
	formats := make([]string, 0, len(importer.Formats()))
	for _, f := range importer.Formats() {
		formats = append(formats, "  "+f.Name+": "+f.Usage)
	}

	return &cli.Command{
		Name:      Name,
		Usage:     "import an export file into the gopass store",
		ArgsUsage: "<export file>",
		Description: "Formats:\n" + strings.Join(formats, "\n") + "\n\n" +
			"Logins go to <prefix>/<domain>/<username>, passkeys to passkeys/<rp-id>/<account>.\n" +
			"--dry-run prints the plan, entry names only, and writes nothing.",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:     "from",
				Aliases:  []string{"f"},
				Usage:    "the export's format: " + strings.Join(importer.Names(), ", "),
				Required: true,
			},
			&cli.BoolFlag{
				Name:    "dry-run",
				Aliases: []string{"n"},
				Usage:   "print what would be written, by entry name, and write nothing",
			},
			&cli.StringFlag{
				Name:  "on-conflict",
				Usage: "when the store has the entry already: skip, suffix (name-2) or overwrite",
				Value: string(plan.Skip),
			},
			&cli.StringFlag{
				Name:  "prefix",
				Usage: "the folder logins go to",
				Value: naming.DefaultPrefix,
			},
			&cli.BoolFlag{
				Name:  "no-sync",
				Usage: "do not run gopass sync before and after the import",
			},
			&cli.StringFlag{
				Name:    "gopass",
				Usage:   "the gopass binary",
				Value:   "gopass",
				Sources: cli.EnvVars("MUDANZA_GOPASS"),
			},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			opts, err := options(cmd)
			if err != nil {
				return err
			}

			return Run(ctx, opts, gopass.Exec{Binary: cmd.String("gopass")}, cmd.Root().Writer)
		},
	}
}

func options(cmd *cli.Command) (Options, error) {
	if cmd.Args().Len() != 1 {
		return Options{}, ErrArgs
	}

	format, err := importer.Lookup(cmd.String("from"))
	if err != nil {
		return Options{}, fmt.Errorf("--from: %w", err)
	}

	policy, err := plan.ParsePolicy(cmd.String("on-conflict"))
	if err != nil {
		return Options{}, fmt.Errorf("--on-conflict: %w", err)
	}

	return Options{
		Format:   format,
		File:     cmd.Args().First(),
		Prefix:   naming.Prefix(cmd.String("prefix")),
		Policy:   policy,
		DryRun:   cmd.Bool("dry-run"),
		SkipSync: cmd.Bool("no-sync"),
	}, nil
}

// Run imports the file of opts into the store gopass runs, and reports to
// out by entry name only.
func Run(ctx context.Context, opts Options, runner gopass.Runner, out io.Writer) error {
	data, err := os.ReadFile(opts.File)
	defer clear(data)

	if err != nil {
		return fmt.Errorf("reading the export: %w", err)
	}

	imp, err := opts.Format.Read(data)
	if err != nil {
		return fmt.Errorf("%s: %w", opts.File, err)
	}
	defer imp.Wipe()

	entries := imp.Entries(opts.Prefix)
	store := gopass.New(runner)
	sync := !opts.DryRun && !opts.SkipSync
	r := &reporter{out: out, dryRun: opts.DryRun, counts: map[plan.Action]int{}, failed: 0, err: nil}

	steps, err := prepare(ctx, store, entries, opts.Policy, sync)
	if err != nil {
		return err
	}

	if opts.DryRun {
		for _, step := range steps {
			r.step(step)
			step.Entry.Body.Wipe()
		}

		r.summary(imp.Skipped)

		return r.err
	}

	return write(ctx, store, steps, r, imp.Skipped, sync)
}

// prepare pulls the store when sync is true and plans the entries against
// its names. It wipes the entries when it fails.
func prepare(
	ctx context.Context, store *gopass.Store, entries []entry.Entry, policy plan.Policy, sync bool,
) ([]plan.Step, error) {
	existing, err := func() ([]string, error) {
		if sync {
			if err := store.Sync(ctx); err != nil {
				return nil, err
			}
		}

		return store.List(ctx)
	}()
	if err != nil {
		for _, e := range entries {
			e.Body.Wipe()
		}

		return nil, err
	}

	return plan.Make(entries, existing, policy), nil
}

// write carries out the steps and pushes once at the end when sync is true.
func write(
	ctx context.Context, store *gopass.Store, steps []plan.Step, r *reporter, skipped []entry.Skipped, sync bool,
) error {
	writeErr := plan.Apply(ctx, store, steps, r.result)
	r.summary(skipped)

	if writeErr != nil {
		writeErr = fmt.Errorf("%w: %w", ErrWrites, writeErr)
	}

	if sync {
		if err := store.Sync(ctx); err != nil {
			return errors.Join(writeErr, err)
		}
	}

	return errors.Join(writeErr, r.err)
}
