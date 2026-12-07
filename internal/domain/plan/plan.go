// Package plan decides what happens to each entry of an import: written,
// written under another name, written over an existing entry, or skipped.
// It also carries the plan out against a store.
package plan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/elpasaporte/mudanza/internal/domain/entry"
)

// Policy is what to do with an entry whose name the store has already.
type Policy string

const (
	// Skip leaves the existing entry alone and does not import the new one.
	Skip Policy = "skip"
	// Suffix imports the new entry under the name with -2, -3, ... added.
	Suffix Policy = "suffix"
	// Overwrite replaces the existing entry.
	Overwrite Policy = "overwrite"
)

// ErrPolicy is returned for a conflict policy that does not exist.
var ErrPolicy = errors.New("unknown conflict policy")

// ParsePolicy reads a policy from its name.
func ParsePolicy(name string) (Policy, error) {
	switch p := Policy(name); p {
	case Skip, Suffix, Overwrite:
		return p, nil
	default:
		return "", fmt.Errorf("%w %q: use %s, %s or %s", ErrPolicy, name, Skip, Suffix, Overwrite)
	}
}

// Action is what a step does.
type Action string

const (
	// Create writes a new entry.
	Create Action = "create"
	// Replace writes over an existing entry.
	Replace Action = "overwrite"
	// Leave writes nothing.
	Leave Action = "skip"
)

// Step is one entry and what happens to it.
type Step struct {
	Entry  entry.Entry
	Action Action
	// Wanted is the name the entry would have had, when the step renames it.
	Wanted string
	// Reason says why a step skips or renames its entry.
	Reason string
}

// Make plans the entries against the names the store has already. Names are
// compared without case, since a store on macOS lives on a file system that
// ignores it. Two entries of the import with one name are both kept: the
// second is renamed, unless it is the same as the first.
func Make(entries []entry.Entry, existing []string, policy Policy) []Step {
	taken := map[string]bool{}
	for _, name := range existing {
		taken[fold(name)] = true
	}

	planned := map[string]int{}
	steps := make([]Step, 0, len(entries))

	for _, e := range entries {
		step := Step{Entry: e, Action: Create, Wanted: "", Reason: ""}

		if first, ok := planned[fold(e.Name)]; ok {
			if bytes.Equal(steps[first].Entry.Body, e.Body) {
				step.Action = Leave
				step.Reason = "the same as " + steps[first].Entry.Name + " in this export"
				steps = append(steps, step)

				continue
			}

			rename(&step, taken, planned, "another item of this export has this name")
		} else if taken[fold(e.Name)] {
			switch policy {
			case Skip:
				step.Action = Leave
				step.Reason = "the store has this entry; --on-conflict suffix or overwrite imports it"
			case Suffix:
				rename(&step, taken, planned, "the store has the entry "+e.Name)
			case Overwrite:
				step.Action = Replace
			}
		}

		if step.Action != Leave {
			planned[fold(step.Entry.Name)] = len(steps)
		}

		steps = append(steps, step)
	}

	return steps
}

// rename gives the step's entry the first name with a free -N suffix.
func rename(step *Step, taken map[string]bool, planned map[string]int, reason string) {
	for n := 2; ; n++ {
		name := step.Entry.Name + "-" + strconv.Itoa(n)
		if _, ok := planned[fold(name)]; ok || taken[fold(name)] {
			continue
		}

		step.Wanted = step.Entry.Name
		step.Entry.Name = name
		step.Reason = reason

		return
	}
}

func fold(name string) string {
	return strings.ToLower(name)
}

// Writer is a store that entries can be written to.
type Writer interface {
	// Insert writes body to the entry name. It writes over an entry that
	// exists only when force is true.
	Insert(ctx context.Context, name string, body []byte, force bool) error
}

// Result is what happened to a step that was carried out.
type Result struct {
	Step Step
	Err  error
}

// Apply writes the entries of the steps that create or overwrite one, in
// order, and wipes every body. A failed write does not stop the others; each
// one's result is passed to report.
func Apply(ctx context.Context, store Writer, steps []Step, report func(Result)) error {
	var errs []error

	for _, step := range steps {
		if step.Action == Leave {
			step.Entry.Body.Wipe()
			report(Result{Step: step, Err: nil})

			continue
		}

		err := ctx.Err()
		if err == nil {
			err = store.Insert(ctx, step.Entry.Name, step.Entry.Body, step.Action == Replace)
		}

		step.Entry.Body.Wipe()

		if err != nil {
			err = fmt.Errorf("%s: %w", step.Entry.Name, err)
			errs = append(errs, err)
		}

		report(Result{Step: step, Err: err})
	}

	return errors.Join(errs...)
}
