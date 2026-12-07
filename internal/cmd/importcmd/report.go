package importcmd

import (
	"fmt"
	"io"
	"strings"

	"github.com/elpasaporte/mudanza/internal/domain/entry"
	"github.com/elpasaporte/mudanza/internal/domain/plan"
)

// reporter prints the plan and its outcome. It names entries and the export's
// items, and never prints a secret.
type reporter struct {
	out    io.Writer
	dryRun bool
	counts map[plan.Action]int
	failed int
	err    error
}

func (r *reporter) printf(format string, args ...any) {
	if r.err != nil {
		return
	}

	_, r.err = fmt.Fprintf(r.out, format, args...)
}

// step prints one step of the plan.
func (r *reporter) step(step plan.Step) {
	r.counts[step.Action]++

	line := fmt.Sprintf("%-9s %s", step.Action, step.Entry.Name)

	switch {
	case step.Wanted != "":
		line += " (instead of " + step.Wanted + ": " + step.Reason + ")"
	case step.Reason != "":
		line += " (" + step.Reason + ")"
	}

	if step.Entry.Kind == entry.KindPasskey {
		line += " [passkey]"
	}

	r.printf("%s\n", line)
}

// result prints a step that was carried out.
func (r *reporter) result(res plan.Result) {
	if res.Err != nil {
		r.failed++
		r.printf("failed    %s: %v\n", res.Step.Entry.Name, res.Err)

		return
	}

	r.step(res.Step)
}

// summary prints the items that were not imported and the totals.
func (r *reporter) summary(skipped []entry.Skipped) {
	for _, s := range skipped {
		r.printf("not imported: %q: %s\n", s.Title, s.Reason)
	}

	created, overwritten := "created", "overwritten"
	if r.dryRun {
		created, overwritten = "to create", "to overwrite"
	}

	parts := []string{
		fmt.Sprintf("%d %s", r.counts[plan.Create], created),
		fmt.Sprintf("%d %s", r.counts[plan.Replace], overwritten),
		fmt.Sprintf("%d skipped", r.counts[plan.Leave]),
		fmt.Sprintf("%d items not imported", len(skipped)),
	}

	if r.failed > 0 {
		parts = append(parts, fmt.Sprintf("%d failed", r.failed))
	}

	r.printf("%s\n", strings.Join(parts, ", "))
}
