package plan_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/elpasaporte/mudanza/internal/domain/entry"
	"github.com/elpasaporte/mudanza/internal/domain/plan"
	"github.com/elpasaporte/mudanza/internal/domain/secret"
)

func entries() []entry.Entry {
	return []entry.Entry{
		{Name: "websites/a.com/alice", Body: secret.Bytes("one\n")},
		{Name: "websites/b.com/bob", Body: secret.Bytes("two\n")},
		{Name: "websites/A.com/alice", Body: secret.Bytes("three\n")},
		{Name: "websites/b.com/bob", Body: secret.Bytes("two\n")},
		{Name: "websites/c.com/carol", Body: secret.Bytes("four\n")},
	}
}

// summary is each step as "action name".
func summary(steps []plan.Step) string {
	parts := make([]string, 0, len(steps))
	for _, s := range steps {
		parts = append(parts, string(s.Action)+" "+s.Entry.Name)
	}

	return strings.Join(parts, ", ")
}

func TestMake(t *testing.T) {
	t.Parallel()

	existing := []string{"websites/a.com/alice-2", "Websites/C.com/carol"}

	for policy, want := range map[plan.Policy]string{
		plan.Skip: "create websites/a.com/alice, create websites/b.com/bob, create websites/A.com/alice-3, " +
			"skip websites/b.com/bob, skip websites/c.com/carol",
		plan.Suffix: "create websites/a.com/alice, create websites/b.com/bob, create websites/A.com/alice-3, " +
			"skip websites/b.com/bob, create websites/c.com/carol-2",
		plan.Overwrite: "create websites/a.com/alice, create websites/b.com/bob, create websites/A.com/alice-3, " +
			"skip websites/b.com/bob, overwrite websites/c.com/carol",
	} {
		steps := plan.Make(entries(), existing, policy)
		if got := summary(steps); got != want {
			t.Errorf("%s:\n got %s\nwant %s", policy, got, want)
		}

		if steps[2].Wanted != "websites/A.com/alice" || steps[3].Reason == "" {
			t.Errorf("%s: rename or duplicate not explained: %+v %+v", policy, steps[2], steps[3])
		}
	}
}

func TestParsePolicy(t *testing.T) {
	t.Parallel()

	if p, err := plan.ParsePolicy("suffix"); p != plan.Suffix || err != nil {
		t.Errorf("ParsePolicy(suffix) = %q, %v", p, err)
	}

	if _, err := plan.ParsePolicy("merge"); !errors.Is(err, plan.ErrPolicy) {
		t.Errorf("ParsePolicy(merge) err = %v", err)
	}
}

var errFull = errors.New("disk full")

type writer struct {
	calls []string
}

func (w *writer) Insert(_ context.Context, name string, body []byte, force bool) error {
	w.calls = append(w.calls, name+"|"+string(body)+"|"+map[bool]string{true: "force", false: ""}[force])
	if strings.Contains(name, "b.com") {
		return errFull
	}

	return nil
}

func TestApply(t *testing.T) {
	t.Parallel()

	steps := plan.Make(entries(), []string{"websites/c.com/carol"}, plan.Overwrite)
	bodies := make([]secret.Bytes, 0, len(steps))

	for _, s := range steps {
		bodies = append(bodies, s.Entry.Body)
	}

	w := &writer{}

	var results []plan.Result

	err := plan.Apply(t.Context(), w, steps, func(r plan.Result) { results = append(results, r) })
	if !errors.Is(err, errFull) || !strings.Contains(err.Error(), "websites/b.com/bob") {
		t.Errorf("Apply err = %v", err)
	}

	want := "websites/a.com/alice|one\n|, websites/b.com/bob|two\n|, websites/A.com/alice-2|three\n|, " +
		"websites/c.com/carol|four\n|force"
	if got := strings.Join(w.calls, ", "); got != want {
		t.Errorf("calls:\n got %q\nwant %q", got, want)
	}

	if len(results) != len(steps) || results[1].Err == nil || results[0].Err != nil {
		t.Errorf("results = %+v", results)
	}

	for _, b := range bodies {
		if strings.Trim(string(b), "\x00") != "" {
			t.Errorf("Apply left %q", b)
		}
	}
}

func TestApplyStopsWhenCancelled(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	w := &writer{}

	err := plan.Apply(ctx, w, plan.Make(entries()[:1], nil, plan.Skip), func(plan.Result) {})
	if !errors.Is(err, context.Canceled) || len(w.calls) != 0 {
		t.Errorf("Apply after cancel: %v, %v", err, w.calls)
	}
}
