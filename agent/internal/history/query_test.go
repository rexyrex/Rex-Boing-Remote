package history

import (
	"strings"
	"testing"
	"time"
)

// The history command shows a serve that started recently in its finest
// tier, not in a five-minute point whose window opened before it did.
func TestVitalsPreferTheFinerTier(t *testing.T) {
	r := NewRecorder(2, base)
	// 03:02 to 03:08: the five minutes ending 03:05 have closed.
	for d := 2*time.Minute + 2*time.Second; d <= 8*time.Minute; d += 2 * time.Second {
		r.Add(sample(ms(d), 0.3))
	}
	sel, err := Select(r.Export(), ms(-24*time.Hour), ms(8*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if v := sel.vitals(); v.Step != 2 {
		t.Errorf("chose the %g s tier for a serve 6 minutes old, want every sample", v.Step)
	}
	if text := sel.Text(time.UTC); !strings.Contains(text, "Vitals (every sample, 2 s apart)") {
		t.Errorf("the text does not show every sample:\n%s", text)
	}

	// Once the coarse tier holds windows the finer ones have let go of,
	// it reaches further back and is chosen.
	long := NewRecorder(2, base)
	for d := 2 * time.Second; d <= 6*time.Hour; d += 2 * time.Second {
		long.Add(sample(ms(d), 0.3))
	}
	sel, err = Select(long.Export(), ms(-24*time.Hour), ms(6*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if v := sel.vitals(); v.Step != 300 {
		t.Errorf("chose the %g s tier for 6 hours, want 5-minute means", v.Step)
	}
	// A range inside the finest tier's reach is shown from it.
	sel, _ = Select(long.Export(), ms(6*time.Hour-10*time.Minute), ms(6*time.Hour))
	if v := sel.vitals(); v.Step != 2 {
		t.Errorf("chose the %g s tier for the last 10 minutes, want every sample", v.Step)
	}
}

// A quarter hour with two processes under one pid lists each by its own
// numbers, and counts them as two.
func TestReusedPIDs(t *testing.T) {
	r := NewRecorder(2, base)
	first, second := row(7, "build", 300, 100, 0, 0), row(7, "sleep", 1, 5000, 0, 0)
	second.Start = first.Start + 1
	r.AddProcesses(processes(ms(time.Minute), first))
	r.AddProcesses(processes(ms(2*time.Minute), second))
	r.AddProcesses(processes(ms(16*time.Minute), row(1, "init", 0, 1, 0, 0)))
	sel, err := Select(r.Export(), ms(0), ms(15*time.Minute))
	if err != nil || len(sel.Usage) != 1 {
		t.Fatalf("%v, %d quarter hours", err, len(sel.Usage))
	}
	u := sel.Usage[0]
	if got := leaders(u, "cpu", func(r UsageRow) string { return r.Name }); got != "build, sleep" {
		t.Errorf("cpu leaders %q, want build, sleep", got)
	}
	if got := leaders(u, "memory", func(r UsageRow) string { return r.Name }); got != "sleep, build" {
		t.Errorf("memory leaders %q, want sleep, build", got)
	}
	sel.Usage[0].Rows[0].Name, sel.Usage[0].Rows[1].Name = "same", "same"
	if totals := sel.totals(); len(totals) != 1 || len(totals[0].pids) != 2 {
		t.Errorf("two processes under one pid count as %d", len(totals[0].pids))
	}
}
