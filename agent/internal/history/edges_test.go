package history

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/wire"
)

// A clock that steps back a little costs only the points it overwrites:
// the open windows are folded again from the finest tier, so they end as
// if the step had replaced those points.
func TestSmallClockStepKeepsOpenWindows(t *testing.T) {
	cpu := func(i int) float64 { return float64(i%7) / 7 }
	stepped, truth := NewRecorder(2, base), NewRecorder(2, base)
	for i := 1; i <= 200; i++ { // to 400 s: inside the windows ending at 420 s and 600 s
		stepped.Add(sample(ms(time.Duration(i)*2*time.Second), cpu(i)))
		if i < 200 {
			truth.Add(sample(ms(time.Duration(i)*2*time.Second), cpu(i)))
		}
	}
	// The clock steps back 2 s: the next sample lands on 400 s again.
	for i := 200; i <= 400; i++ {
		stepped.Add(sample(ms(time.Duration(i)*2*time.Second), 1-cpu(i)))
		truth.Add(sample(ms(time.Duration(i)*2*time.Second), 1-cpu(i)))
	}
	if got, want := stepped.Message(0), truth.Message(0); string(got) != string(want) {
		t.Errorf("after a 2 s step back the rings differ:\n got %s\nwant %s", got, want)
	}
}

// A window that closed while serve was down is in the file serve saves
// right after it starts again, before any new sample closes it.
func TestLoadClosesWindowsThatEnded(t *testing.T) {
	r := NewRecorder(2, base)
	for i := 1; i <= 200; i++ {
		r.Add(sample(ms(time.Duration(i)*2*time.Second), 0.5))
	}
	back := NewRecorder(2, base)
	if err := back.Load(r.Export(), base.Add(400*time.Second+20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	again := NewRecorder(2, base)
	if err := again.Load(back.Export(), base.Add(400*time.Second+20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := again.medium.last(); got != ms(420*time.Second) {
		t.Errorf("medium ends at %v, want the half minute ending 03:07:00", time.UnixMilli(got).UTC())
	}
	if got := again.coarse.last(); got != ms(600*time.Second) {
		t.Errorf("coarse ends at %v, want the five minutes ending 03:10:00", time.UnixMilli(got).UTC())
	}
	if n := len(again.coarse.points); n == 0 || again.coarse.points[n-1].V[CPU] != 0.5 {
		t.Errorf("the closed window lost its points: %+v", again.coarse.points)
	}
}

// A clock that steps back to the very start of a quarter hour still keeps
// one table per quarter hour, in time order.
func TestProcessTablesStepBackToABoundary(t *testing.T) {
	r := NewRecorder(2, base)
	for _, at := range []time.Duration{16 * time.Minute, 20 * time.Minute, 15 * time.Minute, 15*time.Minute + 10*time.Second,
		31 * time.Minute, 47 * time.Minute} {
		r.AddProcesses(processes(ms(at), row(1, "a", 10, 100, 0, 0)))
	}
	tables := append(append([]wire.Processes(nil), r.procs...), *r.procBest)
	for i := 1; i < len(tables); i++ {
		a, b := tables[i-1].SampledAt, tables[i].SampledAt
		if b <= a || bucketEnd(a, ProcessStep) == bucketEnd(b, ProcessStep) {
			t.Fatalf("tables out of order or two in a quarter hour: %v then %v", time.UnixMilli(a).UTC(), time.UnixMilli(b).UTC())
		}
	}
}

// Cutting the retention lets go of the tables and usage it dropped.
func TestShorterRetentionFreesWhatItDrops(t *testing.T) {
	r := NewRecorder(2, base)
	r.SetKeepDays(30, ms(0))
	for at := time.Duration(0); at < 10*24*time.Hour; at += ProcessStep {
		r.AddProcesses(processes(ms(at+time.Minute), row(1, "a", 10, 100, 0, 0)))
	}
	r.SetKeepDays(2, ms(10*24*time.Hour))
	for _, p := range r.procs[len(r.procs):cap(r.procs)] {
		if p.Rows != nil {
			t.Fatal("a dropped table is still referenced")
		}
	}
	for _, u := range r.usage[len(r.usage):cap(r.usage)] {
		if u.Rows != nil {
			t.Fatal("dropped usage is still referenced")
		}
	}
}

// Numbers too large to round still come out as JSON numbers; the tables
// kept are rounded as the macOS agent rounds them.
func TestNumberEdges(t *testing.T) {
	for _, v := range []float64{1e306, -1e306, 1.7e308} {
		if b := appendNumber(nil, v, 4); !json.Valid(b) {
			t.Errorf("%g wrote %s", v, b)
		}
	}
	r := NewRecorder(2, base)
	r.AddProcesses(&wire.Processes{SampledAt: ms(time.Minute), Interval: 15.97712345,
		Rows: []wire.ProcessRow{{PID: 1, Name: "a", CPU: 12.3456, Memory: 1}}})
	if p := r.procBest; p.Interval != 15.977 || p.Rows[0].CPU != 12.3 {
		t.Errorf("kept interval %v and cpu %v, want 15.977 and 12.3", p.Interval, p.Rows[0].CPU)
	}
}
