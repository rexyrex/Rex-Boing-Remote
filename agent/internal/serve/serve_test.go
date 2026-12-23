package serve

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/collect"
	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/history"
	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/wire"
)

type fakeCollector struct {
	mu sync.Mutex
	n  int
}

func (f *fakeCollector) Host() wire.Host        { return wire.Host{Hostname: "fake"} }
func (f *fakeCollector) Capabilities() []string { return nil }
func (f *fakeCollector) Doctor() []collect.Check {
	return nil
}
func (f *fakeCollector) Notices() []wire.Notice { return nil }
func (f *fakeCollector) Close()                 {}
func (f *fakeCollector) Sample(wire.Detail) *wire.Sample {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	return &wire.Sample{Interval: 0.5, Resync: f.n == 1,
		CPU: &wire.CPU{Total: 0.25, User: 0.2, System: 0.05}, Memory: &wire.Memory{Total: 100, Used: 40}}
}
func (f *fakeCollector) ScanProcesses() *wire.Processes {
	return &wire.Processes{Count: 3, SampledAt: time.Now().UnixMilli(), Interval: 15,
		Rows: []wire.ProcessRow{{PID: 42, Name: "busy", CPU: 50, Memory: 1000}}}
}

// shortDir is a temporary directory with a path short enough for a socket
// on every Unix (t.TempDir on macOS is not).
func shortDir(t *testing.T) string {
	t.Helper()
	base := ""
	if runtime.GOOS != "windows" {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "rbr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func start(t *testing.T, dir string) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, &fakeCollector{}, Options{Agent: wire.AgentInfo{Version: "test"}, Interval: 0.5, Dir: dir})
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := Query(dir, time.Second); err == nil {
			break
		}
		select {
		case err := <-done:
			cancel()
			t.Fatalf("serve ended at once: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("serve never answered")
		}
		time.Sleep(50 * time.Millisecond)
	}
	return func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			return errors.New("serve did not stop")
		}
	}
}

func TestServeRoundTrip(t *testing.T) {
	dir := shortDir(t)
	stop := start(t, dir)

	st, err := Query(dir, time.Second)
	if err != nil || st.PID != os.Getpid() || st.Version != "test" || st.Interval != 0.5 {
		t.Fatalf("status %+v, %v", st, err)
	}
	// A second serve for the same user steps aside.
	if err := Run(context.Background(), &fakeCollector{}, Options{Interval: 0.5, Dir: dir}); !errors.Is(err, ErrRunning) {
		t.Errorf("a second serve: %v, want ErrRunning", err)
	}

	time.Sleep(1600 * time.Millisecond)
	msg := History(dir, 2*time.Second)
	if msg == nil {
		t.Fatal("no history")
	}
	var m struct {
		Type      string
		Interval  float64
		Tiers     []map[string]json.RawMessage
		Processes []wire.Processes
	}
	if err := json.Unmarshal(msg, &m); err != nil || m.Type != "history" || m.Interval != 0.5 {
		t.Fatalf("history %s: %v", msg, err)
	}
	var times []int64
	json.Unmarshal(m.Tiers[0]["t"], &times)
	if len(times) < 2 {
		t.Errorf("only %d fine points after 1.6 s at 0.5 s", len(times))
	}
	if len(m.Processes) != 1 || m.Processes[0].Rows[0].Name != "busy" {
		t.Errorf("process tables %+v", m.Processes)
	}

	if err := stop(); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, HistoryFile)
	fi, err := os.Stat(file)
	if err != nil {
		t.Fatalf("history was not saved: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("history file mode %v", fi.Mode().Perm())
	}
	rawSaved, err := os.ReadFile(file)
	if err != nil || len(rawSaved) < 2 || rawSaved[0] != 0x1f || rawSaved[1] != 0x8b {
		t.Errorf("saved history file is not gzip-compressed")
	}
	if History(dir, 200*time.Millisecond) != nil {
		t.Errorf("a stopped serve still answers")
	}

	// The next serve starts from the saved rings.
	stop = start(t, dir)
	again := History(dir, 2*time.Second)
	var n struct{ Tiers []map[string]json.RawMessage }
	json.Unmarshal(again, &n)
	var restored []int64
	if len(n.Tiers) > 0 {
		json.Unmarshal(n.Tiers[0]["t"], &restored)
	}
	if len(restored) < len(times) || restored[0] != times[0] {
		t.Errorf("history did not survive a restart: %d points from %v, had %d from %v", len(restored), restored, len(times), times)
	}

	// A client may ask it to stop.
	if err := Stop(dir, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := stop(); err != nil {
		t.Fatalf("stop request: %v", err)
	}
}

func TestUnknownAndSilentClients(t *testing.T) {
	dir := shortDir(t)
	stop := start(t, dir)
	defer stop()
	b, err := ask(dir, "frobnicate", time.Second)
	if err != nil || !strings.Contains(string(b), `"error"`) {
		t.Errorf("unknown request: %s %v", b, err)
	}
	// Clients that connect and say nothing do not block the endpoint for
	// long. Past maxClients the server hangs up at once, which on Windows
	// can already fail the client's dial (its owner check finds the pipe
	// disconnected): that is the busy answer, not a failure.
	connected := 0
	for i := 0; i < maxClients+2; i++ {
		c, err := dial(dir, time.Second)
		if err != nil {
			continue
		}
		connected++
		defer c.Close()
	}
	if connected < maxClients-1 {
		t.Fatalf("only %d of %d silent clients connected", connected, maxClients+2)
	}
	time.Sleep(100 * time.Millisecond)
	deadline := time.Now().Add(8 * time.Second)
	for {
		if _, err := Query(dir, time.Second); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("silent clients starved the endpoint")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestNoServe(t *testing.T) {
	dir := shortDir(t)
	if History(dir, 300*time.Millisecond) != nil {
		t.Errorf("history without a serve")
	}
	if _, err := Query(dir, 300*time.Millisecond); err == nil {
		t.Errorf("status without a serve")
	}
	began := time.Now()
	if _, ok := WaitRunning(dir, 300*time.Millisecond); ok || time.Since(began) > 3*time.Second {
		t.Errorf("WaitRunning without a serve: %v after %v", ok, time.Since(began))
	}
}

// The retention is read at start, changed live, and kept apart from what
// the app is sent; an export has everything, usage included.
func TestRetentionAndExport(t *testing.T) {
	dir := shortDir(t)
	if err := SaveSettings(dir, Settings{KeepDays: 7}); err != nil {
		t.Fatal(err)
	}
	stop := start(t, dir)
	defer stop()
	st, err := Query(dir, time.Second)
	if err != nil || st.KeepDays != 7 {
		t.Fatalf("status %+v %v, want 7 days kept", st, err)
	}
	time.Sleep(1500 * time.Millisecond) // a sample or two, and a process scan
	export, err := Export(dir, 2*time.Second)
	if err != nil || !strings.Contains(string(export), `"keepDays":7`) || !strings.Contains(string(export), `"usage":[`) {
		t.Fatalf("export %v: %.200s", err, export)
	}
	if h := History(dir, time.Second); h == nil || strings.Contains(string(h), `"usage"`) || strings.Contains(string(h), `"keepDays"`) {
		t.Errorf("the app's history carries usage or the retention: %.200s", h)
	}
	if st, err := Retain(dir, 30, time.Second); err != nil || st.KeepDays != 30 {
		t.Errorf("retain 30: %+v %v", st, err)
	}
	if st, err := Retain(dir, 500, time.Second); err != nil || st.KeepDays != 30 {
		t.Errorf("retain 500: %+v %v, want the most, 30", st, err)
	}
	if err := SaveSettings(dir, Settings{KeepDays: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, SettingsFile)); !os.IsNotExist(err) {
		t.Errorf("the default keeps a settings file: %v", err)
	}
	if LoadSettings(dir).KeepDays != 2 {
		t.Errorf("no settings file is not the default")
	}
}

// serve records each process table once, and none read across a resync:
// that one is the baseline, and the next tick scans again.
func TestTableScans(t *testing.T) {
	var s tableScans
	t0 := time.Now()
	table := func(at int64) *wire.Processes { return &wire.Processes{SampledAt: at, Interval: 15} }
	if !s.due(t0) {
		t.Fatal("the first scan is not due")
	}
	if s.take(table(1), true, t0) != nil || !s.due(t0.Add(2*time.Second)) {
		t.Fatal("a table across a resync was recorded, or put off the next scan")
	}
	if s.take(table(1), false, t0.Add(2*time.Second)) != nil {
		t.Fatal("the baseline, repeated, was recorded")
	}
	if s.take(table(2), false, t0.Add(4*time.Second)) == nil || s.due(t0.Add(10*time.Second)) {
		t.Fatal("a fresh table was not recorded, or the next scan is due at once")
	}
	later := t0.Add(4*time.Second + ProcessEvery)
	if !s.due(later) || s.take(table(2), false, later) != nil {
		t.Fatal("a repeated table was recorded twice")
	}
	if !s.due(later.Add(2*time.Second)) || s.take(table(3), false, later.Add(2*time.Second)) == nil {
		t.Fatal("the scan after a repeat was not taken")
	}
	if s.take(nil, false, later.Add(4*time.Second)) != nil || s.due(later.Add(6*time.Second)) {
		t.Fatal("a failed scan is retried every tick")
	}
}

// A machine that boots with its clock behind must not lose the history it
// saved: serve waits for the clock rather than loading none of it.
func TestAwaitClock(t *testing.T) {
	began := time.Now()
	awaitClock(context.Background(), began.Add(30*time.Second).UnixMilli(), io.Discard)
	awaitClock(context.Background(), 0, io.Discard)
	if took := time.Since(began); took > 500*time.Millisecond {
		t.Errorf("waited %v for a clock that is right", took)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	awaitClock(ctx, began.Add(48*time.Hour).UnixMilli(), io.Discard)
	if ctx.Err() == nil {
		t.Error("a clock two days behind was not waited for")
	}
	rec := history.NewRecorder(2, began)
	rec.Add(&wire.Sample{T: began.UnixMilli(), Interval: 2, CPU: &wire.CPU{Total: 0.5}})
	if newest := history.Newest(rec.Export()); newest != began.UnixMilli() {
		t.Errorf("Newest = %d, want %d", newest, began.UnixMilli())
	}
	if history.Newest([]byte("nonsense")) != 0 {
		t.Error("nonsense has a newest point")
	}
}
