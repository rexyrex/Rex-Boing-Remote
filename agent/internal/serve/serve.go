// Package serve is the agent's optional background mode (PROTOCOL.md,
// "Background history"): it samples vitals on its own, keeps them in
// history.Recorder's rings, saves the rings to the install directory, and
// answers on a local endpoint only this user can reach. stream reads it to
// send the app what happened while the Mac was away.
package serve

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/collect"
	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/history"
	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/wire"
)

const (
	// DefaultInterval is the seconds between background samples: the same
	// cadence the app's menu bar uses by default.
	DefaultInterval = 2.0
	// ProcessEvery is how often the process table is read. Under
	// collect.MaxGap, so every scan's rates are valid.
	ProcessEvery = 15 * time.Second
	// SaveEvery is how often the rings are written to disk while running;
	// they are also written when serve stops. A retention longer than
	// longSaveAfter days makes a larger file, written SaveLongEvery instead.
	// So does Windows, for another reason: it may end the agent at sign-out
	// or shutdown without a word, and what wasn't saved is lost.
	SaveEvery        = 60 * time.Minute
	SaveWindowsEvery = 10 * time.Minute
	SaveLongEvery    = 3 * time.Hour
	longSaveAfter    = 7
	// HistoryFile is the rings' file in the install directory.
	HistoryFile = "history.json"
	// SettingsFile holds the retention in the install directory.
	SettingsFile = "history-settings.json"
	// MaxLine is the protocol's longest line (PROTOCOL.md, "Transport").
	MaxLine = 1 << 20
	// maxExport bounds the answer to an export request, which is local
	// only and not a protocol line: everything kept.
	maxExport = 512 << 20
	// maxRequest bounds a request line on the endpoint.
	maxRequest = 4 << 10
	// maxClients bounds connections handled at once.
	maxClients = 8
)

// Options configures Run.
type Options struct {
	Agent    wire.AgentInfo
	Interval float64 // seconds; 0 means DefaultInterval
	// Dir holds the history file and, on Unix, the socket.
	Dir string
	Log io.Writer
}

// Status is the answer to {"want":"status"}.
type Status struct {
	Type     string  `json:"type"` // "status"
	PID      int     `json:"pid"`
	Version  string  `json:"version"`
	Started  int64   `json:"started"` // ms since the epoch
	Interval float64 `json:"interval"`
	// KeepDays is the retention (history.KeepDays).
	KeepDays int `json:"keepDays"`
	// Oldest is the time of the oldest point kept, ms since the epoch.
	Oldest   int64  `json:"oldest,omitempty"`
	Endpoint string `json:"endpoint"`
}

type request struct {
	Want string `json:"want"`
	Days int    `json:"days,omitempty"`
}

// Settings is what SettingsFile holds.
type Settings struct {
	KeepDays int `json:"keepDays"`
}

// LoadSettings reads dir's settings; a missing or unreadable file is the
// default.
func LoadSettings(dir string) Settings {
	st := Settings{KeepDays: history.DefaultKeepDays}
	if data, err := os.ReadFile(filepath.Join(dir, SettingsFile)); err == nil {
		_ = json.Unmarshal(data, &st)
	}
	st.KeepDays = history.KeepDays(st.KeepDays).Days
	return st
}

// SaveSettings writes dir's settings, through a temporary file and a
// rename. The default is no file at all.
func SaveSettings(dir string, st Settings) error {
	path := filepath.Join(dir, SettingsFile)
	if history.KeepDays(st.KeepDays).Days == history.DefaultKeepDays {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	data, _ := json.Marshal(st)
	return writeFile(path, append(data, '\n'))
}

// Run samples c until ctx ends or a client asks it to stop. It returns
// ErrRunning, without sampling, when another serve already runs.
func Run(ctx context.Context, c collect.Collector, opts Options) error {
	log := opts.Log
	if log == nil {
		log = io.Discard
	}
	interval := opts.Interval
	if interval <= 0 || math.IsNaN(interval) {
		interval = DefaultInterval
	}
	interval = math.Min(10, math.Max(0.5, interval))

	// Loading leaves out what lies in the future, and the next save would
	// make that final: wait for a clock that is still behind at boot.
	if data, err := ReadHistoryFile(filepath.Join(opts.Dir, HistoryFile)); err == nil {
		awaitClock(ctx, history.Newest(data), log)
	}
	if ctx.Err() != nil {
		return nil
	}

	// A serve that was just asked to stop may still be finishing; wait a
	// moment for it rather than giving up at once.
	var l listener
	var err error
	for deadline := time.Now().Add(5 * time.Second); ; {
		l, err = listen(opts.Dir)
		if !errors.Is(err, ErrRunning) || time.Now().After(deadline) {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	defer l.Close()

	ctx, stop := context.WithCancel(ctx)
	defer stop()

	s := &server{
		rec:  history.NewRecorder(interval, time.Now()),
		dir:  opts.Dir,
		file: filepath.Join(opts.Dir, HistoryFile),
		log:  log,
		stop: stop,
		status: Status{Type: "status", PID: os.Getpid(), Version: opts.Agent.Version,
			Interval: interval, Endpoint: l.Address()},
	}
	s.status.Started = s.rec.Started
	s.rec.SetKeepDays(LoadSettings(opts.Dir).KeepDays, time.Now().UnixMilli())
	if data, err := ReadHistoryFile(s.file); err == nil {
		if err := s.rec.Load(data, time.Now()); err != nil {
			fmt.Fprintf(log, "rex-boing-agent: ignoring %s: %v\n", s.file, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(log, "rex-boing-agent: ignoring %s: %v\n", s.file, err)
	}
	fmt.Fprintf(log, "rex-boing-agent: keeping %d days of history, sampling every %gs, on %s\n",
		s.rec.Retention().Days, interval, l.Address())

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.accept(l)
	}()

	s.sample(ctx, c, interval)
	// Saved before the endpoint closes: whoever waits for it to go away
	// (a restart) then finds the file complete.
	if err := s.save(); err != nil {
		fmt.Fprintf(log, "rex-boing-agent: could not save history: %v\n", err)
	}
	l.Close()
	wg.Wait()
	return nil
}

const (
	// clockSlack is how far ahead of the clock saved history may be before
	// the clock is taken to be wrong rather than corrected by a little.
	clockSlack = time.Minute
	// clockWait bounds the wait for it. A machine without a battery-backed
	// clock (a Raspberry Pi, a mini PC with a flat cell) starts in the past
	// and is set right by NTP, usually within a minute of its network.
	clockWait = 10 * time.Minute
)

// awaitClock waits until the clock has reached newest, the time of the last
// saved point, or clockWait has passed or ctx is done.
func awaitClock(ctx context.Context, newest int64, log io.Writer) {
	behind := func() time.Duration { return time.Duration(newest-time.Now().UnixMilli()) * time.Millisecond }
	if behind() <= clockSlack {
		return
	}
	fmt.Fprintf(log, "rex-boing-agent: the clock is %s behind the saved history; waiting for it to be set\n",
		behind().Round(time.Second))
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for started := time.Now(); behind() > clockSlack && time.Since(started) < clockWait; {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

type server struct {
	mu sync.Mutex
	// saveMu makes saves one at a time: the sampling loop's and a
	// retention request's could otherwise finish out of order, and an
	// older export replace a newer one.
	saveMu sync.Mutex
	rec    *history.Recorder
	status Status
	dir    string
	file   string
	log    io.Writer
	stop   context.CancelFunc
}

func (s *server) sample(ctx context.Context, c collect.Collector, interval float64) {
	scanner, _ := c.(collect.ProcessScanner)
	tick := time.NewTicker(time.Duration(interval * float64(time.Second)))
	defer tick.Stop()
	var tables tableScans
	lastSave := time.Now()
	saving := make(chan struct{}, 1)
	for {
		now := time.Now()
		sample := safeSample(c, s.log)
		sample.T = now.UnixMilli()
		var procs *wire.Processes
		if scanner != nil && tables.due(now) {
			procs = tables.take(safeScan(scanner, s.log), sample.Resync, now)
		}
		s.mu.Lock()
		s.rec.Add(sample)
		s.rec.AddProcesses(procs)
		every := SaveEvery
		if s.rec.Retention().Days > longSaveAfter {
			every = SaveLongEvery
		}
		if runtime.GOOS == "windows" {
			every = SaveWindowsEvery
		}
		s.mu.Unlock()
		if now.Sub(lastSave) >= every {
			select {
			case saving <- struct{}{}:
				lastSave = now
				// Beside the sampling: on a busy disk the save waits for
				// its turn, and history would have a gap at every one.
				go func() {
					defer func() { <-saving }()
					if err := s.save(); err != nil {
						fmt.Fprintf(s.log, "rex-boing-agent: could not save history: %v\n", err)
					}
				}()
			default: // the last one is still at it
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// tableScans decides when serve reads the process table, and which tables
// it records.
type tableScans struct {
	last time.Time // when the last table was recorded, or a scan failed
	at   int64     // the SampledAt of the last table the collector gave
}

// due reports whether a scan is due at now.
func (t *tableScans) due(now time.Time) bool {
	return now.Sub(t.last) >= ProcessEvery-time.Second/2
}

// take returns the table to record from a scan at now, or nil.
//
//   - A table the collector gives again (it scans a slow machine less often
//     than asked, and repeats its last table in between) was dealt with
//     already: recording it twice would count its quarter minute twice.
//     The next tick asks again.
//   - A table read across a resync (serve's first, or the first after the
//     machine slept) has no rates worth recording; it is the baseline the
//     next scan measures from, so the next tick scans again rather than a
//     quarter minute later.
func (t *tableScans) take(p *wire.Processes, resync bool, now time.Time) *wire.Processes {
	switch {
	case p == nil:
		t.last = now // a scanner that fails tries again in a quarter minute, not every tick
		return nil
	case p.SampledAt == t.at:
		return nil
	case resync:
		t.at = p.SampledAt
		return nil
	}
	t.at, t.last = p.SampledAt, now
	return p
}

// ReadHistoryFile reads a saved history file, transparently decompressing
// gzip-encoded files while still accepting legacy uncompressed JSON.
func ReadHistoryFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		out, err := io.ReadAll(io.LimitReader(gz, maxExport+1))
		if err != nil {
			return nil, err
		}
		if len(out) > maxExport {
			return nil, errors.New("history file exceeds maximum size")
		}
		return out, nil
	}
	return raw, nil
}

// save writes everything kept, gzip-compressed, through a temporary file.
func (s *server) save() error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	data := s.rec.Export()
	s.mu.Unlock()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err == nil {
		if err := gz.Close(); err == nil {
			data = buf.Bytes()
		}
	}
	return writeFile(s.file, data)
}

// writeFile writes data through a temporary file and a rename, so a crash
// or a power cut leaves the previous file or the new one, never half of
// one. The file is mode 0600.
func writeFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // a no-op once renamed
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	// The rename is on disk once the directory is: without this, a power
	// cut soon after can bring the previous file back. (Windows has no
	// such step for a directory.)
	if runtime.GOOS != "windows" {
		if d, err := os.Open(dir); err == nil {
			d.Sync()
			d.Close()
		}
	}
	return nil
}

func (s *server) accept(l listener) {
	slots := make(chan struct{}, maxClients)
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, errClosed) {
				return
			}
			fmt.Fprintf(s.log, "rex-boing-agent: accept: %v\n", err)
			time.Sleep(time.Second)
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				s.handle(c)
			}()
		default:
			c.Close() // busy; the client tries again on its next session
		}
	}
}

// handle answers one request line with one line, then waits briefly for the
// client to hang up, so the answer is read in full before the connection
// closes.
func (s *server) handle(c conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReaderSize(io.LimitReader(c, maxRequest), maxRequest).ReadSlice('\n')
	if err != nil {
		return
	}
	var req request
	_ = json.Unmarshal(line, &req)
	var answer []byte
	stopping, changed := false, false
	s.mu.Lock()
	switch req.Want {
	case "history":
		answer = s.rec.Message(MaxLine - 1)
	case "export":
		answer = s.rec.Export()
	case "retention":
		// The settings file is the caller's to write; this applies it now.
		s.rec.SetKeepDays(req.Days, time.Now().UnixMilli())
		changed = true
		fallthrough
	case "status":
		st := s.status
		st.KeepDays = s.rec.Retention().Days
		st.Oldest = s.rec.Oldest()
		answer, _ = json.Marshal(st)
	case "stop":
		answer = []byte(`{"type":"stopping"}`)
		stopping = true
	default:
		answer = []byte(`{"type":"error","message":"unknown request"}`)
	}
	s.mu.Unlock()
	if stopping {
		// The client asked: stop even if it is gone before it reads the
		// answer.
		defer s.stop()
	}
	if changed {
		// A shorter retention dropped history: the file should not
		// bring it back after a crash.
		if err := s.save(); err != nil {
			fmt.Fprintf(s.log, "rex-boing-agent: could not save history: %v\n", err)
		}
	}
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := c.Write(append(answer, '\n')); err != nil {
		return
	}
	io.Copy(io.Discard, io.LimitReader(c, maxRequest))
}

// ask sends one request to the serve for dir and returns its one-line answer.
func ask(dir, want string, timeout time.Duration) ([]byte, error) {
	return askLimit(dir, request{Want: want}, MaxLine, timeout)
}

// askLimit sends req and returns an answer of at most limit bytes.
func askLimit(dir string, req request, limit int, timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	c, err := dial(dir, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(deadline)
	line, _ := json.Marshal(req)
	if _, err := c.Write(append(line, '\n')); err != nil {
		return nil, err
	}
	r := bufio.NewReaderSize(c, 64<<10)
	var answer []byte
	for {
		chunk, err := r.ReadSlice('\n')
		answer = append(answer, chunk...)
		if len(answer) > limit {
			return nil, errors.New("the answer is longer than it may be")
		}
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
	return answer[:len(answer)-1], nil
}

// History returns the history message of this user's running serve, or nil
// when there is none (or it does not answer within timeout). The message is
// checked to be one JSON object of type history, so whatever stream passes
// on is a protocol line.
func History(dir string, timeout time.Duration) []byte {
	b, err := ask(dir, "history", timeout)
	if err != nil || !json.Valid(b) {
		return nil
	}
	var head struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(b, &head) != nil || head.Type != "history" {
		return nil
	}
	return b
}

// Export returns everything this user's running serve keeps (Export), or
// an error when none answers within timeout.
func Export(dir string, timeout time.Duration) ([]byte, error) {
	b, err := askLimit(dir, request{Want: "export"}, maxExport, timeout)
	if err != nil {
		return nil, err
	}
	var head struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(b, &head) != nil || head.Type != "history" {
		return nil, errors.New("the background agent gave an answer that is not its history")
	}
	return b, nil
}

// Retain tells the running serve to keep days of history from now on, and
// returns its status. The caller saves the setting (SaveSettings).
func Retain(dir string, days int, timeout time.Duration) (Status, error) {
	b, err := askLimit(dir, request{Want: "retention", Days: days}, MaxLine, timeout)
	if err != nil {
		return Status{}, err
	}
	return parseStatus(b)
}

// Query returns the running serve's status.
func Query(dir string, timeout time.Duration) (Status, error) {
	b, err := ask(dir, "status", timeout)
	if err != nil {
		return Status{}, err
	}
	return parseStatus(b)
}

func parseStatus(b []byte) (Status, error) {
	var st Status
	if err := json.Unmarshal(b, &st); err != nil || st.Type != "status" {
		return Status{}, errors.New("the background agent gave an answer that is not a status")
	}
	return st, nil
}

// Stop asks the running serve to save its history and exit. It returns
// once the serve has answered, not once it has exited.
func Stop(dir string, timeout time.Duration) error {
	_, err := ask(dir, "stop", timeout)
	return err
}

// RemoveEndpoint deletes what the endpoint left outside dir: on Unix, the
// directory in /tmp that holds the socket when a long home directory makes
// <dir>/run/serve.sock too long for one. Turning history off and
// uninstalling call it once the serve has stopped; while one still runs,
// it leaves the endpoint alone.
func RemoveEndpoint(dir string) error { return removeEndpoint(dir) }

// WaitRunning waits until a serve answers, up to timeout, and returns its
// status.
func WaitRunning(dir string, timeout time.Duration) (Status, bool) {
	deadline := time.Now().Add(timeout)
	for {
		if st, err := Query(dir, time.Second); err == nil {
			return st, true
		}
		if time.Now().After(deadline) {
			return Status{}, false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// WaitStopped waits until no serve answers, up to timeout.
func WaitStopped(dir string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := Query(dir, 500*time.Millisecond); err != nil {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func safeSample(c collect.Collector, log io.Writer) (s *wire.Sample) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(log, "rex-boing-agent: sample failed: %v\n", r)
			s = &wire.Sample{Resync: true}
		}
	}()
	if s = c.Sample(wire.DetailVitals); s == nil {
		s = &wire.Sample{Resync: true}
	}
	return s
}

func safeScan(p collect.ProcessScanner, log io.Writer) (out *wire.Processes) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(log, "rex-boing-agent: process scan failed: %v\n", r)
			out = nil
		}
	}()
	return p.ScanProcesses()
}
