// Command rex-boing-agent reports a machine to Rex Boing Remote over SSH.
// PROTOCOL.md at the repository root describes every command and message.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/collect"
	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/history"
	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/manage"
	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/serve"
	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/service"
	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/stream"
	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/wire"
)

// version is set at build time: -ldflags "-X main.version=0.1.0".
var version = "dev"

const agentName = "rex-boing-agent"

const usageText = `rex-boing-agent reports this machine to Rex Boing Remote over SSH.

Usage:
  rex-boing-agent stream [--interval S] [--detail vitals|full] [--count N]
  rex-boing-agent version
  rex-boing-agent doctor [--json]
  rex-boing-agent install [--key "ssh-ed25519 AAAA…"] [--label NAME]   (key on stdin without --key)
  rex-boing-agent pair-code
  rex-boing-agent upgrade --sha256 HEX --size N                       (new binary on stdin)
  rex-boing-agent uninstall
  rex-boing-agent serve [--interval S]          keep history in the background (optional)
  rex-boing-agent install-service               run serve as this user's service, now and after reboots
  rex-boing-agent uninstall-service             stop it and delete the history it kept
  rex-boing-agent retention [--days N]          show or set how many days of history to keep (2–30)
  rex-boing-agent history [--from T] [--to T] [--at T] [--json] [--utc]
                                                what the machine and its processes did then
  rex-boing-agent ssh                                                 (used by the installed key)
`

func main() {
	// Windows leaves the previous executable behind after an upgrade (a
	// running .exe can be renamed but not deleted); clear it on every run.
	// A no-op on other systems.
	manage.CleanupOld()
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func agentInfo() wire.AgentInfo {
	return wire.AgentInfo{Name: agentName, Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH}
}

// run dispatches a command line and returns the exit status.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "stream":
		return cmdStream(rest, stdin, stdout, stderr)
	case "version":
		return cmdVersion(stdout)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr)
	case "install":
		return cmdInstall(rest, stdin, stdout, stderr)
	case "pair-code":
		return cmdPairCode(stdout, stderr)
	case "upgrade":
		return cmdUpgrade(rest, stdin, stdout, stderr)
	case "uninstall":
		return cmdUninstall(stdout)
	case "serve":
		return cmdServe(rest, stderr)
	case "install-service":
		return cmdInstallService(rest, stdout, stderr)
	case "uninstall-service":
		dir, bad := writableDir()
		if bad != nil {
			return printResult(stdout, *bad)
		}
		return printResult(stdout, service.Uninstall(dir))
	case "retention":
		return cmdRetention(rest, stdout, stderr)
	case "history":
		return cmdHistory(rest, time.Now(), stdout, stderr)
	case "ssh":
		return cmdSSH(os.Getenv("SSH_ORIGINAL_COMMAND"), stdin, stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	}
	fmt.Fprintf(stderr, "rex-boing-agent: unknown command %q\n\n%s", cmd, usageText)
	return 2
}

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(agentName+" "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func cmdStream(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("stream", stderr)
	count := fs.Int("count", 0, "exit after `N` samples (0: until stdin closes)")
	interval := fs.Float64("interval", stream.DefaultInterval, "seconds between samples, 0.5–10")
	detail := fs.String("detail", "vitals", "starting detail: vitals or full")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return 2
	}
	if *detail != string(wire.DetailVitals) && *detail != string(wire.DetailFull) {
		fmt.Fprintf(stderr, "rex-boing-agent: --detail must be vitals or full\n")
		return 2
	}
	c := collect.New()
	defer c.Close()
	dir, noDir := installDir()
	err := stream.Run(c, stdin, stdout, stream.Options{
		Agent:    agentInfo(),
		Interval: *interval,
		Detail:   wire.Detail(*detail),
		Count:    *count,
		Log:      stderr,
		// A background agent, when one runs, has what happened while the
		// app was away. Without one this costs one failed local connect.
		History: func() []byte {
			if noDir != nil {
				return nil
			}
			return serve.History(dir, 2*time.Second)
		},
	})
	if err != nil {
		// stdout is gone (the session dropped): nothing left to tell anyone.
		return 1
	}
	return 0
}

func cmdVersion(stdout io.Writer) int {
	v := struct {
		Name     string `json:"name"`
		Version  string `json:"version"`
		Protocol int    `json:"protocol"`
		OS       string `json:"os"`
		Arch     string `json:"arch"`
	}{agentName, version, wire.ProtocolVersion, runtime.GOOS, runtime.GOARCH}
	return printJSON(stdout, v)
}

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("doctor", stderr)
	asJSON := fs.Bool("json", false, "print the report as JSON")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return 2
	}
	c := collect.New()
	defer c.Close()
	host := c.Host()
	caps := c.Capabilities()
	checks := append(c.Doctor(), backgroundCheck(manage.InstallDir()))
	if *asJSON {
		return printJSON(stdout, struct {
			Agent        wire.AgentInfo  `json:"agent"`
			Host         wire.Host       `json:"host"`
			Capabilities []string        `json:"capabilities"`
			Checks       []collect.Check `json:"checks"`
		}{agentInfo(), host, caps, checks})
	}
	fmt.Fprint(stdout, formatDoctor(agentInfo(), host, checks))
	return 0
}

// formatDoctor renders the human-readable doctor report.
func formatDoctor(a wire.AgentInfo, h wire.Host, checks []collect.Check) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s (protocol %d, %s/%s)\n", a.Name, a.Version, wire.ProtocolVersion, a.OS, a.Arch)
	var about []string
	for _, s := range []string{strings.TrimSpace(h.Vendor + " " + h.ModelName), h.ChipName,
		strings.TrimSpace(h.OSName + " " + h.OSVersion), kernelText(h.Kernel)} {
		if s != "" {
			about = append(about, s)
		}
	}
	fmt.Fprintf(&b, "%s: %s\n\n", h.Hostname, strings.Join(about, ", "))
	width := 0
	for _, c := range checks {
		if len(c.Name) > width {
			width = len(c.Name)
		}
	}
	for _, c := range checks {
		mark := "ok"
		if !c.OK {
			mark = "!!"
		}
		fmt.Fprintf(&b, "[%s] %-*s  %s\n", mark, width, c.Name, c.Detail)
		if c.Fix != "" {
			indent := strings.Repeat(" ", width+7)
			lines := strings.Split(c.Fix, "\n")
			fmt.Fprintf(&b, "%sFix: %s\n", indent, lines[0])
			for _, l := range lines[1:] {
				fmt.Fprintf(&b, "%s     %s\n", indent, l)
			}
		}
	}
	return b.String()
}

func kernelText(k string) string {
	if k == "" {
		return ""
	}
	return "kernel " + k
}

func cmdInstall(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("install", stderr)
	key := fs.String("key", "", "the OpenSSH public key line (default: read from stdin)")
	label := fs.String("label", "", "a name for the Mac the key belongs to")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return 2
	}
	k := *key
	if k == "" {
		k = firstLine(stdin)
	}
	manage.CleanupTemp()
	r := manage.Install(manage.InstallOptions{Key: k, Label: *label})
	if r.OK && r.Details["agentCopied"] == "true" {
		// Installing again (the installer, or Repair) replaced the binary
		// a background agent may still be running.
		restartBackground(&r, manage.InstallDir())
	}
	return printResult(stdout, r)
}

// firstLine returns the first non-empty line of r, reading at most 16 KiB.
func firstLine(r io.Reader) string {
	sc := bufio.NewScanner(io.LimitReader(r, 16<<10))
	sc.Buffer(make([]byte, 0, 4096), 16<<10)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			return line
		}
	}
	return ""
}

func cmdPairCode(stdout, stderr io.Writer) int {
	code, err := manage.PairCode()
	if err != nil {
		fmt.Fprintf(stderr, "rex-boing-agent: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, code)
	return 0
}

// upgradeFlags parses the upgrade arguments.
func upgradeFlags(args []string, stderr io.Writer) (sha string, size int64, err error) {
	fs := newFlags("upgrade", stderr)
	shaFlag := fs.String("sha256", "", "SHA-256 of the new binary, hex")
	sizeFlag := fs.Int64("size", 0, "size of the new binary in bytes")
	if err := fs.Parse(args); err != nil {
		return "", 0, err
	}
	if fs.NArg() > 0 || *shaFlag == "" || *sizeFlag <= 0 {
		return "", 0, errors.New("upgrade needs --sha256 HEX --size N")
	}
	return *shaFlag, *sizeFlag, nil
}

func cmdUpgrade(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	sha, size, err := upgradeFlags(args, stderr)
	if err != nil {
		return printResult(stdout, wire.Result{OK: false, Error: "usage", Message: err.Error()})
	}
	manage.CleanupTemp()
	r := manage.Upgrade(stdin, sha, size)
	if r.OK {
		restartBackground(&r, manage.InstallDir())
	}
	return printResult(stdout, r)
}

// restartService is service.Restart; tests replace it.
var restartService = service.Restart

// restartBackground restarts the background agent, when one is installed,
// so it runs the binary now in place; its history is saved and reloaded on
// the way. It returns once the new serve answers, or after 8 seconds: the
// app asks for history once, right after its next session's hello, and
// would otherwise find the serve still starting and go without it for that
// whole session.
func restartBackground(r *wire.Result, dir string) {
	restarted, err := restartService(dir)
	switch {
	case err != nil:
		r.Message += " The background agent could not be restarted: " + err.Error()
	case restarted:
		if r.Details == nil {
			r.Details = map[string]string{}
		}
		r.Details["service"] = "restarted"
		serve.WaitRunning(dir, 8*time.Second)
	}
}

// cmdUninstall removes the background service first, while the agent that
// runs it still exists, then the keys and the agent. Root on another
// user's home is refused before anything is touched: removing the service
// deletes the history too.
func cmdUninstall(stdout io.Writer) int {
	dir, bad := writableDir()
	if bad != nil {
		return printResult(stdout, *bad)
	}
	manage.CleanupTemp()
	bg := service.Uninstall(dir)
	r := manage.Uninstall()
	if r.Details == nil {
		r.Details = map[string]string{}
	}
	if !bg.OK {
		r.Message += " The background service was not removed: " + bg.Message
	} else if bg.Message != "History was already off." {
		r.Details["service"] = "removed"
	}
	return printResult(stdout, r)
}

func cmdServe(args []string, stderr io.Writer) int {
	fs := newFlags("serve", stderr)
	interval := fs.Float64("interval", serve.DefaultInterval, "seconds between samples, 0.5–10")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return 2
	}
	signals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	// A serve run by hand in a terminal that closes gets SIGHUP: save the
	// history and stop, as for SIGTERM. Under nohup, which ignores it, it
	// stays ignored (handling it would undo nohup).
	if !signal.Ignored(syscall.SIGHUP) {
		signals = append(signals, syscall.SIGHUP)
	}
	dir, bad := writableDir()
	if bad != nil {
		fmt.Fprintf(stderr, "rex-boing-agent: %s\n", bad.Message)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), signals...)
	defer stop()
	c := collect.New()
	defer c.Close()
	err := serve.Run(ctx, c, serve.Options{Agent: agentInfo(), Interval: *interval, Dir: dir, Log: stderr})
	switch {
	case errors.Is(err, serve.ErrRunning):
		fmt.Fprintln(stderr, "rex-boing-agent: already keeping history in the background; nothing to do")
		return 0
	case err != nil:
		fmt.Fprintf(stderr, "rex-boing-agent: serve: %v\n", err)
		return 1
	}
	return 0
}

// cmdInstallService registers the installed agent (not a copy running from
// elsewhere) with the service manager.
func cmdInstallService(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("install-service", stderr)
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return 2
	}
	dir, bad := writableDir()
	if bad != nil {
		return printResult(stdout, *bad)
	}
	path := filepath.Join(dir, manage.ExecutableName())
	if _, err := os.Stat(path); err != nil {
		return printResult(stdout, wire.Result{OK: false, Error: "not-installed",
			Message: "The agent is not installed at " + path + " yet. Add this server in Rex Boing Remote first."})
	}
	return printResult(stdout, service.Install(path, dir))
}

// cmdRetention shows or sets how much history the background agent keeps.
// The setting is a file in the install directory, so it holds across
// restarts; a running serve applies it at once.
func cmdRetention(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("retention", stderr)
	days := fs.Int("days", 0, fmt.Sprintf("keep `N` days of history, %d–%d (%d, the default, keeps 48 hours of vitals and 24 hours of process records)",
		history.DefaultKeepDays, history.MaxKeepDays, history.DefaultKeepDays))
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return 2
	}
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == "days" })
	dir, bad := installDir()
	if bad == nil && set {
		dir, bad = writableDir()
	}
	if bad != nil {
		return printResult(stdout, *bad)
	}
	if !set {
		keep := history.KeepDays(serve.LoadSettings(dir).KeepDays)
		details := map[string]string{"keepDays": strconv.Itoa(keep.Days)}
		if _, err := serve.Query(dir, 2*time.Second); err == nil {
			details["running"] = "yes"
		} else {
			details["running"] = "no"
		}
		return printResult(stdout, wire.Result{OK: true, Message: "The background agent keeps " + keep.Text() + ".", Details: details})
	}
	if *days < history.DefaultKeepDays || *days > history.MaxKeepDays {
		return printResult(stdout, wire.Result{OK: false, Error: "usage",
			Message: fmt.Sprintf("--days must be between %d and %d.", history.DefaultKeepDays, history.MaxKeepDays)})
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return printResult(stdout, wire.Result{OK: false, Error: "not-installed",
			Message: "The agent is not installed in " + dir + " yet. Add this server in Rex Boing Remote first."})
	}
	if err := serve.SaveSettings(dir, serve.Settings{KeepDays: *days}); err != nil {
		return printResult(stdout, wire.Result{OK: false, Error: "save-failed", Message: "Cannot save the setting: " + err.Error()})
	}
	keep := history.KeepDays(*days)
	details := map[string]string{"keepDays": strconv.Itoa(keep.Days)}
	if _, err := serve.Retain(dir, keep.Days, 10*time.Second); err == nil {
		details["running"] = "yes"
		return printResult(stdout, wire.Result{OK: true, Message: "Keeping " + keep.Text() + " from now on.", Details: details})
	}
	// No answer in time is not "not running": a serve answers a retention
	// only once it has rewritten its history file, which can take a while
	// for a month of history on a slow disk. It answers a status meanwhile,
	// and its status says whether it has applied the setting.
	if st, err := serve.Query(dir, 2*time.Second); err == nil {
		details["running"] = "yes"
		if st.KeepDays == keep.Days {
			return printResult(stdout, wire.Result{OK: true, Message: "Keeping " + keep.Text() + " from now on.", Details: details})
		}
		return printResult(stdout, wire.Result{OK: true, Details: details, Message: "The background agent is running but did not " +
			"take the setting now; it keeps " + keep.Text() + " from its next start."})
	}
	details["running"] = "no"
	return printResult(stdout, wire.Result{OK: true, Details: details,
		Message: "The background agent will keep " + keep.Text() + " when it runs (it is not running now)."})
}

// cmdHistory prints what the background agent kept between two moments:
// from the running serve, which has everything up to now, or else from the
// file it last saved.
func cmdHistory(args []string, now time.Time, stdout, stderr io.Writer) int {
	fs := newFlags("history", stderr)
	fromFlag := fs.String("from", "", "the start: a time (2026-11-17 03:00, 03:00, RFC 3339, ms since the epoch) or how long ago (90m, 6h, 3d, 2w); default 24h ago")
	toFlag := fs.String("to", "", "the end, the same way; default now")
	atFlag := fs.String("at", "", "the quarter hour holding this moment, instead of --from and --to")
	asJSON := fs.Bool("json", false, "print the range as a history message (PROTOCOL.md)")
	utc := fs.Bool("utc", false, "show times in UTC rather than this machine's time zone")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return 2
	}
	loc := time.Local
	if *utc {
		loc = time.UTC
	}
	var from, to time.Time
	var err error
	switch {
	case *atFlag != "":
		if *fromFlag != "" || *toFlag != "" {
			fmt.Fprintln(stderr, "rex-boing-agent: use --at, or --from and --to, not both")
			return 2
		}
		var at time.Time
		if at, err = parseMoment(*atFlag, now, loc); err != nil {
			fmt.Fprintf(stderr, "rex-boing-agent: --at: %v\n", err)
			return 2
		}
		to = at.Truncate(history.ProcessStep)
		if !to.Equal(at) {
			to = to.Add(history.ProcessStep)
		}
		from = to.Add(-history.ProcessStep)
	default:
		to = now
		if *toFlag != "" {
			if to, err = parseMoment(*toFlag, now, loc); err != nil {
				fmt.Fprintf(stderr, "rex-boing-agent: --to: %v\n", err)
				return 2
			}
		}
		from = to.Add(-24 * time.Hour)
		if *fromFlag != "" {
			if from, err = parseMoment(*fromFlag, now, loc); err != nil {
				fmt.Fprintf(stderr, "rex-boing-agent: --from: %v\n", err)
				return 2
			}
		}
	}
	if !from.Before(to) {
		fmt.Fprintln(stderr, "rex-boing-agent: the start must come before the end")
		return 2
	}
	dir, bad := installDir()
	if bad != nil {
		fmt.Fprintf(stderr, "rex-boing-agent: %s\n", bad.Message)
		return 1
	}
	data, err := serve.Export(dir, 10*time.Second)
	if err != nil {
		file := filepath.Join(dir, serve.HistoryFile)
		saved, ferr := serve.ReadHistoryFile(file)
		if ferr != nil {
			if errors.Is(ferr, os.ErrNotExist) {
				fmt.Fprintln(stderr, "rex-boing-agent: no history is kept on this machine. Turn on Keep history in "+
					"Rex Boing Remote › Settings › Servers, and the background agent records from then on.")
			} else {
				fmt.Fprintf(stderr, "rex-boing-agent: the history cannot be read: %v\n", ferr)
			}
			return 1
		}
		when := ""
		if fi, err := os.Stat(file); err == nil {
			when = " at " + fi.ModTime().In(loc).Format("Mon Jan 2 15:04")
		}
		fmt.Fprintf(stderr, "rex-boing-agent: the background agent is not running; this is what it last saved%s.\n", when)
		data = saved
	}
	r, err := history.Select(data, from.UnixMilli(), to.UnixMilli())
	if err != nil {
		fmt.Fprintf(stderr, "rex-boing-agent: the history cannot be read: %v\n", err)
		return 1
	}
	if *asJSON {
		if _, err := stdout.Write(append(r.JSON(), '\n')); err != nil {
			return 1
		}
		return 0
	}
	if _, err := io.WriteString(stdout, r.Text(loc)); err != nil {
		return 1
	}
	return 0
}

var agoPattern = regexp.MustCompile(`^(\d+(?:\.\d+)?)\s*(s|m|min|h|d|w)$`)

// parseMoment reads a moment as the history command takes it: "now", how
// long ago ("90m", "6h", "3d", "2w", "1h30m"), ms or seconds since the
// epoch, RFC 3339, a date and time in loc ("2026-11-17 03:00"), a date
// (its midnight), or a time of day: today's, or yesterday's if today's is
// still to come.
func parseMoment(s string, now time.Time, loc *time.Location) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "now" {
		return now, nil
	}
	if m := agoPattern.FindStringSubmatch(s); m != nil {
		n, _ := strconv.ParseFloat(m[1], 64)
		unit := map[string]time.Duration{"s": time.Second, "m": time.Minute, "min": time.Minute,
			"h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}[m[2]]
		ago := n * float64(unit)
		if ago >= math.MaxInt64 {
			// Past what a duration holds (292 years): converting it would
			// give a nonsense time rather than an error.
			return time.Time{}, fmt.Errorf("%q is too long ago", s)
		}
		return now.Add(-time.Duration(ago)), nil
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return now.Add(-d), nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		if n >= 1e11 {
			return time.UnixMilli(n), nil
		}
		return time.Unix(n, 0), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02T15:04", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, loc); err == nil {
			return t, nil
		}
	}
	for _, layout := range []string{"15:04", "15:04:05"} {
		if t, err := time.ParseInLocation(layout, s, loc); err == nil {
			today := now.In(loc)
			t = time.Date(today.Year(), today.Month(), today.Day(), t.Hour(), t.Minute(), t.Second(), 0, loc)
			if t.After(now) {
				t = t.AddDate(0, 0, -1)
			}
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("%q is not a moment: try 2026-11-17 03:00, 03:00, 6h or 3d", s)
}

// backgroundCheck is doctor's line about background history.
func backgroundCheck(dir string) collect.Check {
	c := collect.Check{Name: "Background history"}
	if st, err := serve.Query(dir, 2*time.Second); err == nil {
		c.OK = true
		c.Detail = fmt.Sprintf("running (pid %d, since %s, sampling every %g s, keeping %s)", st.PID,
			time.UnixMilli(st.Started).Format("Jan 2 15:04"), st.Interval, history.KeepDays(st.KeepDays).Text())
		if st.Oldest > 0 {
			c.Detail += fmt.Sprintf("; history back to %s", time.UnixMilli(st.Oldest).Format("Jan 2 15:04"))
		}
		return c
	}
	if installed, hint := service.Describe(dir); installed {
		c.Detail = "installed as a service, but not running"
		c.Fix = hint
		return c
	}
	c.OK = true
	c.Detail = "off (optional: Rex Boing Remote › Settings › Servers › Keep history while this Mac is away)"
	return c
}

// sshCommand checks the command a restricted key's client asked for
// (SSH_ORIGINAL_COMMAND) against the commands that key may run.
func sshCommand(original string) ([]string, error) {
	const allowed = "stream, version, doctor, doctor --json, upgrade, uninstall, pair-code, install-service, uninstall-service, " +
		"retention, retention --days N"
	f := strings.Fields(original)
	if len(f) == 0 {
		return nil, fmt.Errorf("this key only runs the Rex Boing Remote agent and no command was given (allowed: %s)", allowed)
	}
	ok := false
	switch f[0] {
	case "stream", "version", "uninstall", "pair-code", "install-service", "uninstall-service":
		ok = len(f) == 1
	case "doctor":
		ok = len(f) == 1 || (len(f) == 2 && f[1] == "--json")
	case "upgrade":
		_, _, err := upgradeFlags(f[1:], io.Discard)
		ok = err == nil
	case "retention":
		// Only these two forms; the command checks the range itself.
		if len(f) == 1 {
			ok = true
		} else if len(f) == 3 && f[1] == "--days" {
			n, err := strconv.Atoi(f[2])
			ok = err == nil && n > 0 && n < 1000 && strconv.Itoa(n) == f[2]
		}
	}
	if !ok {
		shown := original
		if len(shown) > 80 {
			shown = shown[:80] + "…"
		}
		return nil, fmt.Errorf("refused %q: this key only runs the Rex Boing Remote agent (allowed: %s)", shown, allowed)
	}
	return f, nil
}

func cmdSSH(original string, stdin io.Reader, stdout, stderr io.Writer) int {
	args, err := sshCommand(original)
	if err != nil {
		fmt.Fprintf(stderr, "rex-boing-agent: %v\n", err)
		return 1
	}
	return run(args, stdin, stdout, stderr)
}

// installDir is where the agent keeps its files, or an error result when
// there is none (no home directory): a relative one would put the endpoint
// and the history in whatever directory the command was started in.
func installDir() (string, *wire.Result) {
	dir := manage.InstallDir()
	if !filepath.IsAbs(dir) {
		return "", &wire.Result{OK: false, Error: "no-home",
			Message: "Cannot find the home directory, so not the agent's install directory either."}
	}
	return dir, nil
}

// writableDir is installDir for a command that writes there. Root on
// another user's home (a sudo that kept HOME) is refused, before anything
// is written or removed (manage.RefuseForeignHome).
func writableDir() (string, *wire.Result) {
	if r, ok := manage.RefuseForeignHome(); !ok {
		return "", &r
	}
	return installDir()
}

func printResult(stdout io.Writer, r wire.Result) int {
	if printJSON(stdout, r) != 0 || !r.OK {
		return 1
	}
	return 0
}

func printJSON(stdout io.Writer, v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		return 1
	}
	b = append(b, '\n')
	if _, err := stdout.Write(b); err != nil {
		return 1
	}
	return 0
}
