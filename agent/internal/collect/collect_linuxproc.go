package collect

// The process table from /proc/[pid]. No build tag: see collect_linuxfs.go.

import (
	"bytes"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/redact"
	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/wire"
)

// linuxProcKey identifies a process across pid reuse.
type linuxProcKey struct {
	pid   int32
	start uint64 // starttime, ticks after boot
}

// linuxProcInfo is what is kept per process between scans. Names, owner and
// command line are read once per process (again after an exec changes its
// comm, and once more for one first seen in its first two seconds); each
// scan then costs one stat read, plus io for our own processes.
type linuxProcInfo struct {
	ticks       uint64
	read, write uint64
	ioOK        bool
	ioDenied    bool
	comm        string
	name        string
	user        string
	path        string
	cmd         string
	recheck     bool // described in its first moments: describe once more
	// What its cgroup says it runs in, read when the process places in a
	// ranking and again after linuxCgroupTTL. dockerID is set for a Docker
	// container, whose name is asked of the daemon.
	cgroupAt  time.Time
	ownerKind string
	ownerName string
	dockerID  string
}

// linuxProcState keeps the per-process baselines and the last table.
type linuxProcState struct {
	prev     map[linuxProcKey]*linuxProcInfo
	last     *wire.Processes
	lastScan time.Time // the sample time of the last scan, for the cadence
	lastRead time.Time // when the last scan actually read /proc, for the rates
	lastDur  time.Duration
	uptime   float64 // seconds since boot at lastScan, 0 when unknown
	zombies  *int
	users    map[string]string
	passwd   map[string]string
	docker   linuxDockerNames
	buf      []byte
	argBuf   []byte
}

// linuxStatFields parses /proc/[pid]/stat. comm is everything between the
// first "(" and the last ")", because it may itself contain spaces and
// parentheses.
func linuxStatFields(data []byte) (comm string, state byte, ppid int32, ticks uint64, threads int, start uint64, rssPages uint64, ok bool) {
	open := bytes.IndexByte(data, '(')
	closing := bytes.LastIndexByte(data, ')')
	if open < 0 || closing < open || closing+2 >= len(data) {
		return
	}
	comm = string(data[open+1 : closing])
	rest := data[closing+2:]
	// rest[0] is field 3 (state); ppid is 4, utime 14, stime 15,
	// num_threads 20, starttime 22, rss 24.
	var f [22][]byte
	n := 0
	for len(rest) > 0 && n < len(f) {
		i := bytes.IndexByte(rest, ' ')
		if i < 0 {
			f[n], rest = bytes.TrimSpace(rest), nil
		} else {
			f[n], rest = rest[:i], rest[i+1:]
		}
		n++
	}
	if n < 22 || len(f[0]) == 0 {
		return
	}
	state = f[0][0]
	utime, ok1 := linuxAtou(f[11])
	stime, ok2 := linuxAtou(f[12])
	th, ok3 := linuxAtou(f[17])
	start, ok4 := linuxAtou(f[19])
	rssPages, ok5 := linuxAtou(f[21])
	if !(ok1 && ok2 && ok3 && ok4) {
		return
	}
	if !ok5 {
		rssPages = 0
	}
	// A parent that does not parse is only an unknown parent.
	if parent, okParent := linuxAtou(f[1]); okParent && parent <= math.MaxInt32 {
		ppid = int32(parent)
	}
	return comm, state, ppid, utime + stime, int(th), start, rssPages, true
}

// linuxProcMinGap is the shortest time between two process scans. Just under
// a second, so a 1 s stream whose ticks land a little early still scans
// every tick.
const linuxProcMinGap = 900 * time.Millisecond

// linuxProcSettle is how old a process must be before its description is
// trusted: a forked worker rewrites its title (nginx, gunicorn, postgres)
// only after it starts, and one described earlier shows its parent's
// command line.
const linuxProcSettle = 2 * time.Second

// linuxProcMaxGap caps the slow-scan spacing below MaxGap: spaced further
// apart than that, no two scans could ever measure a rate.
const linuxProcMaxGap = MaxGap / 2

// sampleProcesses scans /proc at most every linuxProcMinGap (and never more
// than a tenth of the time, on machines where a scan is slow) and repeats
// the last table in between.
func (c *linuxCollector) sampleProcesses(now time.Time) *wire.Processes {
	ps := &c.procs
	gap := min(max(linuxProcMinGap, 10*ps.lastDur), linuxProcMaxGap)
	if ps.last != nil && now.Sub(ps.lastScan) < gap {
		return ps.last
	}
	// The rates cover the time between the two reads of /proc, measured
	// here: the sample's own time comes before every other section, whose
	// length varies (thermal waits for slow sensors, volumes for network
	// filesystems).
	began := time.Now()
	elapsed := began.Sub(ps.lastRead).Seconds()
	valid := !ps.lastRead.IsZero() && elapsed > 0 && elapsed <= MaxGap.Seconds()
	if !valid {
		elapsed = 1
	}

	dir, err := os.Open(c.path("proc"))
	if err != nil {
		return nil
	}
	names, _ := dir.Readdirnames(-1)
	dir.Close()
	// Seconds since boot, the clock of each process's start time: it tells
	// which processes were born since the previous scan, and how young each is.
	uptime := 0.0
	if s, err := linuxReadValue(c.path("proc/uptime")); err == nil {
		if f := strings.Fields(s); len(f) > 0 {
			uptime, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	prevUptime := ps.uptime

	next := make(map[linuxProcKey]*linuxProcInfo, len(names))
	// Who started whom, for the owners of the rows that place.
	nodes := make(map[int32]linuxProcNode, len(names))
	all := make([]wire.ProcessRow, 0, len(names))
	zombies := 0
	btime := c.cpu.stat.btime
	if btime == 0 {
		btime = c.host.BootTime / 1000
	}
	for _, name := range names {
		if !linuxNumeric(name) {
			continue
		}
		pid64, err := strconv.ParseInt(name, 10, 32)
		if err != nil {
			continue
		}
		base := c.path("proc", name)
		data, err := linuxReadProc(filepath.Join(base, "stat"), &ps.buf)
		if err != nil {
			continue // exited since the directory was listed
		}
		comm, state, ppid, ticks, threads, start, rss, ok := linuxStatFields(data)
		if !ok {
			continue
		}
		if state == 'Z' {
			zombies++
		}
		key := linuxProcKey{pid: int32(pid64), start: start}
		old := ps.prev[key]
		var prevTicks, prevRead, prevWrite uint64
		prevIO := false
		info := old
		if old != nil {
			prevTicks, prevRead, prevWrite, prevIO = old.ticks, old.read, old.write, old.ioOK
		}
		// Seconds since it started; a process born while the scan runs
		// can come out a little negative.
		age, knownAge := 0.0, uptime > 0
		if knownAge {
			age = uptime - float64(start)/c.clkTck
		}
		settled := info != nil && info.recheck && knownAge && age >= linuxProcSettle.Seconds()
		if info == nil || info.comm != comm || settled {
			// New, or it exec'd something else, or it was described before
			// it set its title: describe it again. The counters carry over,
			// it is still the same process.
			fresh := c.describeProcess(base, comm)
			if old != nil {
				fresh.read, fresh.write, fresh.ioOK, fresh.ioDenied = old.read, old.write, old.ioOK, old.ioDenied
			}
			// Its cgroup is read again too: a process starts in its
			// parent's and is moved in its first moments.
			fresh.recheck = knownAge && age < linuxProcSettle.Seconds()
			info = fresh
		}
		info.ticks = ticks

		row := wire.ProcessRow{
			PID:     key.pid,
			Name:    info.name,
			User:    info.user,
			Path:    info.path,
			Cmd:     info.cmd,
			Memory:  rss * c.pageSize,
			Threads: threads,
		}
		if btime > 0 {
			row.Start = uint64(btime)*1e6 + uint64(float64(start)/c.clkTck*1e6)
		}
		switch {
		case valid && old != nil && ticks >= prevTicks:
			row.CPU = float64(int(float64(ticks-prevTicks)/c.clkTck/elapsed*1000+0.5)) / 10
		case valid && old == nil && knownAge && prevUptime > 0 && float64(start)/c.clkTck > prevUptime:
			// Born since the previous scan, so it has no baseline: all of
			// its CPU time falls in this window, over the time it has been
			// alive. Without this a build's compilers all rank at 0 %.
			alive := min(max(age, 1/c.clkTck), elapsed)
			row.CPU = float64(int(float64(ticks)/c.clkTck/alive*1000+0.5)) / 10
		}
		if !info.ioDenied {
			r, w, err := linuxReadProcIO(filepath.Join(base, "io"), &ps.buf)
			switch {
			case err == nil:
				if valid && old != nil && prevIO {
					row.DiskRead = Rate(prevRead, r, elapsed)
					row.DiskWrite = Rate(prevWrite, w, elapsed)
				}
				info.read, info.write, info.ioOK = r, w, true
			case linuxDenied(err):
				info.ioDenied = true // another user's process; do not ask again
			}
		}
		next[key] = info
		nodes[key.pid] = linuxProcNode{ppid: ppid, start: row.Start, info: info}
		all = append(all, row)
	}
	ps.prev = next // drops every process that exited

	rows, rank := Rank(all)
	if rows == nil {
		rows = []wire.ProcessRow{}
	}
	c.describeOwners(rows, nodes, now)
	// A baseline scan measured no rates: interval 0, as on Windows and
	// macOS, so history does not take its all-zero CPU for a measurement.
	interval := 0.0
	if valid {
		interval = math.Round(elapsed*1000) / 1000
	}
	out := &wire.Processes{
		Count:          len(all),
		SampledAt:      time.Now().UnixMilli(),
		Interval:       interval,
		GPUAttribution: false,
		Rows:           rows,
		Rank:           rank,
	}
	ps.zombies = &zombies
	ps.lastScan, ps.lastRead, ps.lastDur, ps.last, ps.uptime = now, began, time.Since(began), out, uptime
	c.cpu.procCount, c.cpu.procCountAt = len(all), now
	return out
}

// describeProcess reads the parts of a process that do not change while it
// runs: owner, executable and command line.
func (c *linuxCollector) describeProcess(base, comm string) *linuxProcInfo {
	ps := &c.procs
	info := &linuxProcInfo{comm: comm, name: comm}
	if data, err := linuxReadProc(filepath.Join(base, "status"), &ps.buf); err == nil {
		for len(data) > 0 {
			var line []byte
			line, data = linuxNextLine(data)
			if bytes.HasPrefix(line, []byte("Uid:")) {
				if f := bytes.Fields(line[4:]); len(f) > 0 {
					info.user = c.userName(string(f[0]))
				}
				break
			}
		}
	}
	if target, err := os.Readlink(filepath.Join(base, "exe")); err == nil {
		info.path = strings.TrimSuffix(target, " (deleted)")
	}
	argv0, title := "", ""
	if args, err := linuxReadLimited(filepath.Join(base, "cmdline"), 4096, &ps.argBuf); err == nil && len(args) > 0 {
		args = bytes.TrimRight(args, "\x00")
		if i := bytes.IndexByte(args, 0); i >= 0 {
			argv0 = string(args[:i])
		} else if bytes.IndexByte(args, ' ') >= 0 {
			title = string(args) // the process rewrote its argv into a title
		} else {
			argv0 = string(args)
		}
		info.cmd = redact.CommandLine(string(bytes.ReplaceAll(args, []byte{0}, []byte{' '})))
	}
	info.name = linuxProcessName(comm, info.path, argv0, title)
	return info
}

// linuxProcessName expands comm, which the kernel cuts at 15 bytes, from
// the executable or argv[0] ("gnome-shell-cal" → "gnome-shell-calendar-
// server"). A process that rewrote its command line into a title ("node
// /srv/app.js", "gunicorn: worker [app]") is named by the title's first word.
func linuxProcessName(comm, exe, argv0, title string) string {
	if len(comm) != 15 {
		return comm
	}
	for _, full := range []string{filepath.Base(exe), filepath.Base(argv0)} {
		if len(full) > len(comm) && strings.HasPrefix(full, comm) {
			return full
		}
	}
	if strings.HasPrefix(title, comm) {
		if f := strings.Fields(title); len(f) > 0 {
			if name := strings.TrimRight(filepath.Base(f[0]), ":"); name != "" {
				return name
			}
		}
	}
	return comm
}

// linuxReadProcIO reads read_bytes and write_bytes from /proc/[pid]/io.
func linuxReadProcIO(path string, buf *[]byte) (read, write uint64, err error) {
	data, err := linuxReadProc(path, buf)
	if err != nil {
		return 0, 0, err
	}
	for len(data) > 0 {
		var line []byte
		line, data = linuxNextLine(data)
		switch {
		case bytes.HasPrefix(line, []byte("read_bytes: ")):
			read, _ = linuxAtou(bytes.TrimSpace(line[12:]))
		case bytes.HasPrefix(line, []byte("write_bytes: ")):
			write, _ = linuxAtou(bytes.TrimSpace(line[13:]))
		}
	}
	return read, write, nil
}

// linuxReadLimited reads at most n bytes of a file (a command line can be
// megabytes long; the wire carries 512 characters of it).
func linuxReadLimited(path string, n int, buf *[]byte) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if cap(*buf) < n {
		*buf = make([]byte, n)
	}
	b := (*buf)[:n]
	total := 0
	for total < n {
		m, err := f.Read(b[total:])
		total += m
		if err == io.EOF || m == 0 {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	return b[:total], nil
}

// userName maps a uid to a name through /etc/passwd under the root, then the
// system's resolver (LDAP, sssd) when that is wired in. Unknown uids stay
// numeric. The cache is small (one entry per distinct owner) and reset if
// it ever grows large.
func (c *linuxCollector) userName(uid string) string {
	ps := &c.procs
	if name, ok := ps.users[uid]; ok {
		return name
	}
	if ps.users == nil || len(ps.users) > 4096 {
		ps.users = map[string]string{}
	}
	if ps.passwd == nil {
		ps.passwd = map[string]string{}
		if data, err := linuxReadFile(c.path("etc/passwd")); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				f := strings.Split(line, ":")
				if len(f) >= 3 && f[0] != "" {
					if _, dup := ps.passwd[f[2]]; !dup {
						ps.passwd[f[2]] = f[0]
					}
				}
			}
		}
	}
	name := ps.passwd[uid]
	if name == "" && c.lookupUser != nil {
		name = c.lookupUser(uid)
	}
	if name == "" {
		name = uid
	}
	ps.users[uid] = name
	return name
}
