package collect

import (
	"testing"

	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/wire"
)

// lineageTTree is a process table: pid → parent and name.
type lineageTTree map[int32]procNode

func (tree lineageTTree) node(pid int32) (procNode, bool) {
	n, ok := tree[pid]
	return n, ok
}

func lineageTNames(parents []wire.ProcessAncestor) string {
	out := ""
	for i, p := range parents {
		if i > 0 {
			out += " < "
		}
		out += p.Name
	}
	return out
}

func TestTraceLineage(t *testing.T) {
	tree := lineageTTree{
		1: {0, "systemd", 0},
		// A build over SSH.
		300: {1, "sshd", 0}, 301: {300, "sshd-session", 0}, 302: {301, "-bash", 0},
		303: {302, "make", 0}, 304: {303, "sh", 0}, 305: {304, "cc1", 0},
		// A user service: pm2 and an app under the user's manager.
		200: {1, "systemd", 0}, 201: {200, "PM2 v7.0.4: God", 0}, 202: {201, "node", 0},
		// A container: its shim, an init, a server and a worker.
		100: {1, "containerd-shim-runc-v2", 0}, 101: {100, "tini", 0},
		102: {101, "gunicorn: master", 0}, 103: {102, "gunicorn: worker", 0},
		// tmux, with nothing but a shell under it.
		400: {1, "tmux: server", 0}, 401: {400, "fish", 0}, 402: {401, "htop", 0},
		// Kernel threads.
		2: {0, "kthreadd", 0}, 50: {2, "kworker/3:1", 0},
		// A loop, and a parent that is gone.
		600: {601, "a", 0}, 601: {600, "b", 0}, 700: {9999, "orphan", 0},
	}
	cases := []struct {
		pid     int32
		parents string
		master  string
	}{
		{305, "sh < make < -bash < sshd-session < sshd", "make"},
		{303, "-bash < sshd-session < sshd", "sshd"}, // the session it came in on
		{302, "sshd-session < sshd", "sshd"},
		{202, "PM2 v7.0.4: God < systemd", "PM2 v7.0.4: God"},
		{201, "systemd", ""},
		{103, "gunicorn: master < tini < containerd-shim-runc-v2", "gunicorn: master"},
		{102, "tini < containerd-shim-runc-v2", ""},
		{402, "fish < tmux: server", "tmux: server"},
		{50, "kthreadd", ""},
		{300, "", ""},
		{600, "b", "b"},
		{700, "", ""},
		{4242, "", ""},
	}
	for _, c := range cases {
		l := traceLineage(c.pid, tree.node)
		master := ""
		if l.master != nil {
			master = l.master.Name
		}
		if got := lineageTNames(l.parents); got != c.parents || master != c.master {
			t.Errorf("pid %d: parents %q master %q, want %q and %q", c.pid, got, master, c.parents, c.master)
		}
	}

	// A deep trail lists only its nearest ancestors, and still finds the
	// master at its top.
	deep := lineageTTree{1: {0, "systemd", 0}, 10: {1, "supervisord", 0}}
	for pid := int32(11); pid <= 30; pid++ {
		deep[pid] = procNode{pid - 1, "worker", 0}
	}
	l := traceLineage(30, deep.node)
	if len(l.parents) != lineageListed || l.master == nil || l.master.PID != 10 {
		t.Errorf("deep trail: %d parents, master %+v", len(l.parents), l.master)
	}
}

// Windows keeps a dead parent's pid in its children, and the number is
// reused: a "parent" that started after the child is somebody else.
func TestTraceLineageReusedParent(t *testing.T) {
	tree := lineageTTree{
		10: {4, "explorer.exe", 100},
		20: {10, "Code.exe", 200},
		21: {20, "node.exe", 300},
		30: {40, "old.exe", 300},
		40: {10, "newcomer.exe", 900}, // took the pid of old.exe's parent
		50: {10, "WindowsTerminal.exe", 200}, 51: {50, "OpenConsole.exe", 210},
		52: {50, "PowerShell.EXE", 220}, 53: {52, "ffmpeg.exe", 400},
	}
	if l := traceLineage(21, tree.node); l.master == nil || l.master.Name != "Code.exe" || lineageTNames(l.parents) != "Code.exe < explorer.exe" {
		t.Errorf("node.exe: %+v", l)
	}
	if l := traceLineage(30, tree.node); l.master != nil || len(l.parents) != 0 {
		t.Errorf("a reused parent pid was followed: %+v", l)
	}
	if l := traceLineage(53, tree.node); l.master == nil || l.master.Name != "WindowsTerminal.exe" {
		t.Errorf("ffmpeg.exe: %+v", l)
	}
	if l := traceLineage(20, tree.node); l.master != nil {
		t.Errorf("an app started from the desktop has no master: %+v", l.master)
	}
}

func TestSetOwner(t *testing.T) {
	master := &wire.ProcessAncestor{PID: 7, Name: "make"}
	trail := procLineage{parents: []wire.ProcessAncestor{{PID: 8, Name: "sh"}, *master}, master: master}

	row := wire.ProcessRow{PID: 9, Name: "cc1"}
	setOwner(&row, 8, trail, "", "")
	if row.PPID != 8 || row.Owner != "make" || row.OwnerKind != "process" || row.OwnerPID != 7 || row.Via != "" || len(row.Parents) != 2 {
		t.Errorf("no unit: %+v", row)
	}
	row = wire.ProcessRow{PID: 9, Name: "cc1"}
	setOwner(&row, 8, trail, "service", "build.service")
	if row.Owner != "build.service" || row.OwnerKind != "service" || row.OwnerPID != 0 || row.Via != "make" || row.ViaPID != 7 {
		t.Errorf("in a service: %+v", row)
	}
	// A unit's own main process says nothing its name does not.
	for _, unit := range []struct{ kind, name string }{{"service", "cloudflared.service"}, {"container", "cloudflared"}} {
		row = wire.ProcessRow{PID: 9, Name: "cloudflared"}
		setOwner(&row, 1, procLineage{}, unit.kind, unit.name)
		if row.Owner != "" || row.OwnerKind != "" || row.PPID != 1 {
			t.Errorf("%s's own process: %+v", unit.name, row)
		}
	}
	row = wire.ProcessRow{PID: 9, Name: "dockerd"}
	setOwner(&row, 1, procLineage{}, "service", "docker.service")
	if row.Owner != "docker.service" {
		t.Errorf("a unit named otherwise than its process: %+v", row)
	}
	row = wire.ProcessRow{PID: 9, Name: "idle"}
	setOwner(&row, 0, procLineage{}, "", "")
	if row.PPID != 0 || row.Owner != "" || row.Parents != nil {
		t.Errorf("nothing known: %+v", row)
	}
}

func TestBareProcName(t *testing.T) {
	for name, want := range map[string]string{
		"-bash": "bash", "tmux: server": "tmux", "PowerShell.EXE": "powershell", "sshd": "sshd",
		"gunicorn: worker [app]": "gunicorn", "cmd.exe": "cmd",
	} {
		if got := bareProcName(name); got != want {
			t.Errorf("bareProcName(%q) = %q, want %q", name, got, want)
		}
	}
}
