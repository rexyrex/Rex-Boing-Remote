package collect

// What a process belongs to, from the processes that started it. Shared by
// the Linux and Windows collectors; the macOS agent resolves the same in
// Swift (RexBoingKit's ProcessLineage), and the rules here follow it.

import (
	"strings"

	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/wire"
)

// procNode is one process as the trail sees it.
type procNode struct {
	ppid  int32
	name  string
	start uint64 // µs since the epoch, 0 when unknown
}

// procLineage is the trail above one process.
type procLineage struct {
	// parents are the processes that started it, nearest first, without
	// init: at most lineageListed of them.
	parents []wire.ProcessAncestor
	// master is the outermost of them worth naming as what started it:
	// not a shell or a wrapper. A session's root (sshd, tmux, cron) is
	// named only when nothing under it is. Nil when there is none.
	master *wire.ProcessAncestor
}

const (
	// lineageDepth is how far up a trail is followed. Real ones are a
	// handful of processes deep; the cap is for a table read while it
	// changed.
	lineageDepth = 24
	// lineageListed is how many ancestors a row carries.
	lineageListed = 6
)

// lineagePlumbing are processes that pass a command along without being
// what ran it: init and its helpers, shells, wrappers, container shims.
// Names are compared as bareProcName leaves them.
var lineagePlumbing = map[string]bool{
	"systemd": true, "init": true, "launchd": true, "kthreadd": true, "(sd-pam)": true,
	"sh": true, "bash": true, "zsh": true, "fish": true, "dash": true, "ash": true, "ksh": true,
	"tcsh": true, "csh": true, "nu": true, "pwsh": true, "xonsh": true, "elvish": true,
	"login": true, "sudo": true, "su": true, "doas": true, "runuser": true, "env": true,
	"nohup": true, "nice": true, "ionice": true, "time": true, "timeout": true, "script": true,
	"setsid": true, "xargs": true, "stdbuf": true, "systemd-run": true, "dbus-run-session": true,
	"start-stop-daemon": true, "bwrap": true,
	"tini": true, "dumb-init": true, "docker-init": true, "containerd-shim": true,
	"containerd-shim-runc-v2": true, "conmon": true, "s6-svscan": true, "s6-supervise": true,
	"runsv": true, "runsvdir": true,
	// Windows.
	"system": true, "smss": true, "csrss": true, "wininit": true, "winlogon": true,
	"services": true, "svchost": true, "userinit": true, "explorer": true, "sihost": true,
	"cmd": true, "powershell": true, "conhost": true, "openconsole": true,
	"runtimebroker": true, "taskhostw": true, "wsl": true, "wslhost": true,
}

// lineageSessionRoots are where a session starts.
var lineageSessionRoots = map[string]bool{
	"sshd": true, "sshd-session": true, "tmux": true, "screen": true, "zellij": true,
	"mosh-server": true, "cron": true, "crond": true, "atd": true, "windowsterminal": true,
}

// bareProcName reduces a process name to what the lists above hold: a login
// shell is "-bash", tmux's server "tmux: server", and Windows adds ".exe"
// in whatever case the file has.
func bareProcName(name string) string {
	name = strings.TrimPrefix(name, "-")
	if i := strings.IndexByte(name, ':'); i >= 0 {
		name = name[:i]
	}
	name = strings.ToLower(strings.TrimSpace(name))
	return strings.TrimSuffix(name, ".exe")
}

// traceLineage follows pid's parents up to init. node returns a process by
// pid, false when it is gone. A parent that started after its child is a
// reused pid (Windows keeps a dead parent's number in the child), and ends
// the trail.
func traceLineage(pid int32, node func(int32) (procNode, bool)) procLineage {
	var out procLineage
	cur, ok := node(pid)
	if !ok {
		return out
	}
	seen := map[int32]bool{pid: true}
	var chain []wire.ProcessAncestor
	for len(chain) < lineageDepth {
		next := cur.ppid
		if next <= 1 || seen[next] {
			break
		}
		parent, ok := node(next)
		if !ok || parent.name == "" {
			break
		}
		if parent.start > 0 && cur.start > 0 && parent.start > cur.start {
			break
		}
		seen[next] = true
		chain = append(chain, wire.ProcessAncestor{PID: next, Name: parent.name})
		cur = parent
	}
	if len(chain) == 0 {
		return out
	}
	var session *wire.ProcessAncestor
	for i := len(chain) - 1; i >= 0; i-- {
		bare := bareProcName(chain[i].Name)
		if lineagePlumbing[bare] {
			continue
		}
		if lineageSessionRoots[bare] {
			if session == nil {
				session = &chain[i]
			}
			continue
		}
		out.master = &chain[i]
		break
	}
	if out.master == nil {
		out.master = session
	}
	if out.master != nil {
		m := *out.master // not into chain, which is cut below
		out.master = &m
	}
	if len(chain) > lineageListed {
		chain = chain[:lineageListed]
	}
	out.parents = chain
	return out
}

// setOwner writes a row's owner from its trail and from what the system
// itself says it runs in (kind "container" or "service" with its name, or
// neither). The unit's own main process gets no owner: "cloudflared" in
// cloudflared.service says nothing its name does not.
func setOwner(row *wire.ProcessRow, ppid int32, l procLineage, kind, name string) {
	if ppid > 0 {
		row.PPID = ppid
	}
	row.Parents = l.parents
	if kind != "" && name != "" {
		if l.master == nil && (name == row.Name || strings.TrimSuffix(name, ".service") == row.Name) {
			return
		}
		row.Owner, row.OwnerKind = name, kind
		if l.master != nil {
			row.Via, row.ViaPID = l.master.Name, l.master.PID
		}
		return
	}
	if l.master != nil {
		row.Owner, row.OwnerKind, row.OwnerPID = l.master.Name, "process", l.master.PID
	}
}
