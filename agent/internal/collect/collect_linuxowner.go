package collect

// What a Linux process runs in, from its cgroup: a container (Docker,
// Podman, containerd, CRI-O, LXC) or a systemd service, the system's or a
// user's. No build tag: see collect_linuxfs.go.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/wire"
)

// linuxProcNode is a process's place in the tree for one scan.
type linuxProcNode struct {
	ppid  int32
	start uint64 // µs since the epoch, 0 when unknown
	info  *linuxProcInfo
}

// linuxCgroupTTL is how long a process's cgroup is trusted before it is
// read again: a process starts in its parent's and is moved (docker exec,
// systemd-run), and a ranked row is read every scan otherwise.
const linuxCgroupTTL = 60 * time.Second

// linuxHex reports whether s is n lowercase hex digits (a container id).
func linuxHex(s string, n int) bool {
	return len(s) == n && strings.Trim(s, "0123456789abcdef") == ""
}

// linuxScopeID returns the container id in a systemd scope name such as
// docker-<id>.scope, for one of the given prefixes.
func linuxScopeID(comp string, prefixes ...string) (id string, ok bool) {
	if !strings.HasSuffix(comp, ".scope") {
		return "", false
	}
	for _, prefix := range prefixes {
		if id, found := strings.CutPrefix(strings.TrimSuffix(comp, ".scope"), prefix); found && linuxHex(id, 64) {
			return id, true
		}
	}
	return "", false
}

// linuxUnescapeUnit undoes systemd's \xNN escaping in a unit name
// ("dev-disk-by\x2duuid" → "dev-disk-by-uuid").
func linuxUnescapeUnit(name string) string {
	if !strings.Contains(name, `\x`) {
		return name
	}
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		if name[i] == '\\' && i+3 < len(name) && name[i+1] == 'x' {
			hi, lo := strings.IndexByte("0123456789abcdef", name[i+2]), strings.IndexByte("0123456789abcdef", name[i+3])
			if hi >= 0 && lo >= 0 && hi*16+lo >= 0x20 && hi*16+lo < 0x7f {
				b.WriteByte(byte(hi*16 + lo))
				i += 3
				continue
			}
		}
		b.WriteByte(name[i])
	}
	return b.String()
}

// linuxCgroupPathOwner reads one cgroup path. A container is found from the
// outside in, so a service inside a container belongs to the container; a
// service is the innermost one, past a user's manager (user@1000.service)
// to the unit it runs. dockerID is set for a Docker container, whose name
// the daemon knows; name is then its short id.
func linuxCgroupPathOwner(path string) (kind, name, dockerID string) {
	comps := strings.Split(path, "/")
	for i, comp := range comps {
		if id, ok := linuxScopeID(comp, "docker-"); ok {
			return "container", id[:12], id
		}
		if id, ok := linuxScopeID(comp, "libpod-", "cri-containerd-", "crio-"); ok {
			return "container", id[:12], ""
		}
		if linuxHex(comp, 64) && i > 0 {
			switch prev := comps[i-1]; {
			case prev == "docker": // the cgroupfs driver
				return "container", comp[:12], comp
			case strings.HasPrefix(prev, "pod"), prev == "libpod_parent": // kubepods, rootless podman
				return "container", comp[:12], ""
			}
		}
		if name, ok := strings.CutPrefix(comp, "lxc.payload."); ok && name != "" {
			return "container", name, ""
		}
		if comp == "lxc" && i+1 < len(comps) && comps[i+1] != "" {
			return "container", comps[i+1], ""
		}
	}
	for i := len(comps) - 1; i >= 0; i-- {
		if comp := comps[i]; strings.HasSuffix(comp, ".service") && !strings.HasPrefix(comp, "user@") {
			return "service", linuxUnescapeUnit(comp), ""
		}
	}
	return "", "", ""
}

// linuxCgroupOwner reads /proc/[pid]/cgroup. On cgroup v2 it is one line,
// "0::/path". On v1 and hybrid hosts every controller has its own; a
// container shows in any of them, and services in the name=systemd one.
func linuxCgroupOwner(data []byte) (kind, name, dockerID string) {
	var service string
	for len(data) > 0 {
		var line []byte
		line, data = linuxNextLine(data)
		parts := bytes.SplitN(line, []byte{':'}, 3)
		if len(parts) != 3 {
			continue
		}
		k, n, id := linuxCgroupPathOwner(string(parts[2]))
		switch k {
		case "container":
			return k, n, id
		case "service":
			if controllers := string(parts[1]); service == "" && (controllers == "" || controllers == "name=systemd") {
				service = n
			}
		}
	}
	if service != "" {
		return "service", service, ""
	}
	return "", "", ""
}

// describeOwners fills in, for the rows that placed, what each runs under:
// its container or service from its cgroup, the master process from its
// parents. Only those rows: a cgroup is a file read each, and the rankings
// hold a few dozen processes between them.
func (c *linuxCollector) describeOwners(rows []wire.ProcessRow, nodes map[int32]linuxProcNode, now time.Time) {
	ps := &c.procs
	node := func(pid int32) (procNode, bool) {
		n, ok := nodes[pid]
		if !ok || n.info == nil {
			return procNode{}, false
		}
		return procNode{ppid: n.ppid, name: n.info.name, start: n.start}, true
	}
	for i := range rows {
		row := &rows[i]
		n, ok := nodes[row.PID]
		if !ok || n.info == nil {
			continue
		}
		info := n.info
		if info.cgroupAt.IsZero() || now.Sub(info.cgroupAt) > linuxCgroupTTL {
			info.cgroupAt = now
			info.ownerKind, info.ownerName, info.dockerID = "", "", ""
			if data, err := linuxReadProc(c.path("proc", strconv.Itoa(int(row.PID)), "cgroup"), &ps.buf); err == nil {
				info.ownerKind, info.ownerName, info.dockerID = linuxCgroupOwner(data)
			}
		}
		name := info.ownerName
		if info.dockerID != "" {
			if known := c.dockerName(info.dockerID, now); known != "" {
				name = known
			}
		}
		setOwner(row, n.ppid, traceLineage(row.PID, node), info.ownerKind, name)
	}
}

// linuxDockerNames is what Docker calls its containers, by id.
type linuxDockerNames struct {
	names map[string]string
	asked time.Time
	ok    bool // the last ask was answered
}

const (
	// linuxDockerRefresh is the soonest the daemon is asked again for a
	// container it did not list (one that has only just started).
	linuxDockerRefresh = 15 * time.Second
	// linuxDockerRetry is how long a daemon that did not answer (no
	// socket, or one this user may not open) is left alone.
	linuxDockerRetry = 5 * time.Minute
	// linuxDockerTimeout bounds the whole ask: a sample must not wait on a
	// daemon that is busy.
	linuxDockerTimeout = 300 * time.Millisecond
)

// dockerName returns Docker's name for a container, or "" when the daemon
// cannot be asked. The cgroup gives only the id, and "871f422705c4" tells a
// person nothing "crowdsec" does. It is one read-only request to the
// daemon's own socket, GET /containers/json, made only when a ranked
// process is in a container not yet named, and only where this user may
// open the socket (root, or a member of the docker group).
func (c *linuxCollector) dockerName(id string, now time.Time) string {
	d := &c.procs.docker
	if name, ok := d.names[id]; ok {
		return name
	}
	wait := linuxDockerRefresh
	if !d.ok {
		wait = linuxDockerRetry
	}
	if !d.asked.IsZero() && now.Sub(d.asked) < wait {
		return ""
	}
	d.asked = now
	names, err := linuxDockerList(c.path("run/docker.sock"), linuxDockerTimeout)
	if errors.Is(err, fs.ErrNotExist) {
		// /var/run is /run on anything recent; older hosts keep them apart.
		// Only when there is no socket: a daemon too busy to answer is the
		// same one there, and would take as long again.
		names, err = linuxDockerList(c.path("var/run/docker.sock"), linuxDockerTimeout)
	}
	d.ok = err == nil
	if err == nil {
		d.names = names // replaced whole: a removed container's name goes with it
	}
	return d.names[id]
}

// linuxDockerList asks the Docker daemon at socket for its running
// containers and returns their names by id. HTTP/1.0, so the answer comes
// unchunked and the daemon closes the connection after it.
func linuxDockerList(socket string, timeout time.Duration) (map[string]string, error) {
	conn, err := net.DialTimeout("unix", socket, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(conn, "GET /containers/json HTTP/1.0\r\nHost: docker\r\nUser-Agent: rex-boing-agent\r\n\r\n"); err != nil {
		return nil, err
	}
	// A listing runs to a few kilobytes a container; 8 MiB is thousands.
	data, err := io.ReadAll(io.LimitReader(conn, 8<<20))
	if err != nil {
		return nil, err
	}
	head, body, found := bytes.Cut(data, []byte("\r\n\r\n"))
	status, _, _ := bytes.Cut(head, []byte("\r\n"))
	if f := bytes.Fields(status); !found || len(f) < 2 || string(f[1]) != "200" {
		return nil, io.ErrUnexpectedEOF
	}
	var list []struct {
		ID    string   `json:"Id"`
		Names []string `json:"Names"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, err
	}
	names := make(map[string]string, len(list))
	for _, item := range list {
		if len(item.Names) == 0 {
			continue
		}
		if name := strings.TrimPrefix(item.Names[0], "/"); name != "" {
			names[item.ID] = name
		}
	}
	return names, nil
}
