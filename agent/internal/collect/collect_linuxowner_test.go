package collect

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/wire"
)

const linuxTContainerID = "871f422705c44e573928580b06d9f88c9b91fedc1cc3483d2606bbc3cdbc24b1"

func TestLinuxCgroupOwner(t *testing.T) {
	id := linuxTContainerID
	cases := []struct{ cgroup, kind, name, docker string }{
		// cgroup v2, the systemd driver: what a current Docker host shows.
		{"0::/system.slice/docker-" + id + ".scope\n", "container", id[:12], id},
		// systemd inside the container: still the container's.
		{"0::/system.slice/docker-" + id + ".scope/system.slice/nginx.service\n", "container", id[:12], id},
		// The cgroupfs driver, on v2 and on v1 (every controller says so).
		{"0::/docker/" + id + "\n", "container", id[:12], id},
		{"12:pids:/docker/" + id + "\n11:memory:/docker/" + id + "\n1:name=systemd:/docker/" + id + "\n", "container", id[:12], id},
		{"0::/machine.slice/libpod-" + id + ".scope/container\n", "container", id[:12], ""},
		{"0::/machine.slice/libpod-conmon-" + id + ".scope\n", "", "", ""},
		{"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1234.slice/cri-containerd-" + id + ".scope\n", "container", id[:12], ""},
		{"0::/kubepods/burstable/pod7a1c/" + id + "\n", "container", id[:12], ""},
		{"0::/lxc.payload.web/system.slice/nginx.service\n", "container", "web", ""},
		{"5:memory:/lxc/101/ns\n1:name=systemd:/lxc/101/ns/system.slice/cron.service\n", "container", "101", ""},
		// Services: the system's, and one under a user's manager.
		{"0::/system.slice/cloudflared.service\n", "service", "cloudflared.service", ""},
		{"0::/user.slice/user-1000.slice/user@1000.service/app.slice/rexy-pm2.service\n", "service", "rexy-pm2.service", ""},
		{"0::/system.slice/system-getty.slice/getty@tty1.service\n", "service", "getty@tty1.service", ""},
		{`0::/system.slice/dev-disk-by\x2duuid-fsck.service` + "\n", "service", "dev-disk-by-uuid-fsck.service", ""},
		// v1: the service is in the name=systemd hierarchy, not a controller's.
		{"11:memory:/system.slice/nginx.service\n1:name=systemd:/system.slice/nginx.service\n0::/system.slice/nginx.service\n", "service", "nginx.service", ""},
		{"11:memory:/user.slice\n1:name=systemd:/user.slice/user-1000.slice/session-3.scope\n", "", "", ""},
		// A login session, a user's manager itself, the root: nothing to name.
		{"0::/user.slice/user-1000.slice/session-12451.scope\n", "", "", ""},
		{"0::/user.slice/user-1000.slice/user@1000.service/init.scope\n", "", "", ""},
		{"0::/\n", "", "", ""},
		{"", "", "", ""},
		{"garbage\n", "", "", ""},
	}
	for _, c := range cases {
		kind, name, docker := linuxCgroupOwner([]byte(c.cgroup))
		if kind != c.kind || name != c.name || docker != c.docker {
			t.Errorf("%q: %q %q %q, want %q %q %q", c.cgroup, kind, name, docker, c.kind, c.name, c.docker)
		}
	}
}

// linuxTDocker serves one canned answer per connection on a Unix socket, as
// the Docker daemon answers an HTTP/1.0 request, and counts the asks.
func linuxTDocker(t *testing.T, socket string, answer func() string) *atomic.Int32 {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(socket), 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Skipf("no Unix sockets here: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	asks := &atomic.Int32{}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			asks.Add(1)
			buf := make([]byte, 1024)
			n, _ := conn.Read(buf)
			if !strings.HasPrefix(string(buf[:n]), "GET /containers/json HTTP/1.0\r\n") {
				io.WriteString(conn, "HTTP/1.0 400 Bad Request\r\n\r\n")
			} else {
				io.WriteString(conn, answer())
			}
			conn.Close()
		}
	}()
	return asks
}

// linuxTShortRoot is a root short enough for a Unix socket's path (104
// bytes on macOS), which a test's own temporary directory is not there.
// Where there is no /tmp (Windows) the system's own is short enough.
func linuxTShortRoot(t *testing.T) string {
	t.Helper()
	root, err := os.MkdirTemp("/tmp", "rb")
	if err != nil {
		root, err = os.MkdirTemp("", "rb")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	return root
}

func TestLinuxDockerList(t *testing.T) {
	root := linuxTShortRoot(t)
	body := `[{"Id":"` + linuxTContainerID + `","Names":["/crowdsec"],"Labels":{"secret":"x"}},{"Id":"abc","Names":[]}]`
	answer := "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n" + body
	linuxTDocker(t, filepath.Join(root, "ok.sock"), func() string { return answer })
	names, err := linuxDockerList(filepath.Join(root, "ok.sock"), time.Second)
	if err != nil || len(names) != 1 || names[linuxTContainerID] != "crowdsec" {
		t.Errorf("names %v, %v", names, err)
	}
	for name, reply := range map[string]string{
		"denied":  "HTTP/1.0 403 Forbidden\r\n\r\n{\"message\":\"no\"}",
		"garbage": "HTTP/1.0 200 OK\r\n\r\nnot json",
		"empty":   "",
	} {
		socket := filepath.Join(root, name+".sock")
		linuxTDocker(t, socket, func() string { return reply })
		if names, err := linuxDockerList(socket, time.Second); err == nil {
			t.Errorf("%s: answered %v", name, names)
		}
	}
	if _, err := linuxDockerList(filepath.Join(root, "missing.sock"), time.Second); err == nil {
		t.Errorf("a missing socket answered")
	}
}

// linuxTProc writes one process under root/proc: its stat line with the
// given parent, an owner, a command line and a cgroup.
func linuxTProc(t *testing.T, root string, pid, ppid int, comm, cgroup string) {
	t.Helper()
	base := fmt.Sprintf("proc/%d/", pid)
	linuxTPut(t, root, base+"stat", fmt.Sprintf("%d (%s) S %d %d %d 0 -1 0 0 0 0 0 10 5 0 0 20 0 1 0 5000 1000 2000 0\n", pid, comm, ppid, pid, pid))
	linuxTPut(t, root, base+"status", "Name:\t"+comm+"\nUid:\t1000\t1000\t1000\t1000\n")
	linuxTPut(t, root, base+"cmdline", comm+"\x00")
	if cgroup != "" {
		linuxTPut(t, root, base+"cgroup", "0::"+cgroup+"\n")
	}
}

func TestLinuxProcessOwners(t *testing.T) {
	root := linuxTShortRoot(t)
	linuxTPut(t, root, "proc/uptime", "1000.00 0\n")
	user := "/user.slice/user-1000.slice"
	container := "/system.slice/docker-" + linuxTContainerID + ".scope"
	linuxTProc(t, root, 1, 0, "systemd", "/init.scope")
	// A container: shim, init, server, worker.
	linuxTProc(t, root, 100, 1, "containerd-shim", "/system.slice/containerd.service")
	linuxTProc(t, root, 101, 100, "tini", container)
	linuxTProc(t, root, 102, 101, "gunicorn", container)
	linuxTProc(t, root, 103, 102, "python", container)
	// A user service: pm2 and an app.
	linuxTProc(t, root, 200, 1, "systemd", user+"/user@1000.service/init.scope")
	linuxTProc(t, root, 201, 200, "pm2", user+"/user@1000.service/app.slice/rexy-pm2.service")
	linuxTProc(t, root, 202, 201, "node", user+"/user@1000.service/app.slice/rexy-pm2.service")
	// A build over SSH, in a login session's scope.
	linuxTProc(t, root, 300, 1, "sshd", "/system.slice/ssh.service")
	linuxTProc(t, root, 301, 300, "bash", user+"/session-3.scope")
	linuxTProc(t, root, 302, 301, "make", user+"/session-3.scope")
	linuxTProc(t, root, 303, 302, "cc1", user+"/session-3.scope")
	// A system service's own process, and one whose cgroup cannot be read.
	linuxTProc(t, root, 400, 1, "cloudflared", "/system.slice/cloudflared.service")
	linuxTProc(t, root, 500, 1, "mystery", "")

	names := `[{"Id":"` + linuxTContainerID + `","Names":["/authentik-server"]}]`
	asks := linuxTDocker(t, filepath.Join(root, "run/docker.sock"), func() string {
		return "HTTP/1.0 200 OK\r\n\r\n" + names
	})

	c := newLinuxCollector(root)
	p := c.sampleProcesses(time.Now())
	if p == nil {
		t.Fatal("no process table")
	}
	rows := map[int32]wire.ProcessRow{}
	for _, r := range p.Rows {
		rows[r.PID] = r
	}
	type owner struct {
		ppid             int32
		owner, kind, via string
	}
	for pid, want := range map[int32]owner{
		103: {102, "authentik-server", "container", "gunicorn"},
		102: {101, "authentik-server", "container", ""},
		202: {201, "rexy-pm2.service", "service", "pm2"},
		201: {200, "rexy-pm2.service", "service", ""},
		303: {302, "make", "process", ""},
		302: {301, "sshd", "process", ""},
		300: {1, "ssh.service", "service", ""},
		400: {1, "", "", ""},
		500: {1, "", "", ""},
		1:   {0, "", "", ""},
	} {
		r, ok := rows[pid]
		if !ok {
			t.Errorf("pid %d did not place", pid)
			continue
		}
		if got := (owner{r.PPID, r.Owner, r.OwnerKind, r.Via}); got != want {
			t.Errorf("pid %d (%s): %+v, want %+v", pid, r.Name, got, want)
		}
	}
	if r := rows[303]; r.OwnerPID != 302 || lineageTNames(r.Parents) != "make < bash < sshd" {
		t.Errorf("cc1's trail: owner pid %d, parents %q", r.OwnerPID, lineageTNames(r.Parents))
	}
	if r := rows[103]; r.ViaPID != 102 || r.OwnerPID != 0 {
		t.Errorf("the worker's master: via pid %d, owner pid %d", r.ViaPID, r.OwnerPID)
	}

	// The daemon was asked once for the whole table, and is not asked again
	// while it has named every container seen.
	linuxTPause(c, 2*time.Second)
	c.sampleProcesses(time.Now())
	if asks.Load() != 1 {
		t.Errorf("the Docker daemon was asked %d times, want 1", asks.Load())
	}

	// A container the daemon did not list keeps its short id, and the
	// daemon is left alone until linuxDockerRefresh has passed.
	other := strings.Repeat("ab", 32)
	linuxTProc(t, root, 600, 100, "redis-server", "/system.slice/docker-"+other+".scope")
	linuxTProc(t, root, 601, 600, "redis-worker", "/system.slice/docker-"+other+".scope")
	linuxTPause(c, 2*time.Second)
	p = c.sampleProcesses(time.Now())
	for _, r := range p.Rows {
		if r.PID == 601 && (r.Owner != other[:12] || r.OwnerKind != "container" || r.Via != "redis-server") {
			t.Errorf("an unnamed container: %+v", r)
		}
	}
	if asks.Load() != 1 {
		t.Errorf("the Docker daemon was asked again within %v: %d asks", linuxDockerRefresh, asks.Load())
	}
	names = `[{"Id":"` + other + `","Names":["/redis"]}]`
	c.procs.docker.asked = time.Now().Add(-linuxDockerRefresh - time.Second)
	linuxTPause(c, 2*time.Second)
	p = c.sampleProcesses(time.Now())
	for _, r := range p.Rows {
		if r.PID == 601 && r.Owner != "redis" {
			t.Errorf("a container named since: %+v", r)
		}
	}
	if asks.Load() != 2 {
		t.Errorf("the Docker daemon was asked %d times in all, want 2", asks.Load())
	}
	// The listing replaced the names whole: a container gone from it has
	// lost its name by the next scan, and is its short id again.
	linuxTPause(c, 2*time.Second)
	p = c.sampleProcesses(time.Now())
	for _, r := range p.Rows {
		if r.PID == 103 && r.Owner != linuxTContainerID[:12] {
			t.Errorf("a container no longer listed kept a name: %+v", r)
		}
	}
}

// Without a daemon to ask, a container is its short id, and the daemon is
// not looked for again on every scan.
func TestLinuxProcessOwnersNoDocker(t *testing.T) {
	root := linuxTShortRoot(t)
	linuxTPut(t, root, "proc/uptime", "1000.00 0\n")
	container := "/system.slice/docker-" + linuxTContainerID + ".scope"
	linuxTProc(t, root, 1, 0, "systemd", "/init.scope")
	linuxTProc(t, root, 102, 1, "gunicorn", container)
	linuxTProc(t, root, 103, 102, "python", container)
	c := newLinuxCollector(root)
	p := c.sampleProcesses(time.Now())
	for _, r := range p.Rows {
		if r.PID == 103 && (r.Owner != linuxTContainerID[:12] || r.OwnerKind != "container" || r.Via != "gunicorn") {
			t.Errorf("without Docker: %+v", r)
		}
	}
	asked := c.procs.docker.asked
	if asked.IsZero() || c.procs.docker.ok {
		t.Errorf("the missing daemon: asked %v ok %v", asked, c.procs.docker.ok)
	}
	linuxTPause(c, 2*time.Second)
	c.sampleProcesses(time.Now())
	if !c.procs.docker.asked.Equal(asked) {
		t.Errorf("a missing daemon was looked for again on the next scan")
	}
}
