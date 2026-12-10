//go:build !windows

package serve

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestEndpointIsPrivate(t *testing.T) {
	dir := shortDir(t)
	stop := start(t, dir)
	defer stop()
	sock := socketPath(dir)
	for path, want := range map[string]os.FileMode{filepath.Dir(sock): 0o700, sock: 0o600} {
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s has mode %v, want %v", path, fi.Mode().Perm(), want)
		}
	}
	// A directory others can enter is refused by clients.
	os.Chmod(filepath.Dir(sock), 0o755)
	if _, err := Query(dir, time.Second); err == nil || !strings.Contains(err.Error(), "other users") {
		t.Errorf("a client used an endpoint in an open directory: %v", err)
	}
	os.Chmod(filepath.Dir(sock), 0o700)
}

func TestSocketPathFallsBack(t *testing.T) {
	long := "/home/" + strings.Repeat("a", 120)
	// Fixed, not $TMPDIR, which a service and an SSH session may not share.
	t.Setenv("TMPDIR", "/somewhere/else")
	p := socketPath(long)
	if want := fmt.Sprintf("/tmp/rex-boing-remote-%d/serve.sock", os.Getuid()); p != want {
		t.Errorf("long home: %s, want %s", p, want)
	}
	if p := socketPath("/home/alex/.local/share/rex-boing-remote"); p != "/home/alex/.local/share/rex-boing-remote/run/serve.sock" {
		t.Errorf("short home: %s", p)
	}
}

// The fallback directory outside the install directory is removed once
// the serve has stopped, and left alone while it runs.
func TestFallbackEndpointRemoved(t *testing.T) {
	saved := fallbackBase
	fallbackBase = shortDir(t)
	t.Cleanup(func() { fallbackBase = saved })
	dir := filepath.Join(shortDir(t), strings.Repeat("a", 100))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	run := filepath.Dir(socketPath(dir))
	if !strings.HasPrefix(run, fallbackBase) {
		t.Fatalf("endpoint %s is not in the fallback directory", run)
	}
	stop := start(t, dir)
	if err := RemoveEndpoint(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Query(dir, time.Second); err != nil {
		t.Fatalf("removed the endpoint of a running serve: %v", err)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if err := RemoveEndpoint(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(run); !os.IsNotExist(err) {
		t.Errorf("%s left behind: %v", run, err)
	}
	// The directory inside a short install directory goes with it, not here.
	short := shortDir(t)
	stop = start(t, short)
	stop()
	RemoveEndpoint(short)
	if _, err := os.Stat(filepath.Join(short, "run")); err != nil {
		t.Errorf("removed %s/run: %v", short, err)
	}
}

// A peer whose user cannot be read, or is someone else, is refused; only a
// system with no way to read it at all falls back on the directory.
func TestPeerCheckFailsClosed(t *testing.T) {
	// The serve reads peerCred on its own goroutine: it is set once, before
	// the serve starts, to a function each case swaps atomically.
	saved := peerCred
	var cred atomic.Pointer[func(*net.UnixConn) (int, error)]
	peerCred = func(c *net.UnixConn) (int, error) { return (*cred.Load())(c) }
	t.Cleanup(func() { peerCred = saved })
	cred.Store(&saved)
	dir := shortDir(t)
	stop := start(t, dir)
	defer stop()
	for _, c := range []struct {
		name string
		cred func(*net.UnixConn) (int, error)
		ok   bool
	}{
		{"unreadable", func(*net.UnixConn) (int, error) { return 0, errors.New("getsockopt failed") }, false},
		{"another user", func(*net.UnixConn) (int, error) { return os.Geteuid() + 1, nil }, false},
		{"no way to tell", func(*net.UnixConn) (int, error) { return 0, errNoPeerCred }, true},
		{"this user", saved, true},
	} {
		cred.Store(&c.cred)
		_, err := Query(dir, 500*time.Millisecond)
		if (err == nil) != c.ok {
			t.Errorf("%s: answered %v, want %v (%v)", c.name, err == nil, c.ok, err)
		}
	}
}

// A stop request is honoured even when the client hangs up before it
// reads the answer.
func TestStopWithoutReadingTheAnswer(t *testing.T) {
	dir := shortDir(t)
	stop := start(t, dir)
	defer stop()
	c, err := dial(dir, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte(`{"want":"stop"}` + "\n"))
	c.Close()
	if !WaitStopped(dir, 5*time.Second) {
		t.Fatal("serve kept running")
	}
}
