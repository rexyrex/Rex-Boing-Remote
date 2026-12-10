//go:build darwin

package serve

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

// xucredVersion is XUCRED_VERSION in <sys/ucred.h>: the layout of the
// credentials LOCAL_PEERCRED returns. Any other is not read.
const xucredVersion = 0

// peerUID returns the user id of the process at the other end of c.
func peerUID(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Xucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	if cred.Version != xucredVersion {
		return 0, errors.New("the peer's credentials are in a layout this agent does not know")
	}
	return int(cred.Uid), nil
}
